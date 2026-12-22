package gateway

import (
	"fmt"
	"log"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"time"
)

// RaftNodeSpec describes one managed kvnode process.
type RaftNodeSpec struct {
	ID       string
	HTTPAddr string // e.g. 127.0.0.1:8001
	RaftAddr string // e.g. 127.0.0.1:7001
	Peers    string // id=host:port,...
	DataDir  string
}

// ClusterSupervisor starts, kills, and restarts local kvnode.exe processes
// for single-command startup and the localhost-only Chaos panel.
type ClusterSupervisor struct {
	mu      sync.Mutex
	binPath string
	fsync   bool
	specs   map[string]RaftNodeSpec
	order   []string
	procs   map[string]*exec.Cmd
	logsDir string
}

func NewClusterSupervisor(binPath, dataRoot string, specs []RaftNodeSpec, fsync bool) *ClusterSupervisor {
	m := make(map[string]RaftNodeSpec, len(specs))
	order := make([]string, 0, len(specs))
	for _, s := range specs {
		m[s.ID] = s
		order = append(order, s.ID)
	}
	return &ClusterSupervisor{
		binPath: binPath,
		fsync:   fsync,
		specs:   m,
		order:   order,
		procs:   map[string]*exec.Cmd{},
		logsDir: filepath.Join(dataRoot, "logs"),
	}
}

func DefaultThreeNodeSpecs(dataRoot string) []RaftNodeSpec {
	return []RaftNodeSpec{
		{
			ID:       "n0",
			HTTPAddr: "127.0.0.1:8001",
			RaftAddr: "127.0.0.1:7001",
			Peers:    "n1=127.0.0.1:7002,n2=127.0.0.1:7003",
			DataDir:  filepath.Join(dataRoot, "raft-n0"),
		},
		{
			ID:       "n1",
			HTTPAddr: "127.0.0.1:8002",
			RaftAddr: "127.0.0.1:7002",
			Peers:    "n0=127.0.0.1:7001,n2=127.0.0.1:7003",
			DataDir:  filepath.Join(dataRoot, "raft-n1"),
		},
		{
			ID:       "n2",
			HTTPAddr: "127.0.0.1:8003",
			RaftAddr: "127.0.0.1:7003",
			Peers:    "n0=127.0.0.1:7001,n1=127.0.0.1:7002",
			DataDir:  filepath.Join(dataRoot, "raft-n2"),
		},
	}
}

func (cs *ClusterSupervisor) StartAll() error {
	if err := os.MkdirAll(cs.logsDir, 0o755); err != nil {
		return err
	}
	for _, id := range cs.order {
		if err := cs.StartNode(id); err != nil {
			cs.StopAll()
			return err
		}
	}
	// Wait briefly until at least 2 nodes respond on /status and a leader is elected.
	deadline := time.Now().Add(8 * time.Second)
	client := &http.Client{Timeout: 400 * time.Millisecond}
	for time.Now().Before(deadline) {
		up := 0
		for _, id := range cs.order {
			spec := cs.specs[id]
			resp, err := client.Get("http://" + spec.HTTPAddr + "/status")
			if err == nil {
				_ = resp.Body.Close()
				if resp.StatusCode == http.StatusOK {
					up++
				}
			}
		}
		if up >= 2 {
			time.Sleep(500 * time.Millisecond)
			return nil
		}
		time.Sleep(150 * time.Millisecond)
	}
	return fmt.Errorf("raftkv nodes did not become ready within 8s")
}

func (cs *ClusterSupervisor) StartNode(id string) error {
	cs.mu.Lock()
	defer cs.mu.Unlock()
	spec, ok := cs.specs[id]
	if !ok {
		return fmt.Errorf("unknown raft node %q", id)
	}
	if old, running := cs.procs[id]; running && old != nil && old.Process != nil {
		return nil
	}
	if err := os.MkdirAll(spec.DataDir, 0o755); err != nil {
		return err
	}
	_ = os.MkdirAll(cs.logsDir, 0o755)
	logFile, err := os.OpenFile(filepath.Join(cs.logsDir, id+".log"), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		return err
	}
	cmd := exec.Command(
		cs.binPath,
		"-id", spec.ID,
		"-http", spec.HTTPAddr,
		"-raft", spec.RaftAddr,
		"-peers", spec.Peers,
		"-data", spec.DataDir,
		fmt.Sprintf("-fsync=%v", cs.fsync),
	)
	cmd.Stdout = logFile
	cmd.Stderr = logFile
	if err := cmd.Start(); err != nil {
		_ = logFile.Close()
		return fmt.Errorf("start %s: %w", id, err)
	}
	cs.procs[id] = cmd
	go func(nodeID string, c *exec.Cmd, f *os.File) {
		_ = c.Wait()
		_ = f.Close()
		cs.mu.Lock()
		if cs.procs[nodeID] == c {
			delete(cs.procs, nodeID)
		}
		cs.mu.Unlock()
	}(id, cmd, logFile)
	log.Printf("[supervisor] started raftkv node %s (pid=%d, http=%s)", id, cmd.Process.Pid, spec.HTTPAddr)
	return nil
}

func (cs *ClusterSupervisor) KillNode(id string) error {
	cs.mu.Lock()
	cmd, ok := cs.procs[id]
	if !ok || cmd == nil || cmd.Process == nil {
		cs.mu.Unlock()
		return fmt.Errorf("node %s is not running under supervisor", id)
	}
	delete(cs.procs, id)
	cs.mu.Unlock()

	if err := cmd.Process.Kill(); err != nil {
		return fmt.Errorf("kill %s: %w", id, err)
	}
	log.Printf("[supervisor] killed raftkv node %s", id)
	return nil
}

func (cs *ClusterSupervisor) StopAll() {
	for _, id := range cs.order {
		_ = cs.KillNode(id)
	}
}

func (cs *ClusterSupervisor) ManagedNodeIDs() []string {
	out := make([]string, len(cs.order))
	copy(out, cs.order)
	return out
}
