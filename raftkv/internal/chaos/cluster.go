package chaos

import (
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/arjun63phoenix/raftkv/internal/raft"
)

// Cluster is N kvnode processes. Raft traffic from node i to node j goes through
// links[i][j], so faults can be injected per direction; client traffic is direct.
type Cluster struct {
	N             int
	Bin           string
	Dir           string
	Base          int
	Stale         bool
	SnapshotEvery int
	LogReads      bool

	links [][]*Link
	mu    sync.Mutex
	procs []*exec.Cmd
	done  []chan struct{}
}

func (c *Cluster) ID(i int) string       { return fmt.Sprintf("n%d", i) }
func (c *Cluster) HTTP(i int) string     { return fmt.Sprintf("127.0.0.1:%d", c.Base+i) }
func (c *Cluster) raftAddr(i int) string { return fmt.Sprintf("127.0.0.1:%d", c.Base+100+i) }
func (c *Cluster) linkAddr(i, j int) string {
	return fmt.Sprintf("127.0.0.1:%d", c.Base+200+i*10+j)
}

func (c *Cluster) Start() error {
	// Refuse to start if a stale cluster (or anything else) holds our ports.
	for i := 0; i < c.N; i++ {
		for _, a := range []string{c.HTTP(i), c.raftAddr(i)} {
			ln, err := net.Listen("tcp", a)
			if err != nil {
				return fmt.Errorf("port in use (%s): is another cluster still running? pkill kvnode", a)
			}
			ln.Close()
		}
	}
	c.procs, c.done = make([]*exec.Cmd, c.N), make([]chan struct{}, c.N)
	c.links = make([][]*Link, c.N)
	for i := range c.links {
		c.links[i] = make([]*Link, c.N)
		for j := 0; j < c.N; j++ {
			if i == j {
				continue
			}
			l, err := NewLink(c.linkAddr(i, j), c.raftAddr(j))
			if err != nil {
				return err
			}
			c.links[i][j] = l
		}
	}
	for i := 0; i < c.N; i++ {
		if err := c.StartNode(i); err != nil {
			return err
		}
	}
	return nil
}

func (c *Cluster) StartNode(i int) error {
	var peers []string
	for j := 0; j < c.N; j++ {
		if j != i {
			peers = append(peers, c.ID(j)+"="+c.linkAddr(i, j))
		}
	}
	args := []string{"-id", c.ID(i), "-http", c.HTTP(i), "-raft", c.raftAddr(i),
		"-peers", strings.Join(peers, ","), "-data", filepath.Join(c.Dir, c.ID(i)),
		"-snapshot-every", fmt.Sprintf("%d", c.SnapshotEvery),
		fmt.Sprintf("-read-index=%v", !c.LogReads)}
	if c.Stale {
		args = append(args, "-stale-reads")
	}
	logf, err := os.OpenFile(filepath.Join(c.Dir, c.ID(i)+".log"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		return err
	}
	cmd := exec.Command(c.Bin, args...)
	cmd.Stdout, cmd.Stderr = logf, logf
	if err := cmd.Start(); err != nil {
		logf.Close()
		return err
	}
	done := make(chan struct{})
	c.mu.Lock()
	c.procs[i], c.done[i] = cmd, done
	c.mu.Unlock()
	go func() { cmd.Wait(); logf.Close(); close(done) }()
	return nil
}

// KillNode sends SIGKILL: no flushing, no goodbye, like a power cut.
func (c *Cluster) KillNode(i int) {
	c.mu.Lock()
	var p *exec.Cmd
	var d chan struct{}
	if i >= 0 && i < len(c.procs) {
		p, d = c.procs[i], c.done[i]
	}
	c.mu.Unlock()
	if p != nil && p.Process != nil {
		p.Process.Kill()
		<-d
	}
}

func (c *Cluster) Alive(i int) bool {
	c.mu.Lock()
	var d chan struct{}
	if i >= 0 && i < len(c.done) {
		d = c.done[i]
	}
	c.mu.Unlock()
	if d == nil {
		return false
	}
	select {
	case <-d:
		return false
	default:
		return true
	}
}

// Partition cuts every link between group a and the rest, in both directions.
func (c *Cluster) Partition(a []int) {
	in := map[int]bool{}
	for _, i := range a {
		in[i] = true
	}
	for i := range c.links {
		for j, l := range c.links[i] {
			if l != nil && in[i] != in[j] {
				l.Block(true)
			}
		}
	}
}

func (c *Cluster) SetDelay(d time.Duration) {
	for i := range c.links {
		for _, l := range c.links[i] {
			if l != nil {
				l.SetDelay(d)
			}
		}
	}
}

// Heal removes all partitions and delays and restarts any dead node.
func (c *Cluster) Heal() {
	for i := range c.links {
		for _, l := range c.links[i] {
			if l != nil {
				l.Block(false)
				l.SetDelay(0)
			}
		}
	}
	for i := 0; i < c.N; i++ {
		if !c.Alive(i) {
			c.StartNode(i)
		}
	}
}

func (c *Cluster) Stop() {
	for i := 0; i < c.N; i++ {
		c.KillNode(i)
	}
	for i := range c.links {
		for _, l := range c.links[i] {
			if l != nil {
				l.Close()
			}
		}
	}
}

func (c *Cluster) Status(i int) (s raft.Status, err error) {
	hc := http.Client{Timeout: 300 * time.Millisecond}
	r, err := hc.Get("http://" + c.HTTP(i) + "/status")
	if err != nil {
		return s, err
	}
	defer r.Body.Close()
	return s, json.NewDecoder(r.Body).Decode(&s)
}

// Leader returns the live node reporting itself leader with the highest term.
func (c *Cluster) Leader() (int, bool) {
	best, bt := -1, uint64(0)
	for i := 0; i < c.N; i++ {
		if s, err := c.Status(i); err == nil && s.Role == "leader" && s.Term >= bt {
			best, bt = i, s.Term
		}
	}
	return best, best >= 0
}

func (c *Cluster) WaitLeader(d time.Duration) (int, bool) {
	for end := time.Now().Add(d); time.Now().Before(end); time.Sleep(100 * time.Millisecond) {
		if l, ok := c.Leader(); ok {
			return l, true
		}
	}
	return -1, false
}

// Line renders a one-line dashboard of the cluster.
func (c *Cluster) Line() string {
	var parts []string
	for i := 0; i < c.N; i++ {
		s, err := c.Status(i)
		if err != nil {
			parts = append(parts, c.ID(i)+":DOWN")
			continue
		}
		parts = append(parts, fmt.Sprintf("%s:%s t%d c%d/%d s%d", s.ID, s.Role[:1], s.Term, s.Commit, s.LastIndex, s.SnapIndex))
	}
	return strings.Join(parts, "  ")
}

type LinkState struct {
	From    int   `json:"from"`
	To      int   `json:"to"`
	Blocked bool  `json:"blocked"`
	DelayMs int64 `json:"delay_ms"`
}

func (c *Cluster) LinkStates() []LinkState {
	var out []LinkState
	for i := range c.links {
		for j, l := range c.links[i] {
			if l != nil {
				out = append(out, LinkState{
					From:    i,
					To:      j,
					Blocked: l.Blocked(),
					DelayMs: l.Delay().Milliseconds(),
				})
			}
		}
	}
	return out
}
