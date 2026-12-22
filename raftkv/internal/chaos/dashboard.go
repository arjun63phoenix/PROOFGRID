package chaos

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"github.com/arjun63phoenix/raftkv/internal/guard"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/arjun63phoenix/raftkv/internal/checker"
	"github.com/arjun63phoenix/raftkv/internal/raft"
)

//go:embed dashboard.html
var chaosUIHTML []byte

const (
	maxEvents      = 120
	chartSeconds   = 60
	maxSamplePerS  = 64
	maxLiveHistory = 50000
)

type Event struct {
	Sec  float64 `json:"sec"`
	Kind string  `json:"kind"` // info | fault | heal | verdict
	Msg  string  `json:"msg"`
}

type bucket struct {
	sec  int64
	ops  uint64
	info uint64
	lats []float64 // milliseconds, capped at maxSamplePerS
}

type Point struct {
	Sec   int64   `json:"sec"`
	Ops   uint64  `json:"ops"`
	Info  uint64  `json:"info"`
	P50Ms float64 `json:"p50_ms"`
	P95Ms float64 `json:"p95_ms"`
}

type NodeView struct {
	ID       string       `json:"id"`
	HTTP     string       `json:"http"`
	Alive    bool         `json:"alive"`
	Up       bool         `json:"up"`
	Status   *raft.Status `json:"status,omitempty"`
	Isolated bool         `json:"isolated"`
}

type StateSnapshot struct {
	ElapsedSec  float64        `json:"elapsed_sec"`
	Seed        int64          `json:"seed"`
	Interactive bool           `json:"interactive"`
	LoadActive  bool           `json:"load_active"`
	StaleReads  bool           `json:"stale_reads"`
	LogReads    bool           `json:"log_reads"`
	SnapEvery   int            `json:"snap_every"`
	TotalOps    uint64         `json:"total_ops"`
	OKOps       uint64         `json:"ok_ops"`
	InfoOps     uint64         `json:"info_ops"`
	GetOps      uint64         `json:"get_ops"`
	PutOps      uint64         `json:"put_ops"`
	DelOps      uint64         `json:"del_ops"`
	FaultCounts map[string]int `json:"fault_counts"`
	Verdict     string         `json:"verdict"`
	VerdictKey  string         `json:"verdict_key,omitempty"`
	CheckedOps  int            `json:"checked_ops"`
	CheckMs     int64          `json:"check_ms"`
	Nodes       []NodeView     `json:"nodes"`
	Links       []LinkState    `json:"links"`
	Series      []Point        `json:"series"`
	Events      []Event        `json:"events"`
}

type Dashboard struct {
	Cluster       *Cluster
	T0            time.Time
	Seed          int64
	Interactive   bool
	SnapshotEvery int
	LogReads      bool

	totalOps atomic.Uint64
	okOps    atomic.Uint64
	infoOps  atomic.Uint64
	getOps   atomic.Uint64
	putOps   atomic.Uint64
	delOps   atomic.Uint64

	mu          sync.Mutex
	buckets     [chartSeconds]bucket
	events      []Event
	faultCounts map[string]int
	verdict     string
	verdictKey  string
	checkedOps  int
	checkMs     int64

	histMu       sync.Mutex
	history      []checker.Op
	loadActive   atomic.Bool
	onToggleLoad func(bool)
}

func NewDashboard(c *Cluster, t0 time.Time, seed int64, interactive bool) *Dashboard {
	return &Dashboard{
		Cluster:       c,
		T0:            t0,
		Seed:          seed,
		Interactive:   interactive,
		SnapshotEvery: c.SnapshotEvery,
		LogReads:      c.LogReads,
		faultCounts:   map[string]int{},
	}
}

func (d *Dashboard) SetLoadHook(active bool, fn func(bool)) {
	d.loadActive.Store(active)
	d.mu.Lock()
	d.onToggleLoad = fn
	d.mu.Unlock()
}

func (d *Dashboard) RecordOp(op checker.Op) {
	d.totalOps.Add(1)
	if op.Info {
		d.infoOps.Add(1)
	} else {
		d.okOps.Add(1)
	}
	switch op.Kind {
	case "get":
		d.getOps.Add(1)
	case "put":
		d.putOps.Add(1)
	case "delete":
		d.delOps.Add(1)
	}

	sec := int64(time.Since(d.T0).Seconds())
	if sec < 0 {
		sec = 0
	}
	idx := sec % chartSeconds
	var latMs float64
	if !op.Info && op.Ret >= op.Call {
		latMs = float64(op.Ret-op.Call) / 1e6
	}

	d.mu.Lock()
	b := &d.buckets[idx]
	if b.sec != sec {
		b.sec = sec
		b.ops = 0
		b.info = 0
		b.lats = b.lats[:0]
	}
	b.ops++
	if op.Info {
		b.info++
	} else if len(b.lats) < maxSamplePerS {
		b.lats = append(b.lats, latMs)
	}
	d.mu.Unlock()

	if d.Interactive {
		d.histMu.Lock()
		if len(d.history) >= maxLiveHistory {
			copy(d.history, d.history[len(d.history)/4:])
			d.history = d.history[:len(d.history)-len(d.history)/4]
		}
		d.history = append(d.history, op)
		d.histMu.Unlock()
	}
}

func (d *Dashboard) LogEvent(msg string) {
	kind := "info"
	switch {
	case strings.HasPrefix(msg, "FAULT"):
		kind = "fault"
	case strings.HasPrefix(msg, "HEAL"):
		kind = "heal"
	case strings.HasPrefix(msg, "RESULT"):
		kind = "verdict"
	}
	d.mu.Lock()
	d.events = append(d.events, Event{
		Sec:  time.Since(d.T0).Seconds(),
		Kind: kind,
		Msg:  msg,
	})
	if len(d.events) > maxEvents {
		d.events = d.events[len(d.events)-maxEvents:]
	}
	d.mu.Unlock()
}

func (d *Dashboard) SetFaultCounts(fc map[string]int) {
	d.mu.Lock()
	for k, v := range fc {
		d.faultCounts[k] = v
	}
	d.mu.Unlock()
}

func (d *Dashboard) IncFault(kind string) {
	d.mu.Lock()
	d.faultCounts[kind]++
	d.mu.Unlock()
}

func (d *Dashboard) SetVerdict(ok bool, key string, checkedOps int, elapsed time.Duration) {
	v := "LINEARIZABLE"
	if !ok {
		v = "NOT LINEARIZABLE"
	}
	d.mu.Lock()
	d.verdict = v
	d.verdictKey = key
	d.checkedOps = checkedOps
	d.checkMs = elapsed.Milliseconds()
	d.mu.Unlock()
	if ok {
		d.LogEvent(fmt.Sprintf("RESULT: LINEARIZABLE (%d ops checked in %v)", checkedOps, elapsed.Round(time.Millisecond)))
	} else {
		d.LogEvent(fmt.Sprintf("RESULT: NOT LINEARIZABLE on key %q (%d ops checked in %v)", key, checkedOps, elapsed.Round(time.Millisecond)))
	}
}

func (d *Dashboard) State() StateSnapshot {
	nodes := make([]NodeView, d.Cluster.N)
	var wg sync.WaitGroup
	for i := 0; i < d.Cluster.N; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			nv := NodeView{
				ID:    d.Cluster.ID(i),
				HTTP:  d.Cluster.HTTP(i),
				Alive: d.Cluster.Alive(i),
			}
			if st, err := d.Cluster.Status(i); err == nil {
				nv.Up = true
				nv.Status = &st
			}
			nodes[i] = nv
		}(i)
	}
	wg.Wait()

	links := d.Cluster.LinkStates()
	blockedIn := make([]int, d.Cluster.N)
	for _, l := range links {
		if l.Blocked {
			blockedIn[l.From]++
		}
	}
	for i := range nodes {
		if d.Cluster.N > 1 && blockedIn[i] >= d.Cluster.N-1 {
			nodes[i].Isolated = true
		}
	}

	nowSec := int64(time.Since(d.T0).Seconds())
	d.mu.Lock()
	fc := make(map[string]int, len(d.faultCounts))
	for k, v := range d.faultCounts {
		fc[k] = v
	}
	events := append([]Event(nil), d.events...)
	verdict, vkey, cops, cms := d.verdict, d.verdictKey, d.checkedOps, d.checkMs

	series := make([]Point, 0, chartSeconds)
	startSec := nowSec - chartSeconds + 1
	if startSec < 0 {
		startSec = 0
	}
	for s := startSec; s <= nowSec; s++ {
		b := d.buckets[s%chartSeconds]
		p := Point{Sec: s}
		if b.sec == s {
			p.Ops = b.ops
			p.Info = b.info
			if len(b.lats) > 0 {
				cp := append([]float64(nil), b.lats...)
				sort.Float64s(cp)
				p.P50Ms = cp[len(cp)/2]
				idx95 := (len(cp)*95 - 1) / 100
				if idx95 < 0 {
					idx95 = 0
				}
				p.P95Ms = cp[idx95]
			}
		}
		series = append(series, p)
	}
	d.mu.Unlock()

	return StateSnapshot{
		ElapsedSec:  time.Since(d.T0).Seconds(),
		Seed:        d.Seed,
		Interactive: d.Interactive,
		LoadActive:  d.loadActive.Load(),
		StaleReads:  d.Cluster.Stale,
		LogReads:    d.LogReads,
		SnapEvery:   d.SnapshotEvery,
		TotalOps:    d.totalOps.Load(),
		OKOps:       d.okOps.Load(),
		InfoOps:     d.infoOps.Load(),
		GetOps:      d.getOps.Load(),
		PutOps:      d.putOps.Load(),
		DelOps:      d.delOps.Load(),
		FaultCounts: fc,
		Verdict:     verdict,
		VerdictKey:  vkey,
		CheckedOps:  cops,
		CheckMs:     cms,
		Nodes:       nodes,
		Links:       links,
		Series:      series,
		Events:      events,
	}
}

func (d *Dashboard) Handler() http.Handler {
	m := http.NewServeMux()
	m.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Write(chaosUIHTML)
	})
	m.HandleFunc("/api/state", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(d.State())
	})
	m.HandleFunc("/api/action/kill", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		idx, ok := d.pickNode(r.URL.Query().Get("node"))
		if !ok {
			http.Error(w, "no target node", http.StatusBadRequest)
			return
		}
		d.IncFault("kill")
		d.LogEvent(fmt.Sprintf("FAULT kill %s (SIGKILL via UI)", d.Cluster.ID(idx)))
		d.Cluster.KillNode(idx)
		writeJSON(w, map[string]any{"ok": true, "node": d.Cluster.ID(idx)})
	})
	m.HandleFunc("/api/action/restart", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		idx, err := strconv.Atoi(r.URL.Query().Get("node"))
		if err != nil || idx < 0 || idx >= d.Cluster.N {
			http.Error(w, "invalid node", http.StatusBadRequest)
			return
		}
		if err := d.Cluster.StartNode(idx); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		d.LogEvent(fmt.Sprintf("HEAL restart %s (via UI)", d.Cluster.ID(idx)))
		writeJSON(w, map[string]any{"ok": true, "node": d.Cluster.ID(idx)})
	})
	m.HandleFunc("/api/action/partition", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		idx, ok := d.pickNode(r.URL.Query().Get("node"))
		if !ok {
			http.Error(w, "no target node", http.StatusBadRequest)
			return
		}
		d.IncFault("partition")
		d.LogEvent(fmt.Sprintf("FAULT partition [%d] | rest (via UI)", idx))
		d.Cluster.Partition([]int{idx})
		writeJSON(w, map[string]any{"ok": true, "isolated": d.Cluster.ID(idx)})
	})
	m.HandleFunc("/api/action/delay", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		ms, _ := strconv.Atoi(r.URL.Query().Get("ms"))
		if ms <= 0 {
			ms = 150
		}
		d.IncFault("delay")
		dur := time.Duration(ms) * time.Millisecond
		d.LogEvent(fmt.Sprintf("FAULT delay %v per hop on all links (via UI)", dur))
		d.Cluster.SetDelay(dur)
		writeJSON(w, map[string]any{"ok": true, "delay_ms": ms})
	})
	m.HandleFunc("/api/action/heal", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		d.Cluster.Heal()
		d.LogEvent("HEAL all links & dead nodes restored (via UI)")
		writeJSON(w, map[string]any{"ok": true})
	})
	m.HandleFunc("/api/action/snapshot", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		hc := &http.Client{Timeout: 2 * time.Second}
		nodeQ := r.URL.Query().Get("node")
		var targets []int
		if nodeQ == "all" || nodeQ == "" {
			for i := 0; i < d.Cluster.N; i++ {
				targets = append(targets, i)
			}
		} else if idx, err := strconv.Atoi(nodeQ); err == nil && idx >= 0 && idx < d.Cluster.N {
			targets = []int{idx}
		}
		var snapped []string
		for _, i := range targets {
			resp, err := hc.Post("http://"+d.Cluster.HTTP(i)+"/snapshot", "application/json", nil)
			if err == nil {
				resp.Body.Close()
				if resp.StatusCode == http.StatusOK {
					snapped = append(snapped, d.Cluster.ID(i))
				}
			}
		}
		d.LogEvent(fmt.Sprintf("SNAPSHOT triggered on %v", snapped))
		writeJSON(w, map[string]any{"ok": true, "nodes": snapped})
	})
	m.HandleFunc("/api/action/workload", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		on := r.URL.Query().Get("on") == "1"
		d.mu.Lock()
		fn := d.onToggleLoad
		d.mu.Unlock()
		if fn != nil {
			fn(on)
			d.loadActive.Store(on)
		}
		writeJSON(w, map[string]any{"ok": true, "load_active": d.loadActive.Load()})
	})
	m.HandleFunc("/api/action/check", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		d.histMu.Lock()
		ops := append([]checker.Op(nil), d.history...)
		d.histMu.Unlock()
		start := time.Now()
		ok, key := checker.Check(ops)
		dur := time.Since(start)
		d.SetVerdict(ok, key, len(ops), dur)
		writeJSON(w, map[string]any{"linearizable": ok, "key": key, "ops": len(ops), "ms": dur.Milliseconds()})
	})
	m.HandleFunc("/api/kv", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		var req struct {
			Op  string `json:"op"`
			Key string `json:"key"`
			Val string `json:"val"`
		}
		if json.NewDecoder(r.Body).Decode(&req) != nil || req.Key == "" {
			http.Error(w, "invalid request", http.StatusBadRequest)
			return
		}
		method := map[string]string{"get": "GET", "put": "PUT", "delete": "DELETE"}[strings.ToLower(req.Op)]
		if method == "" {
			http.Error(w, "invalid op", http.StatusBadRequest)
			return
		}
		code, nodeID, lat, body, err := Probe(d.Cluster, method, req.Key, req.Val)
		if err != nil {
			writeJSON(w, map[string]any{"error": err.Error(), "latency_ms": lat.Milliseconds()})
			return
		}
		writeJSON(w, map[string]any{
			"status":     code,
			"node":       nodeID,
			"latency_ms": lat.Seconds() * 1000,
			"body":       body,
		})
	})
	return guard.SameOrigin(m)
}

func (d *Dashboard) pickNode(q string) (int, bool) {
	if q == "" || q == "leader" {
		return d.Cluster.Leader()
	}
	idx, err := strconv.Atoi(q)
	if err != nil || idx < 0 || idx >= d.Cluster.N {
		return -1, false
	}
	return idx, true
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(v)
}
