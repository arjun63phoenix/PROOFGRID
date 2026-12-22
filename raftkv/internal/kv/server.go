package kv

import (
	"crypto/rand"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/arjun63phoenix/raftkv/internal/guard"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/arjun63phoenix/raftkv/internal/raft"
)

//go:embed ui.html
var nodeUIHTML []byte

// Server exposes GET/PUT/DELETE /kv/{key}, GET /status, GET /keys, POST /snapshot,
// and an embedded node dashboard at /.
// By default, GET uses Raft ReadIndex (linearizable without writing to the log);
// set LogReads=true to route reads through the log, or StaleReads=true to
// reproduce the deliberate stale-read bug.
type Server struct {
	Node       *raft.Node
	Store      *Store
	StaleReads bool // intentional bug for demonstrating the checker
	LogReads   bool // if true, route GET through Propose instead of ReadIndex
}

func (s *Server) Handler() http.Handler {
	m := http.NewServeMux()
	m.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Write(nodeUIHTML)
	})
	m.HandleFunc("/status", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(s.Node.Status())
	})
	m.HandleFunc("/keys", func(w http.ResponseWriter, _ *http.Request) {
		entries, total := s.Store.List(200)
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(struct {
			Total   int     `json:"total"`
			Entries []Entry `json:"entries"`
		}{Total: total, Entries: entries})
	})
	m.HandleFunc("/snapshot", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if err := s.Node.TakeSnapshot(); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(s.Node.Status())
	})
	m.HandleFunc("/metrics", s.metrics)
	m.HandleFunc("/kv/", s.kv)
	return guard.SameOrigin(m)
}

func (s *Server) kv(w http.ResponseWriter, r *http.Request) {
	key := strings.TrimPrefix(r.URL.Path, "/kv/")
	op := map[string]string{http.MethodGet: "get", http.MethodPut: "put", http.MethodDelete: "delete"}[r.Method]
	if key == "" || op == "" {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	var val string
	if op == "put" {
		b, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 1<<20))
		if err != nil {
			http.Error(w, "bad body", http.StatusBadRequest)
			return
		}
		val = string(b)
	}
	if op == "get" && s.StaleReads {
		reply(w, op, s.Store.Local(key))
		return
	}
	if op == "get" && !s.LogReads {
		err := s.Node.ReadIndex(1500 * time.Millisecond)
		var nl *raft.NotLeaderError
		switch {
		case errors.As(err, &nl):
			w.Header().Set("X-Leader", nl.Leader)
			http.Error(w, "not leader", http.StatusServiceUnavailable)
		case err != nil:
			http.Error(w, err.Error(), http.StatusGatewayTimeout)
		default:
			reply(w, op, s.Store.Local(key))
		}
		return
	}
	cid := r.Header.Get("X-Client-Id")
	seq, _ := strconv.ParseUint(r.Header.Get("X-Seq"), 10, 64)
	if cid == "" || seq == 0 {
		var b [8]byte
		rand.Read(b[:])
		cid, seq = hex.EncodeToString(b[:]), 1
	}
	cmd, _ := json.Marshal(Cmd{Op: op, Key: key, Val: val, CID: cid, Seq: seq})
	v, err := s.Node.Propose(cmd, 1500*time.Millisecond)
	var nl *raft.NotLeaderError
	switch {
	case errors.As(err, &nl):
		w.Header().Set("X-Leader", nl.Leader)
		http.Error(w, "not leader", http.StatusServiceUnavailable)
	case err != nil:
		http.Error(w, err.Error(), http.StatusGatewayTimeout)
	default:
		reply(w, op, v.(Result))
	}
}

func reply(w http.ResponseWriter, op string, res Result) {
	switch {
	case op != "get":
		w.WriteHeader(http.StatusNoContent)
	case !res.Found:
		http.Error(w, "not found", http.StatusNotFound)
	default:
		io.WriteString(w, res.Val)
	}
}

// metrics serves Prometheus text exposition format (scrape it with Prometheus/Grafana).
func (s *Server) metrics(w http.ResponseWriter, _ *http.Request) {
	st := s.Node.Status()
	leader := 0
	if st.Role == "leader" {
		leader = 1
	}
	w.Header().Set("Content-Type", "text/plain; version=0.0.4")
	fmt.Fprintf(w, "# TYPE raftkv_is_leader gauge\nraftkv_is_leader %d\n", leader)
	for _, m := range []struct {
		name string
		v    uint64
	}{{"term", st.Term}, {"commit_index", st.Commit}, {"applied_index", st.Applied},
		{"last_log_index", st.LastIndex}, {"snapshot_index", st.SnapIndex},
		{"snapshots_total", st.SnapCount}, {"readindex_reads_total", st.ReadIndexOps},
		{"log_writes_total", st.LogOps}, {"wal_bytes", uint64(st.WALBytes)}} {
		fmt.Fprintf(w, "# TYPE raftkv_%s gauge\nraftkv_%s %d\n", m.name, m.name, m.v)
	}
	if len(st.Lag) > 0 {
		fmt.Fprintln(w, "# TYPE raftkv_replication_lag gauge")
		for peer, lag := range st.Lag {
			fmt.Fprintf(w, "raftkv_replication_lag{peer=%q} %d\n", peer, lag)
		}
	}
}
