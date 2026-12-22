package raft

import (
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"reflect"
	"sync"
	"testing"
	"time"
)

type tnode struct {
	id, addr, dir string
	snapEvery     int
	n             *Node
	srv           *http.Server
	mu            sync.Mutex
	got           []int
	up            bool
}

func (t *tnode) applied() []int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return append([]int(nil), t.got...)
}

func (t *tnode) start(tb testing.TB, peers map[string]string) {
	tb.Helper()
	t.mu.Lock()
	t.got = nil
	t.mu.Unlock()
	n, err := New(Config{
		ID:                t.id,
		Peers:             peers,
		Dir:               t.dir,
		SnapshotThreshold: t.snapEvery,
		Apply: func(b []byte) any {
			var v int
			json.Unmarshal(b, &v)
			t.mu.Lock()
			t.got = append(t.got, v)
			t.mu.Unlock()
			return v
		},
		Snapshot: func() ([]byte, error) {
			t.mu.Lock()
			defer t.mu.Unlock()
			return json.Marshal(t.got)
		},
		Restore: func(b []byte) error {
			var s []int
			if err := json.Unmarshal(b, &s); err != nil {
				return err
			}
			t.mu.Lock()
			t.got = s
			t.mu.Unlock()
			return nil
		},
	})
	if err != nil {
		tb.Fatal(err)
	}
	ln, err := net.Listen("tcp", t.addr)
	if err != nil {
		tb.Fatal(err)
	}
	t.n, t.srv, t.up = n, &http.Server{Handler: n.Handler()}, true
	go t.srv.Serve(ln)
	n.Start()
}

func (t *tnode) stop() { t.n.Stop(); t.srv.Close(); t.up = false }

func newCluster(tb testing.TB, size int, snapEvery ...int) ([]*tnode, func(*tnode) map[string]string) {
	se := 0
	if len(snapEvery) > 0 {
		se = snapEvery[0]
	}
	var ns []*tnode
	for i := 0; i < size; i++ {
		ln, _ := net.Listen("tcp", "127.0.0.1:0")
		addr := ln.Addr().String()
		ln.Close()
		ns = append(ns, &tnode{id: string(rune('a' + i)), addr: addr, dir: tb.TempDir(), snapEvery: se})
	}
	peersOf := func(me *tnode) map[string]string {
		m := map[string]string{}
		for _, o := range ns {
			if o != me {
				m[o.id] = o.addr
			}
		}
		return m
	}
	for _, t := range ns {
		t.start(tb, peersOf(t))
	}
	tb.Cleanup(func() {
		for _, t := range ns {
			if t.up {
				t.stop()
			}
		}
	})
	return ns, peersOf
}

func waitFor(tb testing.TB, what string, cond func() bool) {
	tb.Helper()
	for end := time.Now().Add(10 * time.Second); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
		if cond() {
			return
		}
	}
	tb.Fatalf("timed out waiting for %s", what)
}

func propose(tb testing.TB, ns []*tnode, v int) {
	tb.Helper()
	b, _ := json.Marshal(v)
	waitFor(tb, "propose", func() bool {
		for _, t := range ns {
			if t.up {
				if _, err := t.n.Propose(b, 2*time.Second); err == nil {
					return true
				}
			}
		}
		return false
	})
}

func seq(from, to int) []int {
	var s []int
	for i := from; i <= to; i++ {
		s = append(s, i)
	}
	return s
}

func TestSingleNodeCommits(t *testing.T) {
	ns, _ := newCluster(t, 1)
	propose(t, ns, 1)
	waitFor(t, "apply", func() bool { return reflect.DeepEqual(ns[0].applied(), []int{1}) })
}

func TestReplicationFailoverAndRestart(t *testing.T) {
	ns, peersOf := newCluster(t, 3)
	for i := 1; i <= 10; i++ {
		propose(t, ns, i)
	}
	for _, n := range ns {
		n := n
		waitFor(t, "initial replication", func() bool { return reflect.DeepEqual(n.applied(), seq(1, 10)) })
	}

	var old *tnode
	waitFor(t, "leader", func() bool {
		for _, n := range ns {
			if n.n.Status().Role == "leader" {
				old = n
				return true
			}
		}
		return false
	})
	old.stop()
	var rest []*tnode
	for _, n := range ns {
		if n != old {
			rest = append(rest, n)
		}
	}
	for i := 11; i <= 20; i++ {
		propose(t, rest, i)
	}
	for _, n := range rest {
		n := n
		waitFor(t, "post-failover replication", func() bool { return reflect.DeepEqual(n.applied(), seq(1, 20)) })
	}

	// The crashed leader restarts from its WAL and catches up without losing or reordering anything.
	old.start(t, peersOf(old))
	waitFor(t, "restarted node catch-up", func() bool { return reflect.DeepEqual(old.applied(), seq(1, 20)) })
}

func TestReadIndex(t *testing.T) {
	ns, _ := newCluster(t, 3)
	propose(t, ns, 1)
	propose(t, ns, 2)

	var leader, follower *tnode
	waitFor(t, "leader and follower", func() bool {
		leader, follower = nil, nil
		for _, n := range ns {
			if n.n.Status().Role == "leader" {
				leader = n
			} else {
				follower = n
			}
		}
		return leader != nil && follower != nil
	})

	beforeLast := leader.n.Status().LastIndex
	for i := 0; i < 5; i++ {
		if err := leader.n.ReadIndex(2 * time.Second); err != nil {
			t.Fatalf("ReadIndex on leader failed: %v", err)
		}
	}
	st := leader.n.Status()
	if st.LastIndex != beforeLast {
		t.Fatalf("ReadIndex wrote to log: LastIndex grew from %d to %d", beforeLast, st.LastIndex)
	}
	if st.ReadIndexOps < 5 {
		t.Fatalf("expected ReadIndexOps >= 5, got %d", st.ReadIndexOps)
	}
	var nl *NotLeaderError
	if err := follower.n.ReadIndex(time.Second); !errors.As(err, &nl) {
		t.Fatalf("ReadIndex on follower: got %v, want *NotLeaderError", err)
	}
}

func TestSnapshotAndInstallSnapshot(t *testing.T) {
	ns, peersOf := newCluster(t, 3, 5)
	for i := 1; i <= 5; i++ {
		propose(t, ns, i)
	}
	for _, n := range ns {
		n := n
		waitFor(t, "initial 5", func() bool { return reflect.DeepEqual(n.applied(), seq(1, 5)) })
	}

	// Stop one follower while the majority advances and compacts its log past entry 5.
	var lag *tnode
	for _, n := range ns {
		if n.n.Status().Role != "leader" {
			lag = n
			break
		}
	}
	lag.stop()

	var rest []*tnode
	for _, n := range ns {
		if n != lag {
			rest = append(rest, n)
		}
	}
	for i := 6; i <= 20; i++ {
		propose(t, rest, i)
	}
	for _, n := range rest {
		n := n
		waitFor(t, "rest compacted", func() bool {
			st := n.n.Status()
			return reflect.DeepEqual(n.applied(), seq(1, 20)) && st.SnapIndex >= 15 && st.LogLen <= 10
		})
	}

	// Restart lagging follower: leader has compacted entries 6..15, so it must ship a snapshot.
	lag.start(t, peersOf(lag))
	waitFor(t, "lagging follower caught up via InstallSnapshot", func() bool {
		st := lag.n.Status()
		return reflect.DeepEqual(lag.applied(), seq(1, 20)) && st.SnapIndex >= 15
	})

	// Restart an active node from disk (snapshot + WAL tail) and verify state survives.
	rest[0].stop()
	rest[0].start(t, peersOf(rest[0]))
	waitFor(t, "restarted node restores snapshot + WAL", func() bool {
		return reflect.DeepEqual(rest[0].applied(), seq(1, 20))
	})
}
