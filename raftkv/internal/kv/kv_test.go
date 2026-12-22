package kv

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/arjun63phoenix/raftkv/internal/raft"
)

func cmd(op, key, val, cid string, seq uint64) []byte {
	b, _ := json.Marshal(Cmd{Op: op, Key: key, Val: val, CID: cid, Seq: seq})
	return b
}

func TestDedupeAndSnapshotRestore(t *testing.T) {
	s := NewStore()
	s.Apply(cmd("put", "k", "v1", "c", 1))
	s.Apply(cmd("put", "k", "v2", "c", 2))
	s.Apply(cmd("put", "k", "v1", "c", 1)) // late duplicate of an old request must not roll back
	if r := s.Apply(cmd("get", "k", "", "d", 1)).(Result); r.Val != "v2" {
		t.Fatalf("got %q, want v2", r.Val)
	}
	r1 := s.Apply(cmd("get", "k", "", "c", 3)).(Result)
	s.Apply(cmd("put", "k", "x", "d", 2))
	if r2 := s.Apply(cmd("get", "k", "", "c", 3)).(Result); r2 != r1 {
		t.Fatalf("retry of seq 3 returned %v, want original %v", r2, r1)
	}

	// Snapshot must preserve both key-value state and client deduplication sessions.
	snap, err := s.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	s2 := NewStore()
	if err := s2.Restore(snap); err != nil {
		t.Fatal(err)
	}
	if r3 := s2.Apply(cmd("get", "k", "", "c", 3)).(Result); r3 != r1 {
		t.Fatalf("after restore, retry of seq 3 returned %v, want %v", r3, r1)
	}
	if got := s2.Local("k"); !got.Found || got.Val != "x" {
		t.Fatalf("after restore, Local(k)=%+v, want x", got)
	}
}

func TestServerRoundTrip(t *testing.T) {
	st := NewStore()
	n, err := raft.New(raft.Config{
		ID:       "n",
		Dir:      t.TempDir(),
		Apply:    st.Apply,
		Snapshot: st.Snapshot,
		Restore:  st.Restore,
	})
	if err != nil {
		t.Fatal(err)
	}
	n.Start()
	defer n.Stop()
	ts := httptest.NewServer((&Server{Node: n, Store: st}).Handler())
	defer ts.Close()

	do := func(method, path, body string) (int, string) {
		req, _ := http.NewRequest(method, ts.URL+path, strings.NewReader(body))
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, strings.TrimSpace(string(b))
	}
	for end := time.Now().Add(5 * time.Second); ; time.Sleep(50 * time.Millisecond) {
		if code, _ := do("GET", "/kv/warmup", ""); code != 503 {
			break
		} else if time.Now().After(end) {
			t.Fatal("no leader")
		}
	}
	if c, _ := do("PUT", "/kv/a", "1"); c != 204 {
		t.Fatalf("put: %d", c)
	}
	before := n.Status()
	if c, b := do("GET", "/kv/a", ""); c != 200 || b != "1" {
		t.Fatalf("get: %d %q", c, b)
	}
	after := n.Status()
	if after.ReadIndexOps <= before.ReadIndexOps || after.LastIndex != before.LastIndex {
		t.Fatalf("expected ReadIndex read without log append: before=%+v after=%+v", before, after)
	}
	if c, _ := do("POST", "/snapshot", ""); c != 200 {
		t.Fatalf("snapshot: %d", c)
	}
	if st := n.Status(); st.SnapIndex == 0 || st.SnapCount == 0 {
		t.Fatalf("expected snapshot after POST /snapshot: %+v", st)
	}
	if c, _ := do("GET", "/", ""); c != 200 {
		t.Fatalf("dashboard /: %d", c)
	}
	if c, _ := do("DELETE", "/kv/a", ""); c != 204 {
		t.Fatalf("delete: %d", c)
	}
	if c, _ := do("GET", "/kv/a", ""); c != 404 {
		t.Fatalf("get after delete: %d", c)
	}
}

func TestMetricsAndCrossSiteGuard(t *testing.T) {
	st := NewStore()
	n, err := raft.New(raft.Config{ID: "n", Dir: t.TempDir(), Apply: st.Apply})
	if err != nil {
		t.Fatal(err)
	}
	n.Start()
	defer n.Stop()
	ts := httptest.NewServer((&Server{Node: n, Store: st}).Handler())
	defer ts.Close()

	resp, err := http.Get(ts.URL + "/metrics")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if !strings.Contains(string(b), "raftkv_term") || !strings.Contains(string(b), "raftkv_is_leader") {
		t.Fatalf("unexpected metrics output:\n%s", b)
	}

	req, _ := http.NewRequest("POST", ts.URL+"/snapshot", nil)
	req.Header.Set("Origin", "http://evil.test")
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("cross-origin POST /snapshot: got %d, want 403", resp.StatusCode)
	}
}
