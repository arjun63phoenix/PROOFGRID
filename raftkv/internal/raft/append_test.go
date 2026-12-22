package raft

import "testing"

// A heartbeat whose PrevIndex lies below our snapshot carries no new entries, so
// it must not advance our commit index: our log beyond the snapshot may still hold
// uncommitted entries from an old term that differ from the leader's. Committing
// them would be a Raft safety violation.
func TestStaleHeartbeatBelowSnapshotDoesNotCommitDivergentTail(t *testing.T) {
	n, err := New(Config{ID: "a", Dir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	defer n.Stop()
	// snapshot covers 1..10; entries 11..15 are a divergent, uncommitted tail from term 1
	n.snapIndex, n.snapTerm, n.commit, n.applied = 10, 1, 10, 10
	n.log = []Entry{{Term: 1}, {Term: 1}, {Term: 1}, {Term: 1}, {Term: 1}, {Term: 1}}

	resp, _ := n.onAppend(AppendReq{Term: 2, Leader: "b", PrevIndex: 5, PrevTerm: 1, Commit: 14})
	if !resp.Success {
		t.Fatalf("expected success, got %+v", resp)
	}
	if n.commit != 10 {
		t.Fatalf("commit advanced to %d on a request that carried nothing beyond our snapshot (want 10)", n.commit)
	}
}
