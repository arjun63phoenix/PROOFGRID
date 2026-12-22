package correlator

import (
	"encoding/json"
	"testing"

	"proofgrid/internal/types"
)

func TestAttackDuringAccess(t *testing.T) {
	eng := New(DefaultConfig())
	e1 := types.StoredEvent{Idx: 1, Node: "sentinel-01", Type: types.EventDeauthAlert, RxUnix: 1000}
	b1 := types.EventBody{Node: "sentinel-01", Type: types.EventDeauthAlert, Data: json.RawMessage(`{"state":"ALERT","count":25}`)}
	if got := eng.Observe(e1, b1); len(got) != 0 {
		t.Fatalf("unexpected incident before access event: %+v", got)
	}

	e2 := types.StoredEvent{Idx: 2, Node: "guard-01", Type: types.EventCheckIn, RxUnix: 1020}
	b2 := types.EventBody{Node: "guard-01", Type: types.EventCheckIn}
	got := eng.Observe(e2, b2)
	if len(got) != 1 || got[0].Rule != "attack_during_access" || got[0].Severity != "high" {
		t.Fatalf("expected high attack_during_access incident, got %+v", got)
	}
	if len(got[0].EventIdxs) != 2 {
		t.Fatalf("expected 2 event idxs, got %v", got[0].EventIdxs)
	}
}

func TestRepeatedUnknownTags(t *testing.T) {
	eng := New(DefaultConfig())
	for i := 1; i <= 3; i++ {
		e := types.StoredEvent{Idx: uint64(i), Node: "guard-01", Type: types.EventUnknownTag, RxUnix: int64(2000 + i*10)}
		b := types.EventBody{Node: "guard-01", Type: types.EventUnknownTag}
		got := eng.Observe(e, b)
		if i < 3 && len(got) != 0 {
			t.Fatalf("unexpected incident at %d", i)
		}
		if i == 3 && (len(got) != 1 || got[0].Rule != "repeated_unknown_tags") {
			t.Fatalf("expected repeated_unknown_tags at 3rd tag, got %+v", got)
		}
	}
}

func TestSilentNode(t *testing.T) {
	eng := New(DefaultConfig())
	e := types.StoredEvent{Idx: 5, Node: "sentinel-01", Type: types.EventHeartbeat, RxUnix: 100}
	eng.Observe(e, types.EventBody{Node: "sentinel-01", Type: types.EventHeartbeat})
	if got := eng.CheckSilentNodes(120, []string{"sentinel-01"}); len(got) != 0 {
		t.Fatalf("should not trigger before 3 intervals (30s)")
	}
	got := eng.CheckSilentNodes(131, []string{"sentinel-01"})
	if len(got) != 1 || got[0].Rule != "silent_node" {
		t.Fatalf("expected silent_node incident, got %+v", got)
	}
	// Should not repeat while still silent
	if got2 := eng.CheckSilentNodes(160, []string{"sentinel-01"}); len(got2) != 0 {
		t.Fatalf("should not duplicate silent_node incident")
	}
}
