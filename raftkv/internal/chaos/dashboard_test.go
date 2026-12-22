package chaos

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/arjun63phoenix/raftkv/internal/checker"
)

func TestDashboardAPI(t *testing.T) {
	c := &Cluster{N: 3, Base: 29000, SnapshotEvery: 500}
	d := NewDashboard(c, time.Now().Add(-2*time.Second), 42, true)
	d.RecordOp(checker.Op{Kind: "get", Key: "k0", Call: 100, Ret: 2_500_000})
	d.RecordOp(checker.Op{Kind: "put", Key: "k0", Val: "v1", Call: 3_000_000, Ret: 8_000_000})
	d.LogEvent("FAULT delay 100ms")

	h := d.Handler()

	// Root HTML
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	if rec.Code != http.StatusOK || rec.Body.Len() == 0 {
		t.Fatalf("GET /: status=%d len=%d", rec.Code, rec.Body.Len())
	}

	// /api/state
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/state", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/state: %d", rec.Code)
	}
	var st StateSnapshot
	if err := json.Unmarshal(rec.Body.Bytes(), &st); err != nil {
		t.Fatalf("decode state: %v", err)
	}
	if st.TotalOps != 2 || st.GetOps != 1 || st.PutOps != 1 || len(st.Nodes) != 3 {
		t.Fatalf("unexpected state: %+v", st)
	}

	// /api/action/check on valid recorded ops
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/action/check", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /api/action/check: %d", rec.Code)
	}
}
