package gateway

import (
	"crypto/ecdsa"
	"encoding/json"
	"errors"
	"fmt"
	"testing"
	"time"

	"proofgrid/correlator"
	"proofgrid/internal/kvclient"
	"proofgrid/internal/pgcrypto"
	"proofgrid/internal/types"
)

func newTestGateway(t *testing.T, store kvclient.Store) (*Gateway, string) {
	t.Helper()
	pub, privPEM, err := pgcrypto.GenerateEd25519()
	if err != nil {
		t.Fatal(err)
	}
	priv, err := pgcrypto.ParseEd25519PrivateKey(privPEM)
	if err != nil {
		t.Fatal(err)
	}
	gw, err := New(Config{
		Store:            store,
		GatewayPrivKey:   priv,
		GatewayPubKeyB64: pub,
		CorrelatorCfg:    correlator.DefaultConfig(),
	})
	if err != nil {
		t.Fatal(err)
	}
	return gw, privPEM
}

func registerTestECDSADevice(t *testing.T, gw *Gateway, node, role string) *ecdsa.PrivateKey {
	t.Helper()
	pub, privPEM, err := pgcrypto.GenerateECDSAP256()
	if err != nil {
		t.Fatal(err)
	}
	priv, err := pgcrypto.ParseECDSAPrivateKey(privPEM)
	if err != nil {
		t.Fatal(err)
	}
	if err := gw.RegisterDevice(types.DeviceRecord{
		Node:   node,
		Role:   role,
		Alg:    types.AlgECDSAP256,
		PubKey: pub,
		Status: "active",
	}); err != nil {
		t.Fatal(err)
	}
	return priv
}

func signEnv(t *testing.T, priv *ecdsa.PrivateKey, node string, seq uint64, evtType string, tUnix int64, data string) types.EventEnvelope {
	t.Helper()
	if data == "" {
		data = "{}"
	}
	body := fmt.Sprintf(`{"v":1,"node":%q,"seq":%d,"type":%q,"t_unix":%d,"t_ms":1234,"data":%s}`,
		node, seq, evtType, tUnix, data)
	sig, err := pgcrypto.SignEventECDSA(priv, body)
	if err != nil {
		t.Fatal(err)
	}
	return types.EventEnvelope{Body: body, Sig: sig}
}

func TestGatewayRulesAndBundleExport(t *testing.T) {
	store := kvclient.NewMemoryStore()
	gw, _ := newTestGateway(t, store)
	sPriv := registerTestECDSADevice(t, gw, "sentinel-01", "sentinel")
	gPriv := registerTestECDSADevice(t, gw, "guard-01", "guardpost")

	now := time.Now().Unix()

	// 1. Normal event
	env1 := signEnv(t, sPriv, "sentinel-01", 1, types.EventDeauthAlert, now, `{"state":"ALERT","count":37,"window_s":5,"channel":6}`)
	res1, err := gw.IngestEvent(env1)
	if err != nil || res1.Idx != 1 {
		t.Fatalf("ingest 1 failed: %+v err=%v", res1, err)
	}

	// 2. Replay rejection
	if _, err := gw.IngestEvent(env1); !errors.Is(err, ErrReplayDetected) {
		t.Fatalf("expected ErrReplayDetected, got %v", err)
	}

	// 3. Forged signature rejection
	badEnv := env1
	badEnv.Body = `{"v":1,"node":"sentinel-01","seq":2,"type":"heartbeat","t_unix":` + fmt.Sprintf("%d", now) + `,"t_ms":1}`
	if _, err := gw.IngestEvent(badEnv); !errors.Is(err, ErrInvalidSig) {
		t.Fatalf("expected ErrInvalidSig, got %v", err)
	}

	// 4. Unregistered node rejection
	unregEnv := signEnv(t, sPriv, "rogue-99", 1, types.EventHeartbeat, now, "")
	if _, err := gw.IngestEvent(unregEnv); !errors.Is(err, ErrUnregistered) {
		t.Fatalf("expected ErrUnregistered, got %v", err)
	}

	// 5. Gap recording when seq jumps from 1 to 5
	envGap := signEnv(t, sPriv, "sentinel-01", 5, types.EventHeartbeat, now, `{"temp_c":26.4}`)
	resGap, err := gw.IngestEvent(envGap)
	if err != nil || !resGap.GapRecorded || resGap.Idx != 3 {
		t.Fatalf("expected gap at idx 2 and event at idx 3, got %+v err=%v", resGap, err)
	}

	// 6. Clock skew flagged when t_unix is 1 hour in the past
	envSkew := signEnv(t, gPriv, "guard-01", 1, types.EventCheckIn, now-3600, `{"tag":"AA11BB22"}`)
	resSkew, err := gw.IngestEvent(envSkew)
	if err != nil || !resSkew.ClockSkew || resSkew.Idx != 4 {
		t.Fatalf("expected ClockSkew=true at idx 4, got %+v err=%v", resSkew, err)
	}

	// 7. Correlation should have opened attack_during_access incident
	incs := gw.corr.List()
	if len(incs) != 1 || incs[0].Rule != "attack_during_access" {
		t.Fatalf("expected attack_during_access incident, got %+v", incs)
	}
	bundle, err := gw.ExportIncidentBundle(incs[0].ID)
	if err != nil {
		t.Fatalf("export bundle failed: %v", err)
	}
	if len(bundle.Events) != 2 || bundle.Checkpoint.Size < 4 {
		t.Fatalf("unexpected bundle contents: events=%d ckptSize=%d", len(bundle.Events), bundle.Checkpoint.Size)
	}
}

func TestGatewayCrashRecoveryBeforeHead(t *testing.T) {
	store := kvclient.NewMemoryStore()
	pub, privPEM, _ := pgcrypto.GenerateEd25519()
	priv, _ := pgcrypto.ParseEd25519PrivateKey(privPEM)

	crashErr := errors.New("simulated power loss before head write")
	gw1, err := New(Config{
		Store:                store,
		GatewayPrivKey:       priv,
		GatewayPubKeyB64:     pub,
		BeforeHeadCommitHook: nil,
	})
	if err != nil {
		t.Fatal(err)
	}
	sPriv := registerTestECDSADevice(t, gw1, "sentinel-01", "sentinel")
	now := time.Now().Unix()

	if _, err := gw1.IngestEvent(signEnv(t, sPriv, "sentinel-01", 1, types.EventHeartbeat, now, "")); err != nil {
		t.Fatal(err)
	}

	// Arm simulated crash right before writing "head" for event #2
	gw1.cfg.BeforeHeadCommitHook = func(idx uint64) error {
		if idx == 2 {
			return crashErr
		}
		return nil
	}
	if _, err := gw1.IngestEvent(signEnv(t, sPriv, "sentinel-01", 2, types.EventDeauthAlert, now, `{"state":"ALERT"}`)); !errors.Is(err, crashErr) {
		t.Fatalf("expected simulated crash error, got %v", err)
	}

	// Restart gateway on same store (no hook)
	gw2, err := New(Config{
		Store:            store,
		GatewayPrivKey:   priv,
		GatewayPubKeyB64: pub,
	})
	if err != nil {
		t.Fatalf("restart failed: %v", err)
	}
	if gw2.Head() != 2 {
		t.Fatalf("expected recovered head=2, got %d", gw2.Head())
	}
	// Re-sending seq 2 must be rejected as replay (no duplicates!)
	if _, err := gw2.IngestEvent(signEnv(t, sPriv, "sentinel-01", 2, types.EventDeauthAlert, now, `{"state":"ALERT"}`)); !errors.Is(err, ErrReplayDetected) {
		t.Fatalf("expected replay rejection for recovered seq 2, got %v", err)
	}
	// Next seq 3 commits cleanly at idx 3
	res3, err := gw2.IngestEvent(signEnv(t, sPriv, "sentinel-01", 3, types.EventHeartbeat, now, ""))
	if err != nil || res3.Idx != 3 {
		t.Fatalf("expected idx 3 after recovery, got %+v err=%v", res3, err)
	}
	rawHead, _ := store.Get("head")
	if rawHead != "3" {
		t.Fatalf("expected head=3 in store, got %q", rawHead)
	}
	_ = json.Valid
}
