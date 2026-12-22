package attacks

import (
	"bytes"
	"crypto/ecdsa"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"proofgrid/correlator"
	"proofgrid/gateway"
	"proofgrid/internal/kvclient"
	"proofgrid/internal/pgcrypto"
	"proofgrid/internal/types"
	"proofgrid/simulator"
	"proofgrid/verifier"
)

func freePort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return port
}

func buildKVNodeBinary(t *testing.T) string {
	t.Helper()
	bin := filepath.Join(t.TempDir(), "kvnode.exe")
	cmd := exec.Command("go", "build", "-o", bin, "./cmd/kvnode")
	cmd.Dir = filepath.Join("..", "..", "raftkv")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("build kvnode: %v\n%s", err, string(out))
	}
	return bin
}

func startRealRaftCluster(t *testing.T, kvBin string, fsync bool) (*gateway.ClusterSupervisor, *kvclient.Client, []gateway.RaftNodeSpec) {
	t.Helper()
	dataRoot := t.TempDir()
	h0, h1, h2 := freePort(t), freePort(t), freePort(t)
	r0, r1, r2 := freePort(t), freePort(t), freePort(t)

	specs := []gateway.RaftNodeSpec{
		{
			ID:       "n0",
			HTTPAddr: fmt.Sprintf("127.0.0.1:%d", h0),
			RaftAddr: fmt.Sprintf("127.0.0.1:%d", r0),
			Peers:    fmt.Sprintf("n1=127.0.0.1:%d,n2=127.0.0.1:%d", r1, r2),
			DataDir:  filepath.Join(dataRoot, "n0"),
		},
		{
			ID:       "n1",
			HTTPAddr: fmt.Sprintf("127.0.0.1:%d", h1),
			RaftAddr: fmt.Sprintf("127.0.0.1:%d", r1),
			Peers:    fmt.Sprintf("n0=127.0.0.1:%d,n2=127.0.0.1:%d", r0, r2),
			DataDir:  filepath.Join(dataRoot, "n1"),
		},
		{
			ID:       "n2",
			HTTPAddr: fmt.Sprintf("127.0.0.1:%d", h2),
			RaftAddr: fmt.Sprintf("127.0.0.1:%d", r2),
			Peers:    fmt.Sprintf("n0=127.0.0.1:%d,n1=127.0.0.1:%d", r0, r1),
			DataDir:  filepath.Join(dataRoot, "n2"),
		},
	}

	sup := gateway.NewClusterSupervisor(kvBin, dataRoot, specs, fsync)
	if err := sup.StartAll(); err != nil {
		t.Fatalf("start raft cluster: %v", err)
	}
	t.Cleanup(sup.StopAll)

	kvc := kvclient.NewClient([]string{
		"http://" + specs[0].HTTPAddr,
		"http://" + specs[1].HTTPAddr,
		"http://" + specs[2].HTTPAddr,
	})
	// Wait for leader election
	deadline := time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline) {
		for _, st := range kvc.ClusterStatus() {
			if st.Online && st.Role == "leader" {
				return sup, kvc, specs
			}
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatal("raft cluster did not elect a leader in time")
	return nil, nil, nil
}

func startTestGateway(t *testing.T, store kvclient.Store, kvc *kvclient.Client, sup *gateway.ClusterSupervisor) (*gateway.Gateway, string, string) {
	t.Helper()
	gwPub, gwPrivPEM, err := pgcrypto.GenerateEd25519()
	if err != nil {
		t.Fatal(err)
	}
	gwPriv, err := pgcrypto.ParseEd25519PrivateKey(gwPrivPEM)
	if err != nil {
		t.Fatal(err)
	}
	gw, err := gateway.New(gateway.Config{
		Store:            store,
		KVClient:         kvc,
		Supervisor:       sup,
		GatewayPrivKey:   gwPriv,
		GatewayPubKeyB64: gwPub,
		CorrelatorCfg:    correlator.DefaultConfig(),
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(gw.Close)

	srv := httptest.NewServer(gw.Handler()) // listening before it returns
	t.Cleanup(srv.Close)

	return gw, srv.URL, gwPrivPEM
}

func newECDSADevice(t *testing.T, gw *gateway.Gateway, node, role string) *ecdsa.PrivateKey {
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
		Node: node, Role: role, Alg: types.AlgECDSAP256, PubKey: pub, Status: "active",
	}); err != nil {
		t.Fatal(err)
	}
	return priv
}

func postEvent(t *testing.T, gwURL string, priv *ecdsa.PrivateKey, node string, seq uint64, evtType string, tUnix int64, dataJSON string) (int, []byte) {
	t.Helper()
	if dataJSON == "" {
		dataJSON = "{}"
	}
	body := fmt.Sprintf(`{"v":1,"node":%q,"seq":%d,"type":%q,"t_unix":%d,"t_ms":1000,"data":%s}`,
		node, seq, evtType, tUnix, dataJSON)
	sig, err := pgcrypto.SignEventECDSA(priv, body)
	if err != nil {
		t.Fatal(err)
	}
	envBytes, _ := json.Marshal(types.EventEnvelope{Body: body, Sig: sig})
	resp, err := http.Post(gwURL+"/api/events", "application/json", bytes.NewReader(envBytes))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, b
}

// TestAttackSuiteCases1To4And8 verifies Tamper, Replay, Forgery/Unregistered, Gap, and Clock Skew end-to-end.
func TestAttackSuiteCases1To4And8(t *testing.T) {
	kvBin := buildKVNodeBinary(t)
	sup, kvc, _ := startRealRaftCluster(t, kvBin, false)
	gw, gwURL, _ := startTestGateway(t, kvc, kvc, sup)

	sPriv := newECDSADevice(t, gw, "sentinel-01", "sentinel")
	gPriv := newECDSADevice(t, gw, "guard-01", "guardpost")
	now := time.Now().Unix()

	// Case 1 + normal correlation: send deauth ALERT + check_in, export bundle, verify PASS, tamper 1 byte -> FAIL
	code, _ := postEvent(t, gwURL, sPriv, "sentinel-01", 1, types.EventDeauthAlert, now, `{"state":"ALERT","count":45}`)
	if code != http.StatusCreated {
		t.Fatalf("expected 201, got %d", code)
	}
	code, _ = postEvent(t, gwURL, gPriv, "guard-01", 1, types.EventCheckIn, now, `{"tag":"04A1B2C3"}`)
	if code != http.StatusCreated {
		t.Fatalf("expected 201, got %d", code)
	}

	incsResp, err := http.Get(gwURL + "/api/incidents")
	if err != nil {
		t.Fatal(err)
	}
	var incsWrap struct {
		Incidents []types.Incident `json:"incidents"`
	}
	_ = json.NewDecoder(incsResp.Body).Decode(&incsWrap)
	_ = incsResp.Body.Close()
	if len(incsWrap.Incidents) == 0 {
		t.Fatal("expected attack_during_access incident")
	}

	bResp, err := http.Get(gwURL + "/api/incidents/" + incsWrap.Incidents[0].ID + "/bundle")
	if err != nil {
		t.Fatal(err)
	}
	var bundle types.EvidenceBundle
	_ = json.NewDecoder(bResp.Body).Decode(&bundle)
	_ = bResp.Body.Close()

	trust := gw.BuildTrustFile()
	if rep := verifier.VerifyBundle(bundle, trust); !rep.OverallPass {
		t.Fatalf("Case 1 baseline bundle should PASS: %+v", rep)
	}
	tampered := bundle
	tb := []byte(tampered.Events[0].Event.Body)
	tb[len(tb)-3] ^= 0x01
	tampered.Events[0].Event.Body = string(tb)
	if rep := verifier.VerifyBundle(tampered, trust); rep.OverallPass {
		t.Fatal("Case 1 FAIL: verifier accepted 1-byte tampered event")
	}
	t.Log("Case 1 (1-byte tamper -> verifier FAIL): PASS")

	// Case 2: Replay an old valid message -> gateway must reject (409)
	code, _ = postEvent(t, gwURL, sPriv, "sentinel-01", 1, types.EventDeauthAlert, now, `{"state":"ALERT","count":45}`)
	if code != http.StatusConflict {
		t.Fatalf("Case 2 expected 409 Conflict on replay, got %d", code)
	}
	t.Log("Case 2 (Replay rejected by gateway): PASS")

	// Case 3a: Forged signature -> reject (401)
	forgedBody := fmt.Sprintf(`{"v":1,"node":"sentinel-01","seq":2,"type":"heartbeat","t_unix":%d,"t_ms":1000}`, now)
	badEnv, _ := json.Marshal(types.EventEnvelope{Body: forgedBody, Sig: "AAAAinvalidSignature=="})
	resp, err := http.Post(gwURL+"/api/events", "application/json", bytes.NewReader(badEnv))
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("Case 3a expected 401 on forged signature, got %d", resp.StatusCode)
	}

	// Case 3b: Unregistered node -> reject (403)
	code, _ = postEvent(t, gwURL, sPriv, "rogue-node", 1, types.EventHeartbeat, now, "")
	if code != http.StatusForbidden {
		t.Fatalf("Case 3b expected 403 on unregistered node, got %d", code)
	}
	t.Log("Case 3 (Forged sig + unregistered node rejected): PASS")

	// Case 4: Skipped seq -> gap event recorded
	code, resBytes := postEvent(t, gwURL, sPriv, "sentinel-01", 5, types.EventHeartbeat, now, `{"temp_c":25.2}`)
	if code != http.StatusCreated {
		t.Fatalf("Case 4 expected 201, got %d", code)
	}
	var resGap gateway.IngestResult
	_ = json.Unmarshal(resBytes, &resGap)
	if !resGap.GapRecorded {
		t.Fatalf("Case 4 expected GapRecorded=true, got %+v", resGap)
	}
	t.Log("Case 4 (Skipped seq records gap event): PASS")

	// Case 8: Clock skew on device -> flagged, order still monotonic & correct
	prevIdx := resGap.Idx
	code, resSkewBytes := postEvent(t, gwURL, sPriv, "sentinel-01", 6, types.EventHeartbeat, now-7200, `{"temp_c":25.3}`)
	if code != http.StatusCreated {
		t.Fatalf("Case 8 expected 201, got %d", code)
	}
	var resSkew gateway.IngestResult
	_ = json.Unmarshal(resSkewBytes, &resSkew)
	if !resSkew.ClockSkew || resSkew.Idx != prevIdx+1 {
		t.Fatalf("Case 8 expected ClockSkew=true and idx=%d, got %+v", prevIdx+1, resSkew)
	}
	t.Log("Case 8 (Clock skew flagged, monotonic order preserved): PASS")
}

// TestAttackCase5KillLeaderMidIngestion verifies zero acknowledged event loss when RaftKV leader is killed mid-run.
func TestAttackCase5KillLeaderMidIngestion(t *testing.T) {
	kvBin := buildKVNodeBinary(t)
	sup, kvc, _ := startRealRaftCluster(t, kvBin, false)
	gw, gwURL, _ := startTestGateway(t, kvc, kvc, sup)
	priv := newECDSADevice(t, gw, "sentinel-leader-test", "sentinel")

	const totalEvents = 120
	var acked atomic.Int64
	var killOnce sync.Once
	killedLeader := ""

	for seq := uint64(1); seq <= totalEvents; seq++ {
		if seq == 45 {
			killOnce.Do(func() {
				for _, st := range kvc.ClusterStatus() {
					if st.Online && st.Role == "leader" {
						killedLeader = st.ID
						if err := sup.KillNode(st.ID); err != nil {
							t.Fatalf("kill leader %s: %v", st.ID, err)
						}
						break
					}
				}
			})
		}
		code, _ := postEvent(t, gwURL, priv, "sentinel-leader-test", seq, types.EventHeartbeat, time.Now().Unix(), `{"temp_c":24.9}`)
		if code != http.StatusCreated {
			t.Fatalf("event seq=%d failed during leader failover with status %d", seq, code)
		}
		acked.Add(1)
	}

	if killedLeader == "" {
		t.Fatal("failed to identify and kill leader")
	}
	if gw.Head() != uint64(acked.Load()) {
		t.Fatalf("expected head=%d, got %d", acked.Load(), gw.Head())
	}
	rawHead, err := kvc.Get("head")
	if err != nil || rawHead != fmt.Sprintf("%d", totalEvents) {
		t.Fatalf("expected RaftKV head=%d, got %q err=%v", totalEvents, rawHead, err)
	}
	t.Logf("Case 5 (Killed leader %s mid-ingestion of %d events; 0 lost): PASS", killedLeader, totalEvents)
}

// TestAttackCase6PartitionAndHeal verifies a partitioned RaftKV follower heals and converges.
func TestAttackCase6PartitionAndHeal(t *testing.T) {
	kvBin := buildKVNodeBinary(t)
	dataRoot := t.TempDir()

	// Put a toggleable proxy in front of n2's Raft RPC port so we can drop traffic cleanly.
	h0, h1, h2 := freePort(t), freePort(t), freePort(t)
	r0, r1, r2Real, r2Proxy := freePort(t), freePort(t), freePort(t), freePort(t)

	var partitioned atomic.Bool
	targetURL, _ := url.Parse(fmt.Sprintf("http://127.0.0.1:%d", r2Real))
	rp := httputil.NewSingleHostReverseProxy(targetURL)
	proxySrv := &http.Server{
		Addr: fmt.Sprintf("127.0.0.1:%d", r2Proxy),
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if partitioned.Load() {
				http.Error(w, "network partitioned", http.StatusGatewayTimeout)
				return
			}
			rp.ServeHTTP(w, r)
		}),
	}
	go func() { _ = proxySrv.ListenAndServe() }()
	t.Cleanup(func() { _ = proxySrv.Close() })

	specs := []gateway.RaftNodeSpec{
		{ID: "n0", HTTPAddr: fmt.Sprintf("127.0.0.1:%d", h0), RaftAddr: fmt.Sprintf("127.0.0.1:%d", r0),
			Peers: fmt.Sprintf("n1=127.0.0.1:%d,n2=127.0.0.1:%d", r1, r2Proxy), DataDir: filepath.Join(dataRoot, "n0")},
		{ID: "n1", HTTPAddr: fmt.Sprintf("127.0.0.1:%d", h1), RaftAddr: fmt.Sprintf("127.0.0.1:%d", r1),
			Peers: fmt.Sprintf("n0=127.0.0.1:%d,n2=127.0.0.1:%d", r0, r2Proxy), DataDir: filepath.Join(dataRoot, "n1")},
		{ID: "n2", HTTPAddr: fmt.Sprintf("127.0.0.1:%d", h2), RaftAddr: fmt.Sprintf("127.0.0.1:%d", r2Real),
			Peers: fmt.Sprintf("n0=127.0.0.1:%d,n1=127.0.0.1:%d", r0, r1), DataDir: filepath.Join(dataRoot, "n2")},
	}
	sup := gateway.NewClusterSupervisor(kvBin, dataRoot, specs, false)
	if err := sup.StartAll(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(sup.StopAll)

	kvc := kvclient.NewClient([]string{
		"http://" + specs[0].HTTPAddr,
		"http://" + specs[1].HTTPAddr,
		"http://" + specs[2].HTTPAddr,
	})

	// Wait for leader (if n2 happened to be leader, partition makes n0/n1 elect)
	time.Sleep(800 * time.Millisecond)

	// Partition n2
	partitioned.Store(true)
	for i := 1; i <= 25; i++ {
		if err := kvc.Put(fmt.Sprintf("part-key-%d", i), fmt.Sprintf("val-%d", i)); err != nil {
			t.Fatalf("majority put %d failed during partition: %v", i, err)
		}
	}

	// Heal n2
	partitioned.Store(false)
	deadline := time.Now().Add(6 * time.Second)
	converged := false
	for time.Now().Before(deadline) {
		statuses := kvc.ClusterStatus()
		var maxApplied uint64
		n2Applied := uint64(0)
		allUp := true
		for _, st := range statuses {
			if !st.Online {
				allUp = false
				continue
			}
			if st.Applied > maxApplied {
				maxApplied = st.Applied
			}
			if st.ID == "n2" {
				n2Applied = st.Applied
			}
		}
		if allUp && maxApplied >= 25 && n2Applied == maxApplied {
			converged = true
			break
		}
		time.Sleep(150 * time.Millisecond)
	}
	if !converged {
		t.Fatalf("Case 6 cluster did not converge after heal: %+v", kvc.ClusterStatus())
	}
	t.Log("Case 6 (Partition one node, write majority, heal -> cluster converges): PASS")
}

// TestAttackCase7KillGatewayMidWrite verifies real RaftKV + Gateway crash before head commit repairs without duplicates.
func TestAttackCase7KillGatewayMidWrite(t *testing.T) {
	kvBin := buildKVNodeBinary(t)
	sup, kvc, _ := startRealRaftCluster(t, kvBin, false)

	gwPub, gwPrivPEM, _ := pgcrypto.GenerateEd25519()
	gwPriv, _ := pgcrypto.ParseEd25519PrivateKey(gwPrivPEM)

	crashErr := fmt.Errorf("gateway killed mid-write")
	gw1, err := gateway.New(gateway.Config{
		Store:            kvc,
		KVClient:         kvc,
		Supervisor:       sup,
		GatewayPrivKey:   gwPriv,
		GatewayPubKeyB64: gwPub,
		BeforeHeadCommitHook: func(idx uint64) error {
			if idx == 2 {
				return crashErr
			}
			return nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	priv := newECDSADevice(t, gw1, "sentinel-crash", "sentinel")

	now := time.Now().Unix()
	body1 := fmt.Sprintf(`{"v":1,"node":"sentinel-crash","seq":1,"type":"heartbeat","t_unix":%d,"t_ms":10}`, now)
	sig1, _ := pgcrypto.SignEventECDSA(priv, body1)
	if _, err := gw1.IngestEvent(types.EventEnvelope{Body: body1, Sig: sig1}); err != nil {
		t.Fatal(err)
	}

	body2 := fmt.Sprintf(`{"v":1,"node":"sentinel-crash","seq":2,"type":"deauth_alert","t_unix":%d,"t_ms":20,"data":{"state":"ALERT"}}`, now)
	sig2, _ := pgcrypto.SignEventECDSA(priv, body2)
	if _, err := gw1.IngestEvent(types.EventEnvelope{Body: body2, Sig: sig2}); err == nil {
		t.Fatal("expected mid-write crash error on event 2")
	}
	gw1.Close()

	// Restart new gateway instance against the same 3-node RaftKV cluster
	gw2, err := gateway.New(gateway.Config{
		Store:            kvc,
		KVClient:         kvc,
		Supervisor:       sup,
		GatewayPrivKey:   gwPriv,
		GatewayPubKeyB64: gwPub,
	})
	if err != nil {
		t.Fatalf("gateway restart failed: %v", err)
	}
	defer gw2.Close()

	if gw2.Head() != 2 {
		t.Fatalf("Case 7 expected repaired head=2, got %d", gw2.Head())
	}
	// Retry seq=2 -> must reject duplicate
	if _, err := gw2.IngestEvent(types.EventEnvelope{Body: body2, Sig: sig2}); err == nil {
		t.Fatal("Case 7 expected replay rejection for seq 2 after restart")
	}
	t.Log("Case 7 (Gateway killed mid-write, restarted -> head repaired, no duplicates): PASS")
}

// TestAttackCase9LoadTest100Nodes measures 100 simulated nodes throughput and p95 latency.
func TestAttackCase9LoadTest100Nodes(t *testing.T) {
	kvBin := buildKVNodeBinary(t)
	sup, kvc, _ := startRealRaftCluster(t, kvBin, false)
	_, gwURL, _ := startTestGateway(t, kvc, kvc, sup)

	rep, err := simulator.Run(simulator.Config{
		GatewayURL: gwURL,
		Nodes:      100,
		EventsEach: 5, // 500 ECDSA-signed events across 100 concurrent simulated nodes
		Interval:   0,
		Alg:        types.AlgECDSAP256,
		Scenario:   "normal",
	})
	if err != nil {
		t.Fatalf("load test failed: %v", err)
	}
	if rep.TotalFailed > 0 || rep.TotalOK != 500 {
		t.Fatalf("expected 500/500 events OK, got ok=%d failed=%d", rep.TotalOK, rep.TotalFailed)
	}
	t.Logf("Case 9 (100 simulated nodes, %d ECDSA events): throughput=%.1f events/s, p50=%.2f ms, p95=%.2f ms, max=%.2f ms",
		rep.TotalOK, rep.EventsPerS, rep.P50Ms, rep.P95Ms, rep.MaxMs)

	// Optional: write measured benchmark snapshot to temp/env if requested
	_ = os.Getenv("PROOFGRID_WRITE_BENCH")
}
