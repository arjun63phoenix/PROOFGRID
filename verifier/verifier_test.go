package verifier

import (
	"testing"
	"time"

	"proofgrid/correlator"
	"proofgrid/gateway"
	"proofgrid/internal/kvclient"
	"proofgrid/internal/pgcrypto"
	"proofgrid/internal/types"
)

func TestVerifyBundlePassAndOneByteTamperFail(t *testing.T) {
	store := kvclient.NewMemoryStore()
	gwPub, gwPrivPEM, _ := pgcrypto.GenerateEd25519()
	gwPriv, _ := pgcrypto.ParseEd25519PrivateKey(gwPrivPEM)

	gw, err := gateway.New(gateway.Config{
		Store:            store,
		GatewayPrivKey:   gwPriv,
		GatewayPubKeyB64: gwPub,
		CorrelatorCfg:    correlator.DefaultConfig(),
	})
	if err != nil {
		t.Fatal(err)
	}

	dPub, dPrivPEM, _ := pgcrypto.GenerateECDSAP256()
	dPriv, _ := pgcrypto.ParseECDSAPrivateKey(dPrivPEM)
	if err := gw.RegisterDevice(types.DeviceRecord{
		Node: "sentinel-01", Role: "sentinel", Alg: types.AlgECDSAP256, PubKey: dPub, Status: "active",
	}); err != nil {
		t.Fatal(err)
	}

	now := time.Now().Unix()
	body := `{"v":1,"node":"sentinel-01","seq":1,"type":"deauth_alert","t_unix":` +
		`1765800000,"t_ms":500,"data":{"state":"ALERT","count":42}}`
	sig, _ := pgcrypto.SignEventECDSA(dPriv, body)
	_ = now
	if _, err := gw.IngestEvent(types.EventEnvelope{Body: body, Sig: sig}); err != nil {
		t.Fatal(err)
	}

	bundle, err := gw.ExportIdxsBundle(nil, []uint64{1})
	if err != nil {
		t.Fatal(err)
	}
	trust := gw.BuildTrustFile()

	rep := VerifyBundle(*bundle, trust)
	if !rep.OverallPass || !rep.CheckpointOK || len(rep.Events) != 1 || !rep.Events[0].Pass {
		t.Fatalf("expected clean PASS, got %+v", rep)
	}

	// Mutate 1 byte of stored event body
	tampered := *bundle
	b := []byte(tampered.Events[0].Event.Body)
	b[len(b)-3] ^= 0x01
	tampered.Events[0].Event.Body = string(b)

	repFail := VerifyBundle(tampered, trust)
	if repFail.OverallPass || repFail.Events[0].Pass {
		t.Fatalf("expected FAIL after 1-byte edit, got %+v", repFail)
	}
}
