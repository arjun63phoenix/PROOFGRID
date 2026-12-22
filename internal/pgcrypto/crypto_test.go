package pgcrypto

import (
	"testing"

	"proofgrid/internal/types"
)

func TestECDSASignAndVerify(t *testing.T) {
	pub, privPEM, err := GenerateECDSAP256()
	if err != nil {
		t.Fatal(err)
	}
	priv, err := ParseECDSAPrivateKey(privPEM)
	if err != nil {
		t.Fatal(err)
	}
	body := `{"v":1,"node":"sentinel-01","seq":1,"type":"deauth_alert","t_unix":1765800000,"t_ms":1000}`
	sig, err := SignEventECDSA(priv, body)
	if err != nil {
		t.Fatal(err)
	}
	dev := types.DeviceRecord{Node: "sentinel-01", Alg: types.AlgECDSAP256, PubKey: pub, Status: "active"}
	if !VerifyDeviceSignature(dev, body, sig) {
		t.Fatal("expected valid ECDSA signature")
	}
	// 1-byte tamper
	tampered := `{"v":1,"node":"sentinel-01","seq":2,"type":"deauth_alert","t_unix":1765800000,"t_ms":1000}`
	if VerifyDeviceSignature(dev, tampered, sig) {
		t.Fatal("expected tampered body to fail verification")
	}
}

func TestHMACSignAndVerify(t *testing.T) {
	sec, err := GenerateHMACSecret()
	if err != nil {
		t.Fatal(err)
	}
	body := `{"v":1,"node":"sim-01","seq":1,"type":"heartbeat","t_unix":1765800000,"t_ms":500}`
	sig, err := SignEventHMAC(sec, body)
	if err != nil {
		t.Fatal(err)
	}
	dev := types.DeviceRecord{Node: "sim-01", Alg: types.AlgHMAC256, Secret: sec, Status: "active"}
	if !VerifyDeviceSignature(dev, body, sig) {
		t.Fatal("expected valid HMAC signature")
	}
	if VerifyDeviceSignature(dev, body+" ", sig) {
		t.Fatal("expected whitespace tamper to fail HMAC")
	}
}

func TestCheckpointEd25519(t *testing.T) {
	pubB64, privPEM, err := GenerateEd25519()
	if err != nil {
		t.Fatal(err)
	}
	priv, err := ParseEd25519PrivateKey(privPEM)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := ParseEd25519PublicKey(pubB64)
	if err != nil {
		t.Fatal(err)
	}
	root := "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	sig := SignCheckpointEd25519(priv, 50, root, 1765800060)
	ckpt := types.Checkpoint{Size: 50, Root: root, TUnix: 1765800060, Sig: sig, Alg: types.AlgEd25519}
	if !VerifyCheckpointEd25519(pub, ckpt) {
		t.Fatal("expected valid checkpoint signature")
	}
	ckpt.Size = 51
	if VerifyCheckpointEd25519(pub, ckpt) {
		t.Fatal("expected modified checkpoint size to fail")
	}
}
