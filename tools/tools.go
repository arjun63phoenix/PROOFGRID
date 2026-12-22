package tools

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"proofgrid/internal/pgcrypto"
	"proofgrid/internal/types"
)

// InitWorkspaceKeys creates gateway Ed25519 keys, device ECDSA P-256 keys,
// devices.json, and trust.json inside keysDir (non-destructive if force==false).
func InitWorkspaceKeys(keysDir string, nodeSpecs []types.DeviceRecord, force bool) (*types.TrustFile, error) {
	if err := os.MkdirAll(keysDir, 0o755); err != nil {
		return nil, err
	}
	gwPrivPath := filepath.Join(keysDir, "gateway.key")
	gwPubPath := filepath.Join(keysDir, "gateway.pub")

	var gwPub string
	if !force {
		if b, err := os.ReadFile(gwPubPath); err == nil {
			gwPub = string(b)
		}
	}
	if gwPub == "" {
		var gwPrivPEM string
		var err error
		gwPub, gwPrivPEM, err = pgcrypto.GenerateEd25519()
		if err != nil {
			return nil, err
		}
		if err := os.WriteFile(gwPrivPath, []byte(gwPrivPEM), 0o600); err != nil {
			return nil, err
		}
		if err := os.WriteFile(gwPubPath, []byte(gwPub+"\n"), 0o644); err != nil {
			return nil, err
		}
	}

	devs := make([]types.DeviceRecord, 0, len(nodeSpecs))
	trust := &types.TrustFile{
		Version: 1,
		GatewayKey: types.TrustedKey{
			Node:   "gateway",
			Role:   "gateway",
			Alg:    types.AlgEd25519,
			PubKey: gwPub,
		},
		Devices: map[string]types.TrustedKey{},
	}

	now := time.Now().Unix()
	for _, spec := range nodeSpecs {
		alg := spec.Alg
		if alg == "" {
			alg = types.AlgECDSAP256
		}
		rec := types.DeviceRecord{
			Node:           spec.Node,
			Role:           spec.Role,
			Alg:            alg,
			RegisteredUnix: now,
			Status:         "active",
		}
		switch alg {
		case types.AlgECDSAP256:
			pub, privPEM, err := pgcrypto.GenerateECDSAP256()
			if err != nil {
				return nil, err
			}
			rec.PubKey = pub
			if err := os.WriteFile(filepath.Join(keysDir, spec.Node+".key"), []byte(privPEM), 0o600); err != nil {
				return nil, err
			}
			trust.Devices[spec.Node] = types.TrustedKey{
				Node:   spec.Node,
				Role:   spec.Role,
				Alg:    alg,
				PubKey: pub,
			}
		case types.AlgHMAC256:
			sec, err := pgcrypto.GenerateHMACSecret()
			if err != nil {
				return nil, err
			}
			rec.Secret = sec
			if err := os.WriteFile(filepath.Join(keysDir, spec.Node+".hmac"), []byte(sec+"\n"), 0o600); err != nil {
				return nil, err
			}
		default:
			return nil, fmt.Errorf("unsupported alg %q", alg)
		}
		devs = append(devs, rec)
	}

	bDevs, _ := json.MarshalIndent(devs, "", "  ")
	if err := os.WriteFile(filepath.Join(keysDir, "devices.json"), bDevs, 0o600); err != nil {
		return nil, err
	}
	bTrust, _ := json.MarshalIndent(trust, "", "  ")
	if err := os.WriteFile(filepath.Join(keysDir, "trust.json"), bTrust, 0o644); err != nil {
		return nil, err
	}
	return trust, nil
}
