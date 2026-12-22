package main

import (
	"crypto/ed25519"
	"encoding/json"
	"flag"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"proofgrid/correlator"
	"proofgrid/gateway"
	"proofgrid/internal/kvclient"
	"proofgrid/internal/pgcrypto"
	"proofgrid/internal/types"
)

func main() {
	listen := flag.String("listen", "127.0.0.1:8090", "Gateway + Dashboard HTTP listen address")
	raftAddrs := flag.String("raft-addrs", "http://127.0.0.1:8001,http://127.0.0.1:8002,http://127.0.0.1:8003", "Comma-separated RaftKV HTTP addresses")
	manageRaft := flag.Bool("manage-raft", false, "Spawn and supervise 3 local kvnode processes for Chaos panel")
	kvnodeBin := flag.String("kvnode-bin", filepath.Join("bin", "kvnode.exe"), "Path to kvnode binary when -manage-raft is true")
	dataDir := flag.String("data", "data", "Data directory for keys, trust.json, and raft logs")
	keysDir := flag.String("keys", "keys", "Directory containing gateway.key, gateway.pub, and devices.json")
	dashDir := flag.String("dashboard", "dashboard", "Directory containing dashboard HTML/CSS/JS")
	fsync := flag.Bool("fsync", true, "Enable RaftKV WAL fsync (when -manage-raft is true)")
	skewSec := flag.Int64("skew-sec", 180, "Clock skew threshold in seconds")
	flag.Parse()

	if err := os.MkdirAll(*dataDir, 0o755); err != nil {
		log.Fatal(err)
	}

	var sup *gateway.ClusterSupervisor
	if *manageRaft {
		specs := gateway.DefaultThreeNodeSpecs(*dataDir)
		sup = gateway.NewClusterSupervisor(*kvnodeBin, *dataDir, specs, *fsync)
		if err := sup.StartAll(); err != nil {
			log.Fatalf("failed to start raftkv cluster: %v", err)
		}
		defer sup.StopAll()
	}

	gwPriv, gwPubB64, seedDevs, err := loadOrInitKeys(*keysDir)
	if err != nil {
		log.Fatalf("keys init: %v", err)
	}

	addrs := strings.Split(*raftAddrs, ",")
	kvc := kvclient.NewClient(addrs)

	gw, err := gateway.New(gateway.Config{
		ListenAddr:       *listen,
		Store:            kvc,
		KVClient:         kvc,
		Supervisor:       sup,
		GatewayPrivKey:   gwPriv,
		GatewayPubKeyB64: gwPubB64,
		SkewThresholdSec: *skewSec,
		CorrelatorCfg:    correlator.DefaultConfig(),
		DashboardDir:     *dashDir,
	})
	if err != nil {
		log.Fatalf("gateway init: %v", err)
	}

	for _, dev := range seedDevs {
		if err := gw.RegisterDevice(dev); err != nil {
			log.Printf("warning: seed device %s skipped: %v", dev.Node, err)
		}
	}

	// Export trust.json for offline proofgrid-verify CLI
	trustBytes, _ := json.MarshalIndent(gw.BuildTrustFile(), "", "  ")
	trustPath := filepath.Join(*dataDir, "trust.json")
	if err := os.WriteFile(trustPath, trustBytes, 0o644); err != nil {
		log.Printf("warning: failed writing %s: %v", trustPath, err)
	}

	gw.StartBackground()
	defer gw.Close()

	srv := &http.Server{
		Addr:              *listen,
		Handler:           gw.Handler(),
		ReadHeaderTimeout: 5 * time.Second,
	}

	go func() {
		sigCh := make(chan os.Signal, 1)
		signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
		<-sigCh
		log.Println("[gateway] shutting down...")
		_ = srv.Close()
		if sup != nil {
			sup.StopAll()
		}
		os.Exit(0)
	}()

	log.Printf("ProofGrid Gateway + Dashboard listening on http://%s (head=%d, trust=%s)", *listen, gw.Head(), trustPath)
	if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		log.Fatal(err)
	}
}

func loadOrInitKeys(keysDir string) (ed25519.PrivateKey, string, []types.DeviceRecord, error) {
	if err := os.MkdirAll(keysDir, 0o755); err != nil {
		return nil, "", nil, err
	}
	privPath := filepath.Join(keysDir, "gateway.key")
	pubPath := filepath.Join(keysDir, "gateway.pub")

	var priv ed25519.PrivateKey
	var pubB64 string
	if rawPriv, err := os.ReadFile(privPath); err == nil {
		p, err := pgcrypto.ParseEd25519PrivateKey(string(rawPriv))
		if err != nil {
			return nil, "", nil, err
		}
		priv = p
		rawPub, err := os.ReadFile(pubPath)
		if err != nil {
			return nil, "", nil, err
		}
		pubB64 = strings.TrimSpace(string(rawPub))
	} else {
		var privPEM string
		pubB64, privPEM, err = pgcrypto.GenerateEd25519()
		if err != nil {
			return nil, "", nil, err
		}
		priv, err = pgcrypto.ParseEd25519PrivateKey(privPEM)
		if err != nil {
			return nil, "", nil, err
		}
		if err := os.WriteFile(privPath, []byte(privPEM), 0o600); err != nil {
			return nil, "", nil, err
		}
		if err := os.WriteFile(pubPath, []byte(pubB64+"\n"), 0o644); err != nil {
			return nil, "", nil, err
		}
	}

	devPath := filepath.Join(keysDir, "devices.json")
	var devs []types.DeviceRecord
	if rawDevs, err := os.ReadFile(devPath); err == nil {
		_ = json.Unmarshal(rawDevs, &devs)
	} else {
		// Auto-provision default sentinel-01 & guard-01 ECDSA P-256 keys for quickstart
		for _, spec := range []struct {
			node string
			role string
		}{
			{"sentinel-01", "sentinel"},
			{"guard-01", "guardpost"},
		} {
			dPub, dPrivPEM, err := pgcrypto.GenerateECDSAP256()
			if err != nil {
				return nil, "", nil, err
			}
			_ = os.WriteFile(filepath.Join(keysDir, spec.node+".key"), []byte(dPrivPEM), 0o600)
			devs = append(devs, types.DeviceRecord{
				Node:           spec.node,
				Role:           spec.role,
				Alg:            types.AlgECDSAP256,
				PubKey:         dPub,
				RegisteredUnix: time.Now().Unix(),
				Status:         "active",
			})
		}
		b, _ := json.MarshalIndent(devs, "", "  ")
		_ = os.WriteFile(devPath, b, 0o600)
	}
	return priv, pubB64, devs, nil
}
