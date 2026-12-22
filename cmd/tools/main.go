package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"

	"proofgrid/internal/types"
	"proofgrid/tools"
)

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	switch os.Args[1] {
	case "keygen":
		fs := flag.NewFlagSet("keygen", flag.ExitOnError)
		keysDir := fs.String("keys", "keys", "Output directory for keys and trust.json")
		force := fs.Bool("force", false, "Overwrite existing gateway key")
		alg := fs.String("alg", types.AlgECDSAP256, "Device signing algorithm (ecdsa-p256 | hmac-sha256)")
		_ = fs.Parse(os.Args[2:])

		specs := []types.DeviceRecord{
			{Node: "sentinel-01", Role: "sentinel", Alg: *alg},
			{Node: "guard-01", Role: "guardpost", Alg: *alg},
		}
		trust, err := tools.InitWorkspaceKeys(*keysDir, specs, *force)
		if err != nil {
			log.Fatal(err)
		}
		fmt.Printf("Generated keys in %s (gateway + %d devices). trust.json ready.\n", *keysDir, len(trust.Devices))
		if pemBytes, err := os.ReadFile(filepath.Join(*keysDir, "sentinel-01.key")); err == nil {
			fmt.Println("\n--- Paste sentinel-01.key into firmware/sentinel/secrets.h (DEVICE_PRIV_KEY_PEM) ---")
			fmt.Println(string(pemBytes))
		}

	case "register":
		fs := flag.NewFlagSet("register", flag.ExitOnError)
		gwURL := fs.String("gateway", "http://127.0.0.1:8090", "Gateway base URL")
		keysDir := fs.String("keys", "keys", "Keys directory containing devices.json")
		_ = fs.Parse(os.Args[2:])

		raw, err := os.ReadFile(filepath.Join(*keysDir, "devices.json"))
		if err != nil {
			log.Fatal(err)
		}
		var devs []types.DeviceRecord
		if err := json.Unmarshal(raw, &devs); err != nil {
			log.Fatal(err)
		}
		for _, d := range devs {
			b, _ := json.Marshal(d)
			resp, err := http.Post(*gwURL+"/api/devices", "application/json", bytes.NewReader(b))
			if err != nil {
				log.Fatalf("register %s: %v", d.Node, err)
			}
			body, _ := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			if resp.StatusCode >= 300 {
				log.Fatalf("register %s failed (%d): %s", d.Node, resp.StatusCode, string(body))
			}
			fmt.Printf("Registered %s (%s)\n", d.Node, d.Alg)
		}

	case "trust":
		fs := flag.NewFlagSet("trust", flag.ExitOnError)
		gwURL := fs.String("gateway", "http://127.0.0.1:8090", "Gateway base URL")
		out := fs.String("out", "trust.json", "Output trust.json file")
		_ = fs.Parse(os.Args[2:])

		resp, err := http.Get(*gwURL + "/api/trust")
		if err != nil {
			log.Fatal(err)
		}
		defer resp.Body.Close()
		b, err := io.ReadAll(resp.Body)
		if err != nil {
			log.Fatal(err)
		}
		if err := os.WriteFile(*out, b, 0o644); err != nil {
			log.Fatal(err)
		}
		fmt.Printf("Wrote %s (%d bytes)\n", *out, len(b))

	default:
		usage()
		os.Exit(2)
	}
}

func usage() {
	fmt.Println("ProofGrid tools:")
	fmt.Println("  tools keygen   [--keys keys] [--alg ecdsa-p256|hmac-sha256] [--force]")
	fmt.Println("  tools register [--gateway http://127.0.0.1:8090] [--keys keys]")
	fmt.Println("  tools trust    [--gateway http://127.0.0.1:8090] [--out trust.json]")
}
