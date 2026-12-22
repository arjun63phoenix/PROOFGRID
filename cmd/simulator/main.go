package main

import (
	"flag"
	"fmt"
	"log"
	"time"

	"proofgrid/internal/types"
	"proofgrid/simulator"
)

func main() {
	gwURL := flag.String("gateway", "http://127.0.0.1:8090", "Gateway base URL")
	nodes := flag.Int("nodes", 50, "Number of simulated nodes")
	events := flag.Int("events", 10, "Events per node")
	interval := flag.Duration("interval", 50*time.Millisecond, "Delay between events per node (0 for max speed)")
	alg := flag.String("alg", types.AlgECDSAP256, "Signing algorithm: ecdsa-p256 | hmac-sha256")
	scenario := flag.String("scenario", "normal", "Scenario: normal | demo")
	flag.Parse()

	log.Printf("Starting ProofGrid fleet simulator: nodes=%d events/node=%d alg=%s scenario=%s", *nodes, *events, *alg, *scenario)
	rep, err := simulator.Run(simulator.Config{
		GatewayURL: *gwURL,
		Nodes:      *nodes,
		EventsEach: *events,
		Interval:   *interval,
		Alg:        *alg,
		Scenario:   *scenario,
	})
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("Simulator done: ok=%d failed=%d elapsed=%.2fs throughput=%.1f events/s p50=%.2fms p95=%.2fms max=%.2fms\n",
		rep.TotalOK, rep.TotalFailed, rep.ElapsedSec, rep.EventsPerS, rep.P50Ms, rep.P95Ms, rep.MaxMs)
}
