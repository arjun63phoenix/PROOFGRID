package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"

	"proofgrid/internal/types"
	"proofgrid/verifier"
)

func main() {
	trustPath := flag.String("trust", "trust.json", "Path to pinned public keys trust.json")
	jsonOut := flag.Bool("json", false, "Print full JSON report")
	flag.Parse()

	if flag.NArg() < 1 {
		fmt.Fprintln(os.Stderr, "Usage: proofgrid-verify [--trust trust.json] [--json] <bundle.json>")
		os.Exit(2)
	}
	bundlePath := flag.Arg(0)

	rawBundle, err := os.ReadFile(bundlePath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "FAIL: cannot read bundle %s: %v\n", bundlePath, err)
		os.Exit(1)
	}
	var bundle types.EvidenceBundle
	if err := json.Unmarshal(rawBundle, &bundle); err != nil {
		fmt.Fprintf(os.Stderr, "FAIL: invalid bundle JSON: %v\n", err)
		os.Exit(1)
	}

	rawTrust, err := os.ReadFile(*trustPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "FAIL: cannot read trust file %s: %v\n", *trustPath, err)
		os.Exit(1)
	}
	var trust types.TrustFile
	if err := json.Unmarshal(rawTrust, &trust); err != nil {
		fmt.Fprintf(os.Stderr, "FAIL: invalid trust JSON: %v\n", err)
		os.Exit(1)
	}

	rep := verifier.VerifyBundle(bundle, trust)

	if *jsonOut {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(rep)
	} else {
		fmt.Printf("Checkpoint #%d signature: %s\n", bundle.Checkpoint.Size, passFail(rep.CheckpointOK))
		if rep.ConsistencyOK != nil {
			fmt.Printf("Consistency proof: %s\n", passFail(*rep.ConsistencyOK))
		}
		for _, ev := range rep.Events {
			skewNote := ""
			if ev.ClockSkew {
				skewNote = " [CLOCK_SKEW_FLAGGED]"
			}
			fmt.Printf("Event idx=%d node=%s seq=%d type=%s: %s (sig=%s leaf=%s inclusion=%s)%s\n",
				ev.Idx, ev.Node, ev.Seq, ev.Type,
				passFail(ev.Pass), passFail(ev.SigOK), passFail(ev.LeafOK), passFail(ev.InclusionOK), skewNote)
			for _, e := range ev.Errors {
				fmt.Printf("  - error: %s\n", e)
			}
		}
		if len(rep.Gaps) > 0 {
			fmt.Println("Sequence gaps detected:")
			for _, g := range rep.Gaps {
				fmt.Printf("  - node=%s missing %d seq(s) between %d and %d\n", g.Node, g.MissingCount, g.PrevSeq, g.NextSeq)
			}
		}
		fmt.Printf("OVERALL: %s\n", rep.Summary)
	}

	if !rep.OverallPass {
		os.Exit(1)
	}
}

func passFail(ok bool) string {
	if ok {
		return "PASS"
	}
	return "FAIL"
}
