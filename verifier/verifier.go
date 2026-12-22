package verifier

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"proofgrid/internal/merkle"
	"proofgrid/internal/pgcrypto"
	"proofgrid/internal/types"
)

// EventReport is the verification outcome for one event in the bundle.
type EventReport struct {
	Idx        uint64   `json:"idx"`
	Node       string   `json:"node"`
	Seq        uint64   `json:"seq"`
	Type       string   `json:"type"`
	Pass       bool     `json:"pass"`
	SigOK      bool     `json:"sig_ok"`
	InclusionOK bool    `json:"inclusion_ok"`
	LeafOK     bool     `json:"leaf_ok"`
	ClockSkew  bool     `json:"clock_skew"`
	Errors     []string `json:"errors,omitempty"`
}

// GapFinding records a sequence gap detected inside the bundle for a node.
type GapFinding struct {
	Node        string `json:"node"`
	PrevSeq     uint64 `json:"prev_seq"`
	NextSeq     uint64 `json:"next_seq"`
	MissingCount uint64 `json:"missing_count"`
}

// Report is the complete offline verification result.
type Report struct {
	OverallPass   bool          `json:"overall_pass"`
	CheckpointOK  bool          `json:"checkpoint_ok"`
	ConsistencyOK *bool         `json:"consistency_ok,omitempty"`
	Events        []EventReport `json:"events"`
	Gaps          []GapFinding  `json:"gaps,omitempty"`
	Summary       string        `json:"summary"`
}

// VerifyBundle runs all offline checks from Section 8 in strict order:
// 1. Each device signature against the pinned public key in trust.json.
// 2. Each Merkle inclusion proof against the checkpoint root.
// 3. The checkpoint signature against the pinned gateway Ed25519 public key.
// 4. Per-node seq continuity inside the bundle, reporting any gaps.
// Zero network access is used; only asymmetric public keys from trust.json are trusted.
func VerifyBundle(bundle types.EvidenceBundle, trust types.TrustFile) Report {
	rep := Report{
		OverallPass: true,
		Events:      make([]EventReport, 0, len(bundle.Events)),
	}

	gwPub, gwErr := pgcrypto.ParseEd25519PublicKey(trust.GatewayKey.PubKey)
	ckptRootBytes, rootErr := hex.DecodeString(strings.TrimSpace(bundle.Checkpoint.Root))

	// Step 3 (also required before trusting checkpoint root): verify checkpoint signature
	if gwErr == nil {
		rep.CheckpointOK = pgcrypto.VerifyCheckpointEd25519(gwPub, bundle.Checkpoint)
	}
	if !rep.CheckpointOK {
		rep.OverallPass = false
	}

	// Optional consistency proof check if bundled
	if bundle.ConsistencyProof != nil {
		cOK := false
		if gwErr == nil && pgcrypto.VerifyCheckpointEd25519(gwPub, bundle.ConsistencyProof.Older) {
			r1, e1 := hex.DecodeString(strings.TrimSpace(bundle.ConsistencyProof.Older.Root))
			if e1 == nil && rootErr == nil && len(r1) == sha256.Size && len(ckptRootBytes) == sha256.Size {
				proofBytes, pErr := decodeHexSlice(bundle.ConsistencyProof.Proof)
				if pErr == nil {
					cOK = merkle.VerifyConsistency(bundle.ConsistencyProof.Older.Size, bundle.Checkpoint.Size, r1, ckptRootBytes, proofBytes)
				}
			}
		}
		rep.ConsistencyOK = &cOK
		if !cOK {
			rep.OverallPass = false
		}
	}

	nodeSeqs := map[string][]uint64{}

	for _, be := range bundle.Events {
		ev := be.Event
		er := EventReport{
			Idx:       ev.Idx,
			Node:      ev.Node,
			Seq:       ev.Seq,
			Type:      ev.Type,
			ClockSkew: ev.ClockSkew,
		}

		// Parse body to check consistency with wrapper fields
		var parsedBody types.EventBody
		if err := json.Unmarshal([]byte(ev.Body), &parsedBody); err != nil {
			er.Errors = append(er.Errors, "malformed event body JSON")
		} else {
			if parsedBody.Node != ev.Node || parsedBody.Seq != ev.Seq || parsedBody.Type != ev.Type {
				er.Errors = append(er.Errors, "stored metadata does not match signed body")
			}
		}

		// 1. Device signature check against pinned public key in trust.json
		if ev.Node == "gateway" {
			if gwErr != nil {
				er.Errors = append(er.Errors, "missing pinned gateway public key")
			} else if pgcrypto.VerifyGatewayEventEd25519(gwPub, ev.Body, ev.Sig) {
				er.SigOK = true
			} else {
				er.Errors = append(er.Errors, "gateway event signature mismatch")
			}
		} else {
			tk, ok := trust.Devices[ev.Node]
			if !ok {
				er.Errors = append(er.Errors, fmt.Sprintf("untrusted/unpinned node %q", ev.Node))
			} else {
				switch tk.Alg {
				case types.AlgECDSAP256:
					pub, err := pgcrypto.ParseECDSAPublicKey(tk.PubKey)
					if err != nil {
						er.Errors = append(er.Errors, "invalid pinned ECDSA key")
					} else if pgcrypto.VerifyEventECDSA(pub, ev.Body, ev.Sig) {
						er.SigOK = true
					} else {
						er.Errors = append(er.Errors, "ECDSA signature verification failed")
					}
				case types.AlgEd25519:
					pub, err := pgcrypto.ParseEd25519PublicKey(tk.PubKey)
					if err != nil {
						er.Errors = append(er.Errors, "invalid pinned Ed25519 key")
					} else if pgcrypto.VerifyGatewayEventEd25519(pub, ev.Body, ev.Sig) {
						er.SigOK = true
					} else {
						er.Errors = append(er.Errors, "Ed25519 signature verification failed")
					}
				default:
					er.Errors = append(er.Errors, fmt.Sprintf("algorithm %q is not offline-verifiable without shared secrets", tk.Alg))
				}
			}
		}

		// 2. Recompute leaf hash and verify RFC 6962 Merkle inclusion proof
		computedLeaf := pgcrypto.ComputeLeafHash(ev.Idx, ev.Body, ev.Sig, ev.RxUnix)
		computedHex := hex.EncodeToString(computedLeaf)
		if strings.EqualFold(computedHex, strings.TrimSpace(ev.LeafHash)) {
			er.LeafOK = true
		} else {
			er.Errors = append(er.Errors, "leaf hash mismatch (record tampered)")
		}

		if rootErr == nil && len(ckptRootBytes) == sha256.Size && ev.Idx >= 1 {
			proofBytes, pErr := decodeHexSlice(be.InclusionProof)
			if pErr != nil {
				er.Errors = append(er.Errors, "malformed inclusion proof hex")
			} else if merkle.VerifyInclusion(computedLeaf, ev.Idx-1, bundle.Checkpoint.Size, proofBytes, ckptRootBytes) {
				er.InclusionOK = true
			} else {
				er.Errors = append(er.Errors, "Merkle inclusion proof failed")
			}
		} else {
			er.Errors = append(er.Errors, "invalid checkpoint root or event idx")
		}

		er.Pass = er.SigOK && er.LeafOK && er.InclusionOK && rep.CheckpointOK && len(er.Errors) == 0
		if !er.Pass {
			rep.OverallPass = false
		}
		rep.Events = append(rep.Events, er)

		if ev.Node != "" && ev.Node != "gateway" {
			nodeSeqs[ev.Node] = append(nodeSeqs[ev.Node], ev.Seq)
		}
	}

	// 4. Per-node seq continuity inside the bundle
	nodes := make([]string, 0, len(nodeSeqs))
	for k := range nodeSeqs {
		nodes = append(nodes, k)
	}
	sort.Strings(nodes)
	for _, n := range nodes {
		seqs := nodeSeqs[n]
		sort.Slice(seqs, func(i, j int) bool { return seqs[i] < seqs[j] })
		for i := 1; i < len(seqs); i++ {
			if seqs[i] > seqs[i-1]+1 {
				rep.Gaps = append(rep.Gaps, GapFinding{
					Node:         n,
					PrevSeq:      seqs[i-1],
					NextSeq:      seqs[i],
					MissingCount: seqs[i] - seqs[i-1] - 1,
				})
			}
		}
	}

	if len(bundle.Events) == 0 {
		rep.OverallPass = false
		rep.Summary = "FAIL: bundle contains 0 events"
		return rep
	}
	if rep.OverallPass {
		rep.Summary = fmt.Sprintf("PASS: %d/%d events verified offline under checkpoint #%d", len(rep.Events), len(rep.Events), bundle.Checkpoint.Size)
	} else {
		rep.Summary = "FAIL: verification failed (see per-event / checkpoint errors)"
	}
	return rep
}

func decodeHexSlice(in []string) ([][]byte, error) {
	out := make([][]byte, len(in))
	for i, s := range in {
		b, err := hex.DecodeString(strings.TrimSpace(s))
		if err != nil {
			return nil, err
		}
		out[i] = b
	}
	return out, nil
}
