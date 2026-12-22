package types

import "encoding/json"

// Supported signature algorithms.
const (
	AlgECDSAP256 = "ecdsa-p256"
	AlgHMAC256   = "hmac-sha256"
	AlgEd25519   = "ed25519"
)

// Supported event types.
const (
	EventDeauthAlert     = "deauth_alert"
	EventSpectrumSummary = "spectrum_summary"
	EventHeartbeat       = "heartbeat"
	EventCheckIn         = "check_in"
	EventCheckOut        = "check_out"
	EventUnknownTag      = "unknown_tag"
	EventGap             = "gap"
)

// EventEnvelope is the exact JSON payload posted by a device or simulator.
// Body must remain an untouched string so offline signature checks match bit-for-bit.
type EventEnvelope struct {
	Body string `json:"body"`
	Sig  string `json:"sig"`
}

// EventBody represents the parsed inner JSON fields of EventEnvelope.Body.
type EventBody struct {
	V     int             `json:"v"`
	Node  string          `json:"node"`
	Seq   uint64          `json:"seq"`
	Type  string          `json:"type"`
	TUnix int64           `json:"t_unix"`
	TMs   uint64          `json:"t_ms"`
	Data  json.RawMessage `json:"data,omitempty"`
}

// StoredEvent is persisted under evt:<idx 12 digits> in RaftKV.
type StoredEvent struct {
	Idx       uint64 `json:"idx"`
	Node      string `json:"node"`
	Seq       uint64 `json:"seq"`
	Type      string `json:"type"`
	Body      string `json:"body"`
	Sig       string `json:"sig"`
	Alg       string `json:"alg"`
	RxUnix    int64  `json:"rx_unix"`
	LeafHash  string `json:"leaf_hash"`
	ClockSkew bool   `json:"clock_skew,omitempty"`
	SkewSec   int64  `json:"skew_sec,omitempty"`
}

// DeviceRecord is persisted under dev:<node> in RaftKV.
type DeviceRecord struct {
	Node           string `json:"node"`
	Role           string `json:"role"` // sentinel | guardpost | simulator | gateway
	Alg            string `json:"alg"`  // ecdsa-p256 | hmac-sha256 | ed25519
	PubKey         string `json:"pub_key,omitempty"`
	Secret         string `json:"secret,omitempty"` // Only for Stage-1 HMAC dev mode
	RegisteredUnix int64  `json:"registered_unix"`
	Status         string `json:"status"` // active | disabled
}

// Checkpoint is persisted under ckpt:<size 12 digits>.
type Checkpoint struct {
	Size  uint64 `json:"size"`
	Root  string `json:"root"`
	TUnix int64  `json:"t_unix"`
	Sig   string `json:"sig"`
	Alg   string `json:"alg"`
}

// Incident is persisted under inc:<id>.
type Incident struct {
	ID         string   `json:"id"`
	Severity   string   `json:"severity"` // high | medium | low
	Rule       string   `json:"rule"`
	Summary    string   `json:"summary"`
	Node       string   `json:"node,omitempty"`
	EventIdxs  []uint64 `json:"event_idxs"`
	OpenedUnix int64    `json:"opened_unix"`
}

// TrustedKey holds only public verification material (never secret keys).
type TrustedKey struct {
	Node   string `json:"node"`
	Role   string `json:"role"`
	Alg    string `json:"alg"`
	PubKey string `json:"pub_key"`
}

// TrustFile is used offline by proofgrid-verify (--trust trust.json).
type TrustFile struct {
	Version    int                   `json:"version"`
	GatewayKey TrustedKey            `json:"gateway_key"`
	Devices    map[string]TrustedKey `json:"devices"`
}

// BundleEvent pairs a stored event with its RFC 6962 Merkle inclusion proof.
type BundleEvent struct {
	Event          StoredEvent `json:"event"`
	InclusionProof []string    `json:"inclusion_proof"`
}

// ConsistencyBundle proves a newer checkpoint extends an older checkpoint append-only.
type ConsistencyBundle struct {
	Older Checkpoint `json:"older"`
	Proof []string   `json:"proof"`
}

// EvidenceBundle is exported for offline verification without network or server access.
type EvidenceBundle struct {
	Version          int                   `json:"version"`
	GeneratedUnix    int64                 `json:"generated_unix"`
	Incident         *Incident             `json:"incident,omitempty"`
	Events           []BundleEvent         `json:"events"`
	Checkpoint       Checkpoint            `json:"checkpoint"`
	ConsistencyProof *ConsistencyBundle    `json:"consistency_proof,omitempty"`
	PublicKeys       map[string]TrustedKey `json:"public_keys,omitempty"`
}

// NodeHealth summarizes a device's live state for the Dashboard.
type NodeHealth struct {
	Node        string  `json:"node"`
	Role        string  `json:"role"`
	Alg         string  `json:"alg"`
	Status      string  `json:"status"`
	Online      bool    `json:"online"`
	LastSeq     uint64  `json:"last_seq"`
	LastSeen    int64   `json:"last_seen_unix"`
	TempC       float64 `json:"temp_c,omitempty"`
	HasTemp     bool    `json:"has_temp,omitempty"`
	LastState   string  `json:"last_state,omitempty"`
	ClockSkewed bool    `json:"clock_skewed,omitempty"`
}
