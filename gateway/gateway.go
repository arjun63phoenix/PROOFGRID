package gateway

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"proofgrid/correlator"
	"proofgrid/internal/kvclient"
	"proofgrid/internal/merkle"
	"proofgrid/internal/pgcrypto"
	"proofgrid/internal/types"
)

const (
	CheckpointEventInterval = 50
	CheckpointTimeInterval  = 60 * time.Second
	DefaultSkewThresholdSec = int64(180) // 3 minutes
	MaxEventBodyBytes       = 32 * 1024
	RecentEventsCap         = 250
)

// Config configures the ProofGrid Gateway.
type Config struct {
	ListenAddr       string
	Store            kvclient.Store
	KVClient         *kvclient.Client // optional, used for /api/cluster status
	Supervisor       *ClusterSupervisor
	GatewayPrivKey   ed25519.PrivateKey
	GatewayPubKeyB64 string
	SkewThresholdSec int64
	CorrelatorCfg    correlator.Config
	DashboardDir     string // optional directory to serve dashboard static files

	// BeforeHeadCommitHook is an optional test hook invoked after writing evt/idx/last
	// and before writing head, to deterministically test crash-recovery.
	BeforeHeadCommitHook func(idx uint64) error
}

// Gateway verifies signed device events, rejects replays, records gaps,
// commits events to RaftKV in crash-safe order, signs Merkle checkpoints,
// runs correlation rules, exports evidence bundles, and serves the dashboard API.
type Gateway struct {
	cfg Config

	ingestMu sync.Mutex
	tree     *merkle.Tree
	corr     *correlator.Engine

	head           uint64
	lastCkptSize   uint64
	lastCkptTime   time.Time
	latestCkpt     *types.Checkpoint
	devices        map[string]types.DeviceRecord
	lastSeq        map[string]uint64
	nodeHealth     map[string]types.NodeHealth
	recentEvents   []types.StoredEvent
	incidentCount  uint64
	sseMu          sync.Mutex
	sseSubscribers map[chan []byte]struct{}
	stopCh         chan struct{}
}

func New(cfg Config) (*Gateway, error) {
	if cfg.Store == nil {
		return nil, errors.New("gateway store is required")
	}
	if len(cfg.GatewayPrivKey) != ed25519.PrivateKeySize {
		return nil, errors.New("valid Ed25519 gateway private key is required")
	}
	if cfg.SkewThresholdSec <= 0 {
		cfg.SkewThresholdSec = DefaultSkewThresholdSec
	}
	g := &Gateway{
		cfg:            cfg,
		tree:           merkle.NewTree(),
		corr:           correlator.New(cfg.CorrelatorCfg),
		lastCkptTime:   time.Now(),
		devices:        map[string]types.DeviceRecord{},
		lastSeq:        map[string]uint64{},
		nodeHealth:     map[string]types.NodeHealth{},
		sseSubscribers: map[chan []byte]struct{}{},
		stopCh:         make(chan struct{}),
	}
	if err := g.recoverAndLoad(); err != nil {
		return nil, fmt.Errorf("gateway startup recovery: %w", err)
	}
	return g, nil
}

// StartBackground launches the 60s checkpoint timer and silent-node watchdog.
func (g *Gateway) StartBackground() {
	go func() {
		tick := time.NewTicker(5 * time.Second)
		defer tick.Stop()
		for {
			select {
			case <-g.stopCh:
				return
			case <-tick.C:
				g.periodicMaintenance()
			}
		}
	}()
}

func (g *Gateway) Close() {
	select {
	case <-g.stopCh:
	default:
		close(g.stopCh)
	}
}

func (g *Gateway) periodicMaintenance() {
	g.ingestMu.Lock()
	defer g.ingestMu.Unlock()

	if g.head > g.lastCkptSize && time.Since(g.lastCkptTime) >= CheckpointTimeInterval {
		if err := g.createCheckpointLocked(); err != nil {
			log.Printf("[gateway] periodic checkpoint error: %v", err)
		}
	}
	active := make([]string, 0, len(g.devices))
	for name, dev := range g.devices {
		if dev.Status == "active" && dev.Role != "gateway" {
			active = append(active, name)
		}
	}
	if newIncs := g.corr.CheckSilentNodes(time.Now().Unix(), active); len(newIncs) > 0 {
		for _, inc := range newIncs {
			if err := g.persistIncidentLocked(inc); err != nil {
				log.Printf("[gateway] persist silent incident error: %v", err)
			} else {
				g.broadcastSSE("incident", inc)
			}
		}
	}
}

// recoverAndLoad implements Page 4 crash recovery:
// Reads head, probes head+1, head+2... for any evt written before a crash,
// repairs idx/last/head, and rebuilds the in-memory Merkle leaf list.
func (g *Gateway) recoverAndLoad() error {
	// 1. Load registered devices list
	if rawIdx, err := g.cfg.Store.Get("dev:index"); err == nil && rawIdx != "" {
		var names []string
		if json.Unmarshal([]byte(rawIdx), &names) == nil {
			for _, name := range names {
				if rawDev, err := g.cfg.Store.Get("dev:" + name); err == nil {
					var dev types.DeviceRecord
					if json.Unmarshal([]byte(rawDev), &dev) == nil {
						g.devices[dev.Node] = dev
						g.nodeHealth[dev.Node] = types.NodeHealth{
							Node:   dev.Node,
							Role:   dev.Role,
							Alg:    dev.Alg,
							Status: dev.Status,
						}
					}
				}
			}
		}
	}

	// Ensure gateway virtual device record exists for gap events if needed
	if _, ok := g.devices["gateway"]; !ok && g.cfg.GatewayPubKeyB64 != "" {
		g.devices["gateway"] = types.DeviceRecord{
			Node:           "gateway",
			Role:           "gateway",
			Alg:            types.AlgEd25519,
			PubKey:         g.cfg.GatewayPubKeyB64,
			RegisteredUnix: time.Now().Unix(),
			Status:         "active",
		}
	}

	// 2. Load head
	var head uint64
	if rawHead, err := g.cfg.Store.Get("head"); err == nil && rawHead != "" {
		head, _ = strconv.ParseUint(strings.TrimSpace(rawHead), 10, 64)
	}

	// 3. Probe head+1, head+2... for uncommitted tail events after mid-write crash
	repaired := uint64(0)
	for {
		probe := head + 1
		rawEvt, err := g.cfg.Store.Get(evtKey(probe))
		if errors.Is(err, kvclient.ErrNotFound) {
			break
		}
		if err != nil {
			return fmt.Errorf("probe %s: %w", evtKey(probe), err)
		}
		var evt types.StoredEvent
		if err := json.Unmarshal([]byte(rawEvt), &evt); err != nil {
			return fmt.Errorf("decode %s: %w", evtKey(probe), err)
		}
		// Repair idx:<node>:<seq>, last:<node>, and head
		if evt.Node != "" && evt.Seq > 0 {
			if err := g.cfg.Store.Put(idxKey(evt.Node, evt.Seq), strconv.FormatUint(probe, 10)); err != nil {
				return err
			}
			curLast := uint64(0)
			if rawLast, err := g.cfg.Store.Get("last:" + evt.Node); err == nil {
				curLast, _ = strconv.ParseUint(strings.TrimSpace(rawLast), 10, 64)
			}
			if evt.Seq > curLast {
				if err := g.cfg.Store.Put("last:"+evt.Node, strconv.FormatUint(evt.Seq, 10)); err != nil {
					return err
				}
			}
		}
		if err := g.cfg.Store.Put("head", strconv.FormatUint(probe, 10)); err != nil {
			return err
		}
		head = probe
		repaired++
	}
	if repaired > 0 {
		log.Printf("[gateway] crash recovery repaired %d event(s), new head=%d", repaired, head)
	}
	g.head = head

	// 4. Rebuild Merkle tree leaves and recent cache from evt:000000000001 .. head
	leaves := make([][]byte, 0, head)
	startRecent := uint64(1)
	if head > RecentEventsCap {
		startRecent = head - RecentEventsCap + 1
	}
	for i := uint64(1); i <= head; i++ {
		rawEvt, err := g.cfg.Store.Get(evtKey(i))
		if err != nil {
			return fmt.Errorf("rebuild load %s: %w", evtKey(i), err)
		}
		var evt types.StoredEvent
		if err := json.Unmarshal([]byte(rawEvt), &evt); err != nil {
			return fmt.Errorf("rebuild decode %s: %w", evtKey(i), err)
		}
		leaf := pgcrypto.ComputeLeafHash(evt.Idx, evt.Body, evt.Sig, evt.RxUnix)
		leaves = append(leaves, leaf)
		if evt.Node != "" && evt.Seq > g.lastSeq[evt.Node] {
			g.lastSeq[evt.Node] = evt.Seq
		}
		if evt.Node != "" && evt.Node != "gateway" {
			var body types.EventBody
			_ = json.Unmarshal([]byte(evt.Body), &body)
			g.updateNodeHealthLocked(evt, body)
			g.corr.SeedLastSeen(evt.Node, evt.RxUnix, evt.Idx)
		}
		if i >= startRecent {
			g.recentEvents = append(g.recentEvents, evt)
		}
	}
	if err := g.tree.SetLeaves(leaves); err != nil {
		return err
	}

	// 5. Load latest checkpoint
	if rawLatest, err := g.cfg.Store.Get("ckpt:latest"); err == nil && rawLatest != "" {
		if sz, err := strconv.ParseUint(strings.TrimSpace(rawLatest), 10, 64); err == nil && sz > 0 {
			if rawCkpt, err := g.cfg.Store.Get(ckptKey(sz)); err == nil {
				var ckpt types.Checkpoint
				if json.Unmarshal([]byte(rawCkpt), &ckpt) == nil {
					g.lastCkptSize = ckpt.Size
					g.latestCkpt = &ckpt
				}
			}
		}
	}

	// 6. Load existing incidents
	if rawCnt, err := g.cfg.Store.Get("inc:count"); err == nil && rawCnt != "" {
		cnt, _ := strconv.ParseUint(strings.TrimSpace(rawCnt), 10, 64)
		g.incidentCount = cnt
		var incs []types.Incident
		for i := uint64(1); i <= cnt; i++ {
			if id, err := g.cfg.Store.Get(fmt.Sprintf("inc:order:%012d", i)); err == nil {
				if rawInc, err := g.cfg.Store.Get("inc:" + id); err == nil {
					var inc types.Incident
					if json.Unmarshal([]byte(rawInc), &inc) == nil {
						incs = append(incs, inc)
					}
				}
			}
		}
		g.corr.Restore(incs)
	}
	return nil
}

// RegisterDevice stores a trusted device public key / Stage-1 HMAC secret in RaftKV.
func (g *Gateway) RegisterDevice(dev types.DeviceRecord) error {
	if !isValidNodeName(dev.Node) {
		return errors.New("invalid node name")
	}
	if dev.Status == "" {
		dev.Status = "active"
	}
	if dev.RegisteredUnix == 0 {
		dev.RegisteredUnix = time.Now().Unix()
	}
	switch dev.Alg {
	case types.AlgECDSAP256:
		if _, err := pgcrypto.ParseECDSAPublicKey(dev.PubKey); err != nil {
			return fmt.Errorf("invalid ECDSA public key: %w", err)
		}
	case types.AlgHMAC256:
		if dev.Secret == "" {
			return errors.New("HMAC secret required for hmac-sha256")
		}
	case types.AlgEd25519:
		if _, err := pgcrypto.ParseEd25519PublicKey(dev.PubKey); err != nil {
			return fmt.Errorf("invalid Ed25519 public key: %w", err)
		}
	default:
		return fmt.Errorf("unsupported algorithm %q", dev.Alg)
	}

	g.ingestMu.Lock()
	defer g.ingestMu.Unlock()

	raw, err := json.Marshal(dev)
	if err != nil {
		return err
	}
	if err := g.cfg.Store.Put("dev:"+dev.Node, string(raw)); err != nil {
		return err
	}
	_, existed := g.devices[dev.Node]
	g.devices[dev.Node] = dev
	if !existed {
		names := make([]string, 0, len(g.devices))
		for k := range g.devices {
			if k != "gateway" {
				names = append(names, k)
			}
		}
		sort.Strings(names)
		idxBytes, _ := json.Marshal(names)
		if err := g.cfg.Store.Put("dev:index", string(idxBytes)); err != nil {
			return err
		}
	}
	if _, ok := g.nodeHealth[dev.Node]; !ok {
		g.nodeHealth[dev.Node] = types.NodeHealth{
			Node:   dev.Node,
			Role:   dev.Role,
			Alg:    dev.Alg,
			Status: dev.Status,
		}
	}
	return nil
}

// IngestResult is returned to the caller on valid event ingestion.
type IngestResult struct {
	Idx            uint64 `json:"idx"`
	LeafHash       string `json:"leaf_hash"`
	RxUnix         int64  `json:"rx_unix"`
	ClockSkew      bool   `json:"clock_skew"`
	SkewSec        int64  `json:"skew_sec"`
	GapRecorded    bool   `json:"gap_recorded"`
	CheckpointSize uint64 `json:"checkpoint_size"`
}

var (
	ErrBadEvent        = errors.New("invalid event payload")
	ErrUnregistered    = errors.New("unregistered or disabled device")
	ErrInvalidSig      = errors.New("invalid signature")
	ErrReplayDetected  = errors.New("replay detected: seq <= last accepted")
)

// IngestEvent validates, orders, stores, Merkle-commits, and correlates one EventEnvelope.
func (g *Gateway) IngestEvent(env types.EventEnvelope) (IngestResult, error) {
	if strings.TrimSpace(env.Body) == "" || strings.TrimSpace(env.Sig) == "" || len(env.Body) > MaxEventBodyBytes {
		return IngestResult{}, ErrBadEvent
	}
	var body types.EventBody
	if err := json.Unmarshal([]byte(env.Body), &body); err != nil {
		return IngestResult{}, fmt.Errorf("%w: %v", ErrBadEvent, err)
	}
	if body.V != 1 || !isValidNodeName(body.Node) || body.Seq == 0 || !isAllowedEventType(body.Type) {
		return IngestResult{}, ErrBadEvent
	}

	g.ingestMu.Lock()
	defer g.ingestMu.Unlock()

	// 1. Check registration & signature
	dev, ok := g.devices[body.Node]
	if !ok {
		// Try loading from RaftKV in case another tool registered it
		if rawDev, err := g.cfg.Store.Get("dev:" + body.Node); err == nil {
			if json.Unmarshal([]byte(rawDev), &dev) == nil {
				g.devices[body.Node] = dev
				ok = true
			}
		}
	}
	if !ok || dev.Status != "active" {
		return IngestResult{}, ErrUnregistered
	}
	if !pgcrypto.VerifyDeviceSignature(dev, env.Body, env.Sig) {
		return IngestResult{}, ErrInvalidSig
	}

	// 2. Check replay & gaps against last:<node>
	lastSeq, hasMemLast := g.lastSeq[body.Node]
	if !hasMemLast {
		if rawLast, err := g.cfg.Store.Get("last:" + body.Node); err == nil {
			lastSeq, _ = strconv.ParseUint(strings.TrimSpace(rawLast), 10, 64)
		}
		g.lastSeq[body.Node] = lastSeq
	}
	if body.Seq <= lastSeq {
		return IngestResult{}, fmt.Errorf("%w (got %d, last %d)", ErrReplayDetected, body.Seq, lastSeq)
	}

	rxUnix := time.Now().Unix()
	gapRecorded := false
	if lastSeq > 0 && body.Seq > lastSeq+1 {
		if err := g.recordGapEventLocked(body.Node, lastSeq+1, body.Seq-1, rxUnix); err != nil {
			return IngestResult{}, fmt.Errorf("record gap: %w", err)
		}
		gapRecorded = true
	}

	// 3. Clock skew check
	skewSec := body.TUnix - rxUnix
	absSkew := skewSec
	if absSkew < 0 {
		absSkew = -absSkew
	}
	clockSkew := absSkew > g.cfg.SkewThresholdSec

	// 4. Commit incoming event using crash-safe write order: evt -> idx -> last -> head
	stored, err := g.commitEventLocked(body.Node, body.Seq, body.Type, dev.Alg, env.Body, env.Sig, rxUnix, clockSkew, skewSec)
	if err != nil {
		return IngestResult{}, err
	}
	g.updateNodeHealthLocked(stored, body)

	// 5. Checkpoint every 50 events
	if g.head-g.lastCkptSize >= CheckpointEventInterval {
		if err := g.createCheckpointLocked(); err != nil {
			return IngestResult{}, fmt.Errorf("checkpoint: %w", err)
		}
	}

	// 6. Run correlation engine
	if newIncs := g.corr.Observe(stored, body); len(newIncs) > 0 {
		for _, inc := range newIncs {
			if err := g.persistIncidentLocked(inc); err != nil {
				log.Printf("[gateway] persist incident error: %v", err)
			} else {
				g.broadcastSSE("incident", inc)
			}
		}
	}

	g.broadcastSSE("event", stored)

	return IngestResult{
		Idx:            stored.Idx,
		LeafHash:       stored.LeafHash,
		RxUnix:         stored.RxUnix,
		ClockSkew:      stored.ClockSkew,
		SkewSec:        stored.SkewSec,
		GapRecorded:    gapRecorded,
		CheckpointSize: g.lastCkptSize,
	}, nil
}

func (g *Gateway) recordGapEventLocked(targetNode string, fromSeq, toSeq uint64, rxUnix int64) error {
	gwSeq := g.lastSeq["gateway"] + 1
	gapPayload := struct {
		V     int    `json:"v"`
		Node  string `json:"node"`
		Seq   uint64 `json:"seq"`
		Type  string `json:"type"`
		TUnix int64  `json:"t_unix"`
		TMs   uint64 `json:"t_ms"`
		Data  struct {
			TargetNode  string `json:"target_node"`
			ExpectedSeq uint64 `json:"expected_seq"`
			GotSeq      uint64 `json:"got_seq"`
			Missing     uint64 `json:"missing"`
		} `json:"data"`
	}{
		V:     1,
		Node:  "gateway",
		Seq:   gwSeq,
		Type:  types.EventGap,
		TUnix: rxUnix,
		TMs:   0,
	}
	gapPayload.Data.TargetNode = targetNode
	gapPayload.Data.ExpectedSeq = fromSeq
	gapPayload.Data.GotSeq = toSeq + 1
	gapPayload.Data.Missing = (toSeq - fromSeq) + 1
	bodyBytes, _ := json.Marshal(gapPayload)
	bodyStr := string(bodyBytes)
	sig := pgcrypto.SignGatewayEventEd25519(g.cfg.GatewayPrivKey, bodyStr)
	stored, err := g.commitEventLocked("gateway", gwSeq, types.EventGap, types.AlgEd25519, bodyStr, sig, rxUnix, false, 0)
	if err != nil {
		return err
	}
	g.broadcastSSE("event", stored)
	return nil
}

// commitEventLocked writes evt:<idx> -> idx:<node>:<seq> -> last:<node> -> head.
func (g *Gateway) commitEventLocked(node string, seq uint64, evtType, alg, body, sig string, rxUnix int64, clockSkew bool, skewSec int64) (types.StoredEvent, error) {
	nextIdx := g.head + 1
	leafBytes := pgcrypto.ComputeLeafHash(nextIdx, body, sig, rxUnix)
	stored := types.StoredEvent{
		Idx:       nextIdx,
		Node:      node,
		Seq:       seq,
		Type:      evtType,
		Body:      body,
		Sig:       sig,
		Alg:       alg,
		RxUnix:    rxUnix,
		LeafHash:  hex.EncodeToString(leafBytes),
		ClockSkew: clockSkew,
		SkewSec:   skewSec,
	}
	rawEvt, err := json.Marshal(stored)
	if err != nil {
		return types.StoredEvent{}, err
	}
	if err := g.cfg.Store.Put(evtKey(nextIdx), string(rawEvt)); err != nil {
		return types.StoredEvent{}, err
	}
	if err := g.cfg.Store.Put(idxKey(node, seq), strconv.FormatUint(nextIdx, 10)); err != nil {
		return types.StoredEvent{}, err
	}
	if err := g.cfg.Store.Put("last:"+node, strconv.FormatUint(seq, 10)); err != nil {
		return types.StoredEvent{}, err
	}
	if g.cfg.BeforeHeadCommitHook != nil {
		if err := g.cfg.BeforeHeadCommitHook(nextIdx); err != nil {
			return types.StoredEvent{}, err
		}
	}
	if err := g.cfg.Store.Put("head", strconv.FormatUint(nextIdx, 10)); err != nil {
		return types.StoredEvent{}, err
	}

	g.head = nextIdx
	g.lastSeq[node] = seq
	if _, err := g.tree.Append(leafBytes); err != nil {
		return types.StoredEvent{}, err
	}
	g.recentEvents = append(g.recentEvents, stored)
	if len(g.recentEvents) > RecentEventsCap {
		g.recentEvents = g.recentEvents[len(g.recentEvents)-RecentEventsCap:]
	}
	return stored, nil
}

func (g *Gateway) createCheckpointLocked() error {
	size := g.tree.Size()
	if size == 0 || size == g.lastCkptSize {
		return nil
	}
	root, err := g.tree.RootAt(size)
	if err != nil {
		return err
	}
	tUnix := time.Now().Unix()
	sig := pgcrypto.SignCheckpointEd25519(g.cfg.GatewayPrivKey, size, root, tUnix)
	ckpt := types.Checkpoint{
		Size:  size,
		Root:  root,
		TUnix: tUnix,
		Sig:   sig,
		Alg:   types.AlgEd25519,
	}
	raw, _ := json.Marshal(ckpt)
	if err := g.cfg.Store.Put(ckptKey(size), string(raw)); err != nil {
		return err
	}
	if err := g.cfg.Store.Put("ckpt:latest", strconv.FormatUint(size, 10)); err != nil {
		return err
	}
	g.lastCkptSize = size
	g.lastCkptTime = time.Now()
	g.latestCkpt = &ckpt
	g.broadcastSSE("checkpoint", ckpt)
	return nil
}

// ForceCheckpoint triggers a checkpoint immediately if uncheckpointed events exist.
func (g *Gateway) ForceCheckpoint() (*types.Checkpoint, error) {
	g.ingestMu.Lock()
	defer g.ingestMu.Unlock()
	if g.head > g.lastCkptSize {
		if err := g.createCheckpointLocked(); err != nil {
			return nil, err
		}
	}
	if g.latestCkpt == nil {
		return nil, errors.New("no events stored yet")
	}
	cp := *g.latestCkpt
	return &cp, nil
}

func (g *Gateway) persistIncidentLocked(inc types.Incident) error {
	_, existed := g.cfg.Store.Get("inc:" + inc.ID)
	raw, _ := json.Marshal(inc)
	if err := g.cfg.Store.Put("inc:"+inc.ID, string(raw)); err != nil {
		return err
	}
	if errors.Is(existed, kvclient.ErrNotFound) {
		g.incidentCount++
		if err := g.cfg.Store.Put(fmt.Sprintf("inc:order:%012d", g.incidentCount), inc.ID); err != nil {
			return err
		}
		if err := g.cfg.Store.Put("inc:count", strconv.FormatUint(g.incidentCount, 10)); err != nil {
			return err
		}
	}
	return nil
}

func (g *Gateway) updateNodeHealthLocked(evt types.StoredEvent, body types.EventBody) {
	if evt.Node == "" || evt.Node == "gateway" {
		return
	}
	dev := g.devices[evt.Node]
	h := g.nodeHealth[evt.Node]
	h.Node = evt.Node
	h.Role = dev.Role
	h.Alg = dev.Alg
	h.Status = dev.Status
	h.Online = true
	h.LastSeq = evt.Seq
	h.LastSeen = evt.RxUnix
	if evt.ClockSkew {
		h.ClockSkewed = true
	}
	if len(body.Data) > 0 {
		var m map[string]any
		if json.Unmarshal(body.Data, &m) == nil {
			if st, ok := m["state"].(string); ok && st != "" {
				h.LastState = st
			}
			if temp, ok := m["temp_c"].(float64); ok {
				h.TempC = temp
				h.HasTemp = true
			}
		}
	}
	g.nodeHealth[evt.Node] = h
}

// ExportIncidentBundle builds a self-contained EvidenceBundle covering all events
// referenced by incidentID (and optionally extra context events if needed).
func (g *Gateway) ExportIncidentBundle(incidentID string) (*types.EvidenceBundle, error) {
	inc, ok := g.corr.Get(incidentID)
	if !ok {
		return nil, fmt.Errorf("incident %q not found", incidentID)
	}
	return g.ExportIdxsBundle(&inc, inc.EventIdxs)
}

// ExportIdxsBundle exports a bundle for a list of 1-based event idxs, ensuring a checkpoint covers them.
func (g *Gateway) ExportIdxsBundle(inc *types.Incident, idxs []uint64) (*types.EvidenceBundle, error) {
	g.ingestMu.Lock()
	defer g.ingestMu.Unlock()

	if len(idxs) == 0 {
		return nil, errors.New("no events to export")
	}
	var maxIdx uint64
	for _, id := range idxs {
		if id > maxIdx {
			maxIdx = id
		}
	}
	if maxIdx > g.head {
		return nil, fmt.Errorf("event idx %d exceeds head %d", maxIdx, g.head)
	}
	// Ensure a signed checkpoint covers maxIdx
	if g.lastCkptSize < maxIdx {
		if err := g.createCheckpointLocked(); err != nil {
			return nil, fmt.Errorf("sign covering checkpoint: %w", err)
		}
	}
	ckpt := *g.latestCkpt

	bundleEvents := make([]types.BundleEvent, 0, len(idxs))
	pubKeys := map[string]types.TrustedKey{}
	for _, idx := range idxs {
		rawEvt, err := g.cfg.Store.Get(evtKey(idx))
		if err != nil {
			return nil, fmt.Errorf("load %s: %w", evtKey(idx), err)
		}
		var evt types.StoredEvent
		if err := json.Unmarshal([]byte(rawEvt), &evt); err != nil {
			return nil, err
		}
		proof, err := g.tree.InclusionProofHex(evt.Idx, ckpt.Size)
		if err != nil {
			return nil, err
		}
		bundleEvents = append(bundleEvents, types.BundleEvent{
			Event:          evt,
			InclusionProof: proof,
		})
		if dev, ok := g.devices[evt.Node]; ok && dev.PubKey != "" {
			pubKeys[evt.Node] = types.TrustedKey{
				Node:   dev.Node,
				Role:   dev.Role,
				Alg:    dev.Alg,
				PubKey: dev.PubKey,
			}
		}
	}

	return &types.EvidenceBundle{
		Version:       1,
		GeneratedUnix: time.Now().Unix(),
		Incident:      inc,
		Events:        bundleEvents,
		Checkpoint:    ckpt,
		PublicKeys:    pubKeys,
	}, nil
}

// BuildTrustFile returns public verification keys only (never secret keys).
func (g *Gateway) BuildTrustFile() types.TrustFile {
	g.ingestMu.Lock()
	defer g.ingestMu.Unlock()

	tf := types.TrustFile{
		Version: 1,
		GatewayKey: types.TrustedKey{
			Node:   "gateway",
			Role:   "gateway",
			Alg:    types.AlgEd25519,
			PubKey: g.cfg.GatewayPubKeyB64,
		},
		Devices: map[string]types.TrustedKey{},
	}
	for name, dev := range g.devices {
		if name == "gateway" || dev.PubKey == "" {
			continue
		}
		tf.Devices[name] = types.TrustedKey{
			Node:   dev.Node,
			Role:   dev.Role,
			Alg:    dev.Alg,
			PubKey: dev.PubKey,
		}
	}
	return tf
}

func (g *Gateway) Head() uint64 {
	g.ingestMu.Lock()
	defer g.ingestMu.Unlock()
	return g.head
}

func (g *Gateway) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/api/health", g.handleHealth)
	mux.HandleFunc("/api/events", g.handleEvents)
	mux.HandleFunc("/api/devices", g.handleDevices)
	mux.HandleFunc("/api/nodes", g.handleNodes)
	mux.HandleFunc("/api/incidents", g.handleIncidents)
	mux.HandleFunc("/api/incidents/", g.handleIncidentAction)
	mux.HandleFunc("/api/checkpoint", g.handleCheckpoint)
	mux.HandleFunc("/api/trust", g.handleTrust)
	mux.HandleFunc("/api/cluster", g.handleCluster)
	mux.HandleFunc("/api/stream", g.handleSSE)
	mux.HandleFunc("/api/chaos/kill", g.handleChaosKill)
	mux.HandleFunc("/api/chaos/restart", g.handleChaosRestart)

	if g.cfg.DashboardDir != "" {
		fs := http.FileServer(http.Dir(g.cfg.DashboardDir))
		mux.Handle("/", fs)
	}
	return mux
}

func (g *Gateway) handleHealth(w http.ResponseWriter, _ *http.Request) {
	g.ingestMu.Lock()
	resp := map[string]any{
		"ok":              true,
		"head":            g.head,
		"checkpoint_size": g.lastCkptSize,
		"devices":         len(g.devices),
		"latest_ckpt":     g.latestCkpt,
	}
	g.ingestMu.Unlock()
	writeJSON(w, http.StatusOK, resp)
}

func (g *Gateway) handleEvents(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodPost:
		r.Body = http.MaxBytesReader(w, r.Body, 64*1024)
		var env types.EventEnvelope
		if err := json.NewDecoder(r.Body).Decode(&env); err != nil {
			writeErr(w, http.StatusBadRequest, "invalid json envelope")
			return
		}
		res, err := g.IngestEvent(env)
		if err != nil {
			switch {
			case errors.Is(err, ErrBadEvent):
				writeErr(w, http.StatusBadRequest, err.Error())
			case errors.Is(err, ErrUnregistered):
				writeErr(w, http.StatusForbidden, err.Error())
			case errors.Is(err, ErrInvalidSig):
				writeErr(w, http.StatusUnauthorized, err.Error())
			case errors.Is(err, ErrReplayDetected):
				writeErr(w, http.StatusConflict, err.Error())
			default:
				writeErr(w, http.StatusServiceUnavailable, "storage error: "+err.Error())
			}
			return
		}
		writeJSON(w, http.StatusCreated, res)

	case http.MethodGet:
		limit := 100
		if q := r.URL.Query().Get("limit"); q != "" {
			if n, err := strconv.Atoi(q); err == nil && n > 0 && n <= RecentEventsCap {
				limit = n
			}
		}
		g.ingestMu.Lock()
		n := len(g.recentEvents)
		start := 0
		if n > limit {
			start = n - limit
		}
		evts := make([]types.StoredEvent, n-start)
		copy(evts, g.recentEvents[start:])
		ckptSz := g.lastCkptSize
		head := g.head
		g.ingestMu.Unlock()

		// Reverse chronological for dashboard display
		for i, j := 0, len(evts)-1; i < j; i, j = i+1, j-1 {
			evts[i], evts[j] = evts[j], evts[i]
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"head":            head,
			"checkpoint_size": ckptSz,
			"events":          evts,
		})
	default:
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
	}
}

func (g *Gateway) handleDevices(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if !isLoopbackRequest(r) {
		writeErr(w, http.StatusForbidden, "device registration is localhost-only")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 16*1024)
	var dev types.DeviceRecord
	if err := json.NewDecoder(r.Body).Decode(&dev); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid device json")
		return
	}
	if err := g.RegisterDevice(dev); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"ok": true, "node": dev.Node})
}

func (g *Gateway) handleNodes(w http.ResponseWriter, _ *http.Request) {
	now := time.Now().Unix()
	g.ingestMu.Lock()
	out := make([]types.NodeHealth, 0, len(g.nodeHealth))
	for name, h := range g.nodeHealth {
		if name == "gateway" {
			continue
		}
		if h.LastSeen > 0 && now-h.LastSeen >= g.cfg.CorrelatorCfg.HeartbeatIntervalSec*3 {
			h.Online = false
		}
		out = append(out, h)
	}
	g.ingestMu.Unlock()
	sort.Slice(out, func(i, j int) bool { return out[i].Node < out[j].Node })
	writeJSON(w, http.StatusOK, map[string]any{"nodes": out})
}

func (g *Gateway) handleIncidents(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"incidents": g.corr.List()})
}

func (g *Gateway) handleIncidentAction(w http.ResponseWriter, r *http.Request) {
	path := strings.TrimPrefix(r.URL.Path, "/api/incidents/")
	if strings.HasSuffix(path, "/bundle") {
		id := strings.TrimSuffix(path, "/bundle")
		bundle, err := g.ExportIncidentBundle(id)
		if err != nil {
			writeErr(w, http.StatusNotFound, err.Error())
			return
		}
		if r.URL.Query().Get("download") == "1" {
			w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="bundle-%s.json"`, id))
		}
		writeJSON(w, http.StatusOK, bundle)
		return
	}
	inc, ok := g.corr.Get(path)
	if !ok {
		writeErr(w, http.StatusNotFound, "incident not found")
		return
	}
	writeJSON(w, http.StatusOK, inc)
}

func (g *Gateway) handleCheckpoint(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		g.ingestMu.Lock()
		cp := g.latestCkpt
		g.ingestMu.Unlock()
		if cp == nil {
			writeErr(w, http.StatusNotFound, "no checkpoints yet")
			return
		}
		writeJSON(w, http.StatusOK, cp)
	case http.MethodPost:
		cp, err := g.ForceCheckpoint()
		if err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, cp)
	default:
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
	}
}

func (g *Gateway) handleTrust(w http.ResponseWriter, r *http.Request) {
	tf := g.BuildTrustFile()
	if r.URL.Query().Get("download") == "1" {
		w.Header().Set("Content-Disposition", `attachment; filename="trust.json"`)
	}
	writeJSON(w, http.StatusOK, tf)
}

func (g *Gateway) handleCluster(w http.ResponseWriter, _ *http.Request) {
	var nodes []kvclient.NodeStatus
	if g.cfg.KVClient != nil {
		nodes = g.cfg.KVClient.ClusterStatus()
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"managed": g.cfg.Supervisor != nil,
		"nodes":   nodes,
	})
}

func (g *Gateway) handleChaosKill(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if !isLoopbackRequest(r) {
		writeErr(w, http.StatusForbidden, "chaos panel is localhost-only")
		return
	}
	if g.cfg.Supervisor == nil {
		writeErr(w, http.StatusBadRequest, "gateway is not supervising raftkv processes (start with -manage-raft)")
		return
	}
	var req struct {
		ID string `json:"id"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 1024)).Decode(&req); err != nil || req.ID == "" {
		writeErr(w, http.StatusBadRequest, "node id required")
		return
	}
	if err := g.cfg.Supervisor.KillNode(req.ID); err != nil {
		writeErr(w, http.StatusConflict, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "killed": req.ID})
}

func (g *Gateway) handleChaosRestart(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if !isLoopbackRequest(r) {
		writeErr(w, http.StatusForbidden, "chaos panel is localhost-only")
		return
	}
	if g.cfg.Supervisor == nil {
		writeErr(w, http.StatusBadRequest, "gateway is not supervising raftkv processes (start with -manage-raft)")
		return
	}
	var req struct {
		ID string `json:"id"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 1024)).Decode(&req); err != nil || req.ID == "" {
		writeErr(w, http.StatusBadRequest, "node id required")
		return
	}
	if err := g.cfg.Supervisor.StartNode(req.ID); err != nil {
		writeErr(w, http.StatusConflict, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "started": req.ID})
}

func (g *Gateway) handleSSE(w http.ResponseWriter, r *http.Request) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming unsupported", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")

	ch := make(chan []byte, 64)
	g.sseMu.Lock()
	g.sseSubscribers[ch] = struct{}{}
	g.sseMu.Unlock()
	defer func() {
		g.sseMu.Lock()
		delete(g.sseSubscribers, ch)
		g.sseMu.Unlock()
	}()

	_, _ = w.Write([]byte("event: hello\ndata: {\"ok\":true}\n\n"))
	flusher.Flush()

	for {
		select {
		case <-r.Context().Done():
			return
		case <-g.stopCh:
			return
		case msg := <-ch:
			_, _ = w.Write(msg)
			flusher.Flush()
		}
	}
}

func (g *Gateway) broadcastSSE(kind string, payload any) {
	b, err := json.Marshal(payload)
	if err != nil {
		return
	}
	msg := []byte(fmt.Sprintf("event: %s\ndata: %s\n\n", kind, string(b)))
	g.sseMu.Lock()
	for ch := range g.sseSubscribers {
		select {
		case ch <- msg:
		default:
			// Drop for slow browser tab instead of blocking ingestion
		}
	}
	g.sseMu.Unlock()
}

func evtKey(idx uint64) string         { return fmt.Sprintf("evt:%012d", idx) }
func ckptKey(size uint64) string       { return fmt.Sprintf("ckpt:%012d", size) }
func idxKey(node string, seq uint64) string { return fmt.Sprintf("idx:%s:%010d", node, seq) }

func isValidNodeName(name string) bool {
	if len(name) == 0 || len(name) > 64 {
		return false
	}
	for _, c := range name {
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_') {
			return false
		}
	}
	return true
}

func isAllowedEventType(t string) bool {
	switch t {
	case types.EventDeauthAlert, types.EventSpectrumSummary, types.EventHeartbeat,
		types.EventCheckIn, types.EventCheckOut, types.EventUnknownTag:
		return true
	default:
		return false
	}
}

func isLoopbackRequest(r *http.Request) bool {
	if r.Header.Get("Sec-Fetch-Site") == "cross-site" {
		return false
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]any{"error": msg})
}

// Unused import guard for filepath.
var _ = filepath.Join
var _ = os.ErrNotExist
