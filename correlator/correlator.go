package correlator

import (
	"encoding/json"
	"fmt"
	"sync"
	"time"

	"proofgrid/internal/types"
)

// Config controls correlation rule windows.
type Config struct {
	AttackAccessWindowSec int64 // default 60s
	HeartbeatIntervalSec  int64 // default 10s (3 intervals => 30s silent)
	UnknownTagWindowSec   int64 // default 300s (5 minutes)
	UnknownTagThreshold   int   // default 3
}

func DefaultConfig() Config {
	return Config{
		AttackAccessWindowSec: 60,
		HeartbeatIntervalSec:  10,
		UnknownTagWindowSec:   300,
		UnknownTagThreshold:   3,
	}
}

type deauthData struct {
	State string `json:"state"`
}

// Engine implements the three explainable ProofGrid correlation rules.
type Engine struct {
	mu  sync.Mutex
	cfg Config

	// Recent events for Rule 1 (Attack during access)
	recentDeauthAlerts []types.StoredEvent
	recentAccess       []types.StoredEvent // check_in or unknown_tag
	lastAttackIncUnix  int64
	lastAttackIncID    string

	// Per-node tracking for Rule 2 (Silent node)
	lastNodeSeen   map[string]int64
	lastNodeEvtIdx map[string]uint64
	silentAlerted  map[string]bool

	// Unknown tag window for Rule 3 (Repeated unknown tags)
	unknownTags         []types.StoredEvent
	lastUnknownIncUnix  int64

	// All incidents indexed by ID
	incidents map[string]*types.Incident
	order     []string
	nextSeq   uint64
}

func New(cfg Config) *Engine {
	if cfg.AttackAccessWindowSec <= 0 {
		cfg.AttackAccessWindowSec = 60
	}
	if cfg.HeartbeatIntervalSec <= 0 {
		cfg.HeartbeatIntervalSec = 10
	}
	if cfg.UnknownTagWindowSec <= 0 {
		cfg.UnknownTagWindowSec = 300
	}
	if cfg.UnknownTagThreshold <= 0 {
		cfg.UnknownTagThreshold = 3
	}
	return &Engine{
		cfg:            cfg,
		lastNodeSeen:   map[string]int64{},
		lastNodeEvtIdx: map[string]uint64{},
		silentAlerted:  map[string]bool{},
		incidents:      map[string]*types.Incident{},
	}
}

// Restore reloads persisted incidents at gateway startup.
func (e *Engine) Restore(incs []types.Incident) {
	e.mu.Lock()
	defer e.mu.Unlock()
	for _, inc := range incs {
		cp := inc
		if _, exists := e.incidents[cp.ID]; !exists {
			e.order = append(e.order, cp.ID)
		}
		e.incidents[cp.ID] = &cp
		e.nextSeq++
	}
}

// Observe evaluates Rule 1 and Rule 3 against a newly committed event,
// returning any newly created or updated incidents to persist.
func (e *Engine) Observe(evt types.StoredEvent, body types.EventBody) []types.Incident {
	e.mu.Lock()
	defer e.mu.Unlock()

	var changed []types.Incident

	// Update liveness tracking for non-gateway devices
	if evt.Node != "" && evt.Node != "gateway" {
		e.lastNodeSeen[evt.Node] = evt.RxUnix
		e.lastNodeEvtIdx[evt.Node] = evt.Idx
		e.silentAlerted[evt.Node] = false
	}

	now := evt.RxUnix
	cutoff1 := now - e.cfg.AttackAccessWindowSec

	isAlertDeauth := false
	if evt.Type == types.EventDeauthAlert {
		var d deauthData
		if json.Unmarshal(body.Data, &d) == nil && d.State == "ALERT" {
			isAlertDeauth = true
		}
	}
	isAccess := evt.Type == types.EventCheckIn || evt.Type == types.EventUnknownTag

	if isAlertDeauth {
		e.recentDeauthAlerts = pruneBefore(append(e.recentDeauthAlerts, evt), cutoff1)
		e.recentAccess = pruneBefore(e.recentAccess, cutoff1)
		if len(e.recentAccess) > 0 {
			idxs := make([]uint64, 0, len(e.recentAccess)+1)
			for _, a := range e.recentAccess {
				idxs = append(idxs, a.Idx)
			}
			idxs = append(idxs, evt.Idx)
			inc := e.recordAttackDuringAccess(now, evt.Node, idxs)
			changed = append(changed, inc)
		}
	}

	if isAccess {
		e.recentAccess = pruneBefore(append(e.recentAccess, evt), cutoff1)
		e.recentDeauthAlerts = pruneBefore(e.recentDeauthAlerts, cutoff1)
		if len(e.recentDeauthAlerts) > 0 {
			idxs := make([]uint64, 0, len(e.recentDeauthAlerts)+1)
			for _, d := range e.recentDeauthAlerts {
				idxs = append(idxs, d.Idx)
			}
			idxs = append(idxs, evt.Idx)
			inc := e.recordAttackDuringAccess(now, evt.Node, idxs)
			changed = append(changed, inc)
		}
	}

	// Rule 3: Repeated unknown tags (3 unknown_tag within 5 minutes)
	if evt.Type == types.EventUnknownTag {
		cutoff3 := now - e.cfg.UnknownTagWindowSec
		e.unknownTags = pruneBefore(append(e.unknownTags, evt), cutoff3)
		if len(e.unknownTags) >= e.cfg.UnknownTagThreshold && (e.lastUnknownIncUnix == 0 || now-e.lastUnknownIncUnix >= e.cfg.UnknownTagWindowSec) {
			idxs := make([]uint64, 0, len(e.unknownTags))
			for _, u := range e.unknownTags {
				idxs = append(idxs, u.Idx)
			}
			e.nextSeq++
			id := fmt.Sprintf("inc-%06d", e.nextSeq)
			inc := &types.Incident{
				ID:         id,
				Severity:   "medium",
				Rule:       "repeated_unknown_tags",
				Summary:    fmt.Sprintf("%d unknown RFID tags scanned within %d s", len(e.unknownTags), e.cfg.UnknownTagWindowSec),
				Node:       evt.Node,
				EventIdxs:  idxs,
				OpenedUnix: now,
			}
			e.incidents[id] = inc
			e.order = append(e.order, id)
			e.lastUnknownIncUnix = now
			changed = append(changed, *inc)
		}
	}

	return changed
}

func (e *Engine) recordAttackDuringAccess(now int64, node string, idxs []uint64) types.Incident {
	if e.lastAttackIncID != "" && now-e.lastAttackIncUnix <= e.cfg.AttackAccessWindowSec {
		inc := e.incidents[e.lastAttackIncID]
		inc.EventIdxs = mergeUniqueIdxs(inc.EventIdxs, idxs)
		return *inc
	}
	e.nextSeq++
	id := fmt.Sprintf("inc-%06d", e.nextSeq)
	inc := &types.Incident{
		ID:         id,
		Severity:   "high",
		Rule:       "attack_during_access",
		Summary:    fmt.Sprintf("Wi-Fi deauth ALERT within %ds of physical access event", e.cfg.AttackAccessWindowSec),
		Node:       node,
		EventIdxs:  mergeUniqueIdxs(nil, idxs),
		OpenedUnix: now,
	}
	e.incidents[id] = inc
	e.order = append(e.order, id)
	e.lastAttackIncUnix = now
	e.lastAttackIncID = id
	return *inc
}

// CheckSilentNodes evaluates Rule 2 (no heartbeat/event for 3 intervals) at current unix time.
func (e *Engine) CheckSilentNodes(nowUnix int64, activeNodes []string) []types.Incident {
	e.mu.Lock()
	defer e.mu.Unlock()
	silenceThreshold := e.cfg.HeartbeatIntervalSec * 3
	var out []types.Incident
	for _, node := range activeNodes {
		lastSeen, seen := e.lastNodeSeen[node]
		if !seen || e.silentAlerted[node] {
			continue
		}
		if nowUnix-lastSeen >= silenceThreshold {
			e.silentAlerted[node] = true
			e.nextSeq++
			id := fmt.Sprintf("inc-%06d", e.nextSeq)
			var idxs []uint64
			if idx := e.lastNodeEvtIdx[node]; idx > 0 {
				idxs = []uint64{idx}
			}
			inc := &types.Incident{
				ID:         id,
				Severity:   "medium",
				Rule:       "silent_node",
				Summary:    fmt.Sprintf("Node %s silent for >= %ds (3 intervals; possible jamming or tampering)", node, silenceThreshold),
				Node:       node,
				EventIdxs:  idxs,
				OpenedUnix: nowUnix,
			}
			e.incidents[id] = inc
			e.order = append(e.order, id)
			out = append(out, *inc)
		}
	}
	return out
}

func (e *Engine) List() []types.Incident {
	e.mu.Lock()
	defer e.mu.Unlock()
	out := make([]types.Incident, 0, len(e.order))
	for i := len(e.order) - 1; i >= 0; i-- {
		if inc, ok := e.incidents[e.order[i]]; ok {
			out = append(out, *inc)
		}
	}
	return out
}

func (e *Engine) Get(id string) (types.Incident, bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	inc, ok := e.incidents[id]
	if !ok {
		return types.Incident{}, false
	}
	return *inc, true
}

func pruneBefore(evts []types.StoredEvent, minUnix int64) []types.StoredEvent {
	out := evts[:0]
	for _, ev := range evts {
		if ev.RxUnix >= minUnix {
			out = append(out, ev)
		}
	}
	return out
}

func mergeUniqueIdxs(base, add []uint64) []uint64 {
	seen := make(map[uint64]bool, len(base)+len(add))
	out := make([]uint64, 0, len(base)+len(add))
	for _, v := range base {
		if !seen[v] {
			seen[v] = true
			out = append(out, v)
		}
	}
	for _, v := range add {
		if !seen[v] {
			seen[v] = true
			out = append(out, v)
		}
	}
	return out
}

// SeedLastSeen sets initial seen timestamp (e.g. during startup recovery).
func (e *Engine) SeedLastSeen(node string, rxUnix int64, idx uint64) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if rxUnix > e.lastNodeSeen[node] {
		e.lastNodeSeen[node] = rxUnix
		e.lastNodeEvtIdx[node] = idx
	}
}

// IsSilent reports whether a node has exceeded 3 heartbeat intervals.
func (e *Engine) IsSilent(node string, nowUnix int64) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	last, ok := e.lastNodeSeen[node]
	if !ok {
		return false
	}
	return nowUnix-last >= e.cfg.HeartbeatIntervalSec*3
}

// Unused import guard for time in case needed later.
var _ = time.Now
