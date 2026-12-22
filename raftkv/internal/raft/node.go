// Package raft is a compact implementation of the Raft consensus algorithm
// (leader election, log replication, persistence, ReadIndex, and log
// compaction/snapshots) with an HTTP+JSON transport.
package raft

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"math/rand"
	"net/http"
	"sync"
	"time"
)

const (
	heartbeat      = 50 * time.Millisecond
	electionMin    = 300 * time.Millisecond
	electionSpread = 300 * time.Millisecond
	rpcTimeout     = 700 * time.Millisecond
	maxBatch       = 256
)

type Role int

const (
	Follower Role = iota
	Candidate
	Leader
)

func (r Role) String() string { return [...]string{"follower", "candidate", "leader"}[r] }

// Entry is one replicated log record. A nil Cmd is the leader's no-op.
type Entry struct {
	Term uint64          `json:"term"`
	Cmd  json.RawMessage `json:"cmd,omitempty"`
}

type (
	VoteReq struct {
		Term, LastIndex, LastTerm uint64
		Candidate                 string
	}
	VoteResp struct {
		Term    uint64
		Granted bool
	}
	AppendReq struct {
		Term, PrevIndex, PrevTerm, Commit uint64
		ReadSeq                           uint64 `json:"read_seq,omitempty"`
		Leader                            string
		Entries                           []Entry
	}
	AppendResp struct {
		Term, ConflictIndex uint64
		Success             bool
	}
	SnapshotReq struct {
		Term, LastIncludedIndex, LastIncludedTerm uint64
		ReadSeq                                   uint64 `json:"read_seq,omitempty"`
		Leader                                    string
		Data                                      []byte
	}
	SnapshotResp struct {
		Term uint64
	}
	// Status is a point-in-time view of a node, served at /status.
	Status struct {
		ID, Role, Leader                 string
		Term, Commit, Applied, LastIndex uint64
		SnapIndex, SnapTerm              uint64
		LogLen                           int
		WALBytes                         int64
		ReadIndexOps, LogOps, SnapCount  uint64
		Lag                              map[string]uint64 `json:",omitempty"`
	}
)

// NotLeaderError means the command was definitely NOT appended.
type NotLeaderError struct{ Leader string }

func (e *NotLeaderError) Error() string { return "not leader" }

var (
	// ErrTimeout and ErrLost mean the outcome is unknown: the entry may still commit.
	ErrTimeout = errors.New("timed out: outcome unknown")
	ErrLost    = errors.New("leadership lost: outcome unknown")
)

type Config struct {
	ID                string
	Peers             map[string]string // other nodes: id -> raft address
	Dir               string
	Fsync             bool
	SnapshotThreshold int // take a snapshot when applied - snapIndex >= threshold (0 disables)
	Apply             func(cmd []byte) any
	Snapshot          func() ([]byte, error)
	Restore           func([]byte) error
}

type waiter struct {
	term uint64
	ch   chan result
}

type readWaiter struct {
	term    uint64
	reqSeq  uint64
	readIdx uint64
	ch      chan error
	done    bool
}

type result struct {
	v   any
	err error
}

type Node struct {
	cfg    Config
	client *http.Client
	w      *wal
	kick   chan struct{}
	stop   chan struct{}

	// Lock ordering: always acquire snapMu before mu if both are held.
	snapMu sync.Mutex

	mu             sync.Mutex
	stopped        bool
	role           Role
	term           uint64
	votedFor       string
	log            []Entry // log[0] is a sentinel for snapIndex; index i lives at log[i-snapIndex]
	snapIndex      uint64
	snapTerm       uint64
	commit         uint64
	applied        uint64
	leader         string
	leaderNoOpIdx  uint64
	deadline       time.Time
	lastBeat       time.Time
	next           map[string]uint64
	match          map[string]uint64
	busy           map[string]bool
	needHB         map[string]bool
	peerReadSeq    map[string]uint64
	readSeq        uint64
	readWaiters    []*readWaiter
	waiters        map[uint64]*waiter
	pendingSnap    []byte
	pendingSnapIdx uint64
	snapWaiters    []chan error
	readIndexOps   uint64
	logOps         uint64
	snapCount      uint64
}

func New(cfg Config) (*Node, error) {
	w, term, vote, snap, lg, err := openWAL(cfg.Dir, cfg.Fsync)
	if err != nil {
		return nil, err
	}
	if snap.Index > 0 && cfg.Restore != nil {
		if err := cfg.Restore(snap.Data); err != nil {
			w.f.Close()
			return nil, err
		}
	}
	n := &Node{
		cfg:         cfg,
		w:           w,
		term:        term,
		votedFor:    vote,
		snapIndex:   snap.Index,
		snapTerm:    snap.Term,
		commit:      snap.Index,
		applied:     snap.Index,
		log:         append([]Entry{{Term: snap.Term}}, lg...),
		next:        map[string]uint64{},
		match:       map[string]uint64{},
		busy:        map[string]bool{},
		needHB:      map[string]bool{},
		peerReadSeq: map[string]uint64{},
		waiters:     map[uint64]*waiter{},
		kick:        make(chan struct{}, 1),
		stop:        make(chan struct{}),
		client: &http.Client{Timeout: rpcTimeout, Transport: &http.Transport{
			MaxIdleConnsPerHost: 2, IdleConnTimeout: 30 * time.Second}},
	}
	n.resetDeadline()
	return n, nil
}

func (n *Node) Start() { go n.ticker(); go n.applier() }

// Stop halts the node like a crash: persisted state stays on disk.
func (n *Node) Stop() {
	n.mu.Lock()
	if n.stopped {
		n.mu.Unlock()
		return
	}
	n.stopped = true
	n.failWaiters(0)
	n.failReadWaiters()
	for _, ch := range n.snapWaiters {
		ch <- ErrLost
	}
	n.snapWaiters = nil
	close(n.stop)
	n.w.f.Close()
	n.mu.Unlock()
	n.client.CloseIdleConnections()
}

func (n *Node) Status() Status {
	n.mu.Lock()
	defer n.mu.Unlock()
	li := n.lastIndex()
	s := Status{
		ID:           n.cfg.ID,
		Role:         n.role.String(),
		Leader:       n.leader,
		Term:         n.term,
		Commit:       n.commit,
		Applied:      n.applied,
		LastIndex:    li,
		SnapIndex:    n.snapIndex,
		SnapTerm:     n.snapTerm,
		LogLen:       len(n.log) - 1,
		WALBytes:     n.w.size,
		ReadIndexOps: n.readIndexOps,
		LogOps:       n.logOps,
		SnapCount:    n.snapCount,
	}
	if n.role == Leader {
		s.Lag = map[string]uint64{}
		for id, m := range n.match {
			if li >= m {
				s.Lag[id] = li - m
			} else {
				s.Lag[id] = 0
			}
		}
	}
	return s
}

// Propose appends cmd (valid JSON) and waits for it to be applied. It returns
// *NotLeaderError if this node is not leader (nothing was appended).
func (n *Node) Propose(cmd []byte, timeout time.Duration) (any, error) {
	n.mu.Lock()
	if n.stopped || n.role != Leader {
		l := n.leader
		n.mu.Unlock()
		return nil, &NotLeaderError{Leader: l}
	}
	n.log = append(n.log, Entry{Term: n.term, Cmd: cmd})
	idx := n.lastIndex()
	n.must(n.w.write(rec{T: "e", I: idx, Term: n.term, Cmd: cmd}))
	n.logOps++
	w := &waiter{term: n.term, ch: make(chan result, 1)}
	n.waiters[idx] = w
	n.advanceCommit()
	n.broadcast()
	n.mu.Unlock()

	t := time.NewTimer(timeout)
	defer t.Stop()
	select {
	case r := <-w.ch:
		return r.v, r.err
	case <-n.stop:
		return nil, ErrLost
	case <-t.C:
		n.mu.Lock()
		if n.waiters[idx] == w {
			delete(n.waiters, idx)
		}
		n.mu.Unlock()
		return nil, ErrTimeout
	}
}

// ReadIndex confirms leadership via a heartbeat quorum and waits until the state
// machine has applied up through the read index, enabling linearizable reads
// without writing to the Raft log or WAL.
func (n *Node) ReadIndex(timeout time.Duration) error {
	n.mu.Lock()
	if n.stopped || n.role != Leader {
		l := n.leader
		n.mu.Unlock()
		return &NotLeaderError{Leader: l}
	}
	if len(n.cfg.Peers) == 0 {
		if n.applied >= n.commit {
			n.readIndexOps++
			n.mu.Unlock()
			return nil
		}
		rw := &readWaiter{term: n.term, readIdx: n.commit, ch: make(chan error, 1)}
		n.readWaiters = append(n.readWaiters, rw)
		n.kickApplier()
		n.mu.Unlock()
		return n.waitRead(rw, timeout)
	}

	readIdx := n.commit
	if readIdx < n.leaderNoOpIdx {
		readIdx = n.leaderNoOpIdx
	}
	n.readSeq++
	rw := &readWaiter{
		term:    n.term,
		reqSeq:  n.readSeq,
		readIdx: readIdx,
		ch:      make(chan error, 1),
	}
	n.readWaiters = append(n.readWaiters, rw)
	for id := range n.cfg.Peers {
		n.needHB[id] = true
	}
	n.broadcast()
	n.mu.Unlock()
	return n.waitRead(rw, timeout)
}

func (n *Node) waitRead(rw *readWaiter, timeout time.Duration) error {
	t := time.NewTimer(timeout)
	defer t.Stop()
	select {
	case err := <-rw.ch:
		return err
	case <-n.stop:
		return ErrLost
	case <-t.C:
		n.mu.Lock()
		rw.done = true
		n.mu.Unlock()
		return ErrTimeout
	}
}

// TakeSnapshot forces a snapshot and WAL compaction up through the current
// applied index if there are uncompacted applied entries.
func (n *Node) TakeSnapshot() error {
	if n.cfg.Snapshot == nil {
		return nil
	}
	n.mu.Lock()
	if n.stopped {
		n.mu.Unlock()
		return ErrLost
	}
	if n.applied <= n.snapIndex {
		n.mu.Unlock()
		return nil
	}
	ch := make(chan error, 1)
	n.snapWaiters = append(n.snapWaiters, ch)
	n.kickApplier()
	n.mu.Unlock()

	select {
	case err := <-ch:
		return err
	case <-n.stop:
		return ErrLost
	}
}

// Handler serves the Raft RPCs; mount it on the node's raft address.
func (n *Node) Handler() http.Handler {
	m := http.NewServeMux()
	m.HandleFunc("/raft/vote", rpc(n.onVote))
	m.HandleFunc("/raft/append", rpc(n.onAppend))
	m.HandleFunc("/raft/snapshot", rpc(n.onSnapshot))
	return m
}

func rpc[Q, R any](f func(Q) (R, bool)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var q Q
		if json.NewDecoder(r.Body).Decode(&q) != nil {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		resp, ok := f(q)
		if !ok {
			http.Error(w, "stopped", http.StatusServiceUnavailable)
			return
		}
		json.NewEncoder(w).Encode(resp)
	}
}

// ---- internals; everything below runs with n.mu held unless noted ----

func (n *Node) must(err error) {
	if err != nil {
		panic("raft: wal write failed: " + err.Error()) // crash-stop: never ack unpersisted state
	}
}

func (n *Node) lastIndex() uint64       { return n.snapIndex + uint64(len(n.log)-1) }
func (n *Node) logTerm(i uint64) uint64 { return n.log[i-n.snapIndex].Term }
func (n *Node) logEntry(i uint64) Entry { return n.log[i-n.snapIndex] }

func (n *Node) resetDeadline() {
	n.deadline = time.Now().Add(electionMin + time.Duration(rand.Int63n(int64(electionSpread))))
}

func (n *Node) persistMeta() { n.must(n.w.write(rec{T: "m", Term: n.term, Vote: n.votedFor})) }

func (n *Node) kickApplier() {
	select {
	case n.kick <- struct{}{}:
	default:
	}
}

func (n *Node) stepDown(term uint64) {
	if term > n.term {
		n.term, n.votedFor = term, ""
		n.persistMeta()
	}
	n.role, n.leader = Follower, ""
	n.failReadWaiters()
	n.resetDeadline()
}

func (n *Node) failWaiters(from uint64) {
	for i, w := range n.waiters {
		if i >= from {
			w.ch <- result{err: ErrLost}
			delete(n.waiters, i)
		}
	}
}

func (n *Node) failReadWaiters() {
	for _, rw := range n.readWaiters {
		if !rw.done {
			rw.done = true
			rw.ch <- ErrLost
		}
	}
	n.readWaiters = nil
}

func (n *Node) hasReadQuorum(reqSeq uint64) bool {
	c := 1
	for id := range n.cfg.Peers {
		if n.peerReadSeq[id] >= reqSeq {
			c++
		}
	}
	return c*2 > len(n.cfg.Peers)+1
}

func (n *Node) resolveReadWaiters() {
	if len(n.readWaiters) == 0 {
		return
	}
	if n.role != Leader {
		n.failReadWaiters()
		return
	}
	kept := n.readWaiters[:0]
	for _, rw := range n.readWaiters {
		if rw.done {
			continue
		}
		if rw.term != n.term {
			rw.done = true
			rw.ch <- ErrLost
			continue
		}
		if n.applied < rw.readIdx {
			kept = append(kept, rw)
			continue
		}
		if rw.reqSeq == 0 || n.hasReadQuorum(rw.reqSeq) {
			rw.done = true
			n.readIndexOps++
			rw.ch <- nil
			continue
		}
		kept = append(kept, rw)
	}
	n.readWaiters = kept
}

func (n *Node) ticker() {
	t := time.NewTicker(10 * time.Millisecond)
	defer t.Stop()
	for {
		select {
		case <-n.stop:
			return
		case <-t.C:
			n.tick()
		}
	}
}

func (n *Node) tick() {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.stopped {
		return
	}
	now := time.Now()
	if n.role == Leader {
		if now.Sub(n.lastBeat) >= heartbeat {
			n.lastBeat = now
			if len(n.readWaiters) > 0 {
				for id := range n.cfg.Peers {
					n.needHB[id] = true
				}
			}
			n.broadcast()
		}
	} else if now.After(n.deadline) {
		n.startElection()
	}
}

func (n *Node) startElection() {
	n.role, n.leader = Candidate, ""
	n.term++
	n.votedFor = n.cfg.ID
	n.persistMeta()
	n.resetDeadline()
	term, li := n.term, n.lastIndex()
	req := VoteReq{Term: term, Candidate: n.cfg.ID, LastIndex: li, LastTerm: n.logTerm(li)}
	votes := 1
	if len(n.cfg.Peers) == 0 {
		n.becomeLeader()
		return
	}
	for _, addr := range n.cfg.Peers {
		go func(addr string) {
			var resp VoteResp
			if !n.call(addr, "/raft/vote", req, &resp) {
				return
			}
			n.mu.Lock()
			defer n.mu.Unlock()
			if n.stopped {
				return
			}
			if resp.Term > n.term {
				n.stepDown(resp.Term)
				return
			}
			if n.role != Candidate || n.term != term || !resp.Granted {
				return
			}
			if votes++; votes*2 > len(n.cfg.Peers)+1 {
				n.becomeLeader()
			}
		}(addr)
	}
}

func (n *Node) becomeLeader() {
	n.role, n.leader = Leader, n.cfg.ID
	for id := range n.cfg.Peers {
		n.next[id], n.match[id], n.busy[id] = n.lastIndex()+1, 0, false
		n.needHB[id], n.peerReadSeq[id] = false, 0
	}
	// A no-op in the new term lets the leader commit entries from earlier terms.
	n.log = append(n.log, Entry{Term: n.term})
	n.leaderNoOpIdx = n.lastIndex()
	n.must(n.w.write(rec{T: "e", I: n.lastIndex(), Term: n.term}))
	n.advanceCommit()
	n.lastBeat = time.Now()
	n.broadcast()
}

func (n *Node) broadcast() {
	for id := range n.cfg.Peers {
		n.replicate(id)
	}
}

func (n *Node) replicate(id string) {
	if n.busy[id] {
		return
	}
	n.busy[id] = true
	n.needHB[id] = false
	ni := n.next[id]
	hbSeq := n.readSeq
	term := n.term

	if ni <= n.snapIndex {
		leaderID := n.cfg.ID
		go func() {
			n.snapMu.Lock()
			snap, err := readSnapshot(n.cfg.Dir)
			n.snapMu.Unlock()
			if err != nil || snap.Index == 0 {
				n.mu.Lock()
				n.busy[id] = false
				n.mu.Unlock()
				return
			}
			req := SnapshotReq{
				Term:              term,
				Leader:            leaderID,
				LastIncludedIndex: snap.Index,
				LastIncludedTerm:  snap.Term,
				ReadSeq:           hbSeq,
				Data:              snap.Data,
			}
			var resp SnapshotResp
			ok := n.call(n.cfg.Peers[id], "/raft/snapshot", req, &resp)
			n.mu.Lock()
			defer n.mu.Unlock()
			n.busy[id] = false
			if n.stopped || !ok {
				return
			}
			if resp.Term > n.term {
				n.stepDown(resp.Term)
				return
			}
			if n.role != Leader || n.term != term {
				return
			}
			if hbSeq > n.peerReadSeq[id] {
				n.peerReadSeq[id] = hbSeq
			}
			n.match[id] = max(n.match[id], snap.Index)
			n.next[id] = max(n.next[id], n.match[id]+1)
			n.advanceCommit()
			n.resolveReadWaiters()
			if n.next[id] <= n.lastIndex() || n.needHB[id] {
				n.replicate(id)
			}
		}()
		return
	}

	start := ni - n.snapIndex
	end := min(uint64(len(n.log)), start+maxBatch)
	req := AppendReq{
		Term:      term,
		Leader:    n.cfg.ID,
		PrevIndex: ni - 1,
		PrevTerm:  n.logTerm(ni - 1),
		Commit:    n.commit,
		ReadSeq:   hbSeq,
		Entries:   append([]Entry(nil), n.log[start:end]...),
	}
	go func() {
		var resp AppendResp
		ok := n.call(n.cfg.Peers[id], "/raft/append", req, &resp)
		n.mu.Lock()
		defer n.mu.Unlock()
		n.busy[id] = false
		if n.stopped || !ok {
			return
		}
		if resp.Term > n.term {
			n.stepDown(resp.Term)
			return
		}
		if n.role != Leader || n.term != req.Term {
			return
		}
		if req.ReadSeq > n.peerReadSeq[id] {
			n.peerReadSeq[id] = req.ReadSeq
		}
		if resp.Success {
			n.match[id] = max(n.match[id], req.PrevIndex+uint64(len(req.Entries)))
			n.next[id] = max(n.next[id], n.match[id]+1)
			n.advanceCommit()
		} else {
			n.next[id] = max(1, min(resp.ConflictIndex, n.next[id]-1))
		}
		n.resolveReadWaiters()
		if n.next[id] <= n.lastIndex() || n.needHB[id] {
			n.replicate(id)
		}
	}()
}

// advanceCommit commits the highest current-term index stored on a majority.
func (n *Node) advanceCommit() {
	for i := n.lastIndex(); i > n.commit && n.logTerm(i) == n.term; i-- {
		c := 1
		for _, m := range n.match {
			if m >= i {
				c++
			}
		}
		if c*2 > len(n.cfg.Peers)+1 {
			n.commit = i
			n.kickApplier()
			return
		}
	}
}

func (n *Node) onVote(q VoteReq) (VoteResp, bool) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.stopped {
		return VoteResp{}, false
	}
	if q.Term > n.term {
		n.stepDown(q.Term)
	}
	granted := false
	if q.Term == n.term && (n.votedFor == "" || n.votedFor == q.Candidate) {
		li := n.lastIndex()
		if lt := n.logTerm(li); q.LastTerm > lt || (q.LastTerm == lt && q.LastIndex >= li) {
			n.votedFor, granted = q.Candidate, true
			n.persistMeta() // persist the vote before replying
			n.resetDeadline()
		}
	}
	return VoteResp{Term: n.term, Granted: granted}, true
}

func (n *Node) onAppend(q AppendReq) (AppendResp, bool) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.stopped {
		return AppendResp{}, false
	}
	if q.Term < n.term {
		return AppendResp{Term: n.term}, true
	}
	if q.Term > n.term {
		n.stepDown(q.Term)
	}
	n.role, n.leader = Follower, q.Leader
	n.resetDeadline()

	if q.PrevIndex < n.snapIndex {
		if q.PrevIndex+uint64(len(q.Entries)) <= n.snapIndex {
			// Nothing here extends beyond our snapshot, which is already committed. Do
			// NOT advance commit from q.Commit: our log past the snapshot is unverified
			// against this leader and may hold divergent uncommitted entries.
			return AppendResp{Term: n.term, Success: true}, true
		}
		skip := n.snapIndex - q.PrevIndex
		q.Entries = q.Entries[skip:]
		q.PrevIndex = n.snapIndex
		q.PrevTerm = n.snapTerm
	}
	if q.PrevIndex > n.lastIndex() {
		return AppendResp{Term: n.term, ConflictIndex: n.lastIndex() + 1}, true
	}
	if t := n.logTerm(q.PrevIndex); t != q.PrevTerm {
		ci := q.PrevIndex
		for ci > n.snapIndex+1 && n.logTerm(ci-1) == t {
			ci--
		}
		return AppendResp{Term: n.term, ConflictIndex: ci}, true
	}
	var recs []rec
	for i, e := range q.Entries {
		idx := q.PrevIndex + 1 + uint64(i)
		if idx <= n.lastIndex() {
			if n.logTerm(idx) == e.Term {
				continue
			}
			n.failWaiters(idx)
			n.log = n.log[:idx-n.snapIndex]
		}
		n.log = append(n.log, e)
		recs = append(recs, rec{T: "e", I: idx, Term: e.Term, Cmd: e.Cmd})
	}
	if len(recs) > 0 {
		n.must(n.w.write(recs...))
	}
	if nc := min(q.Commit, q.PrevIndex+uint64(len(q.Entries))); nc > n.commit {
		n.commit = nc
		n.kickApplier()
	}
	return AppendResp{Term: n.term, Success: true}, true
}

func (n *Node) onSnapshot(q SnapshotReq) (SnapshotResp, bool) {
	n.snapMu.Lock()
	defer n.snapMu.Unlock()
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.stopped {
		return SnapshotResp{}, false
	}
	if q.Term < n.term {
		return SnapshotResp{Term: n.term}, true
	}
	if q.Term > n.term {
		n.stepDown(q.Term)
	}
	n.role, n.leader = Follower, q.Leader
	n.resetDeadline()

	if q.LastIncludedIndex <= n.snapIndex || q.LastIncludedIndex <= n.commit {
		return SnapshotResp{Term: n.term}, true
	}
	n.must(writeSnapshot(n.cfg.Dir, Snapshot{
		Index: q.LastIncludedIndex,
		Term:  q.LastIncludedTerm,
		Data:  q.Data,
	}, n.cfg.Fsync))

	if q.LastIncludedIndex <= n.lastIndex() && n.logTerm(q.LastIncludedIndex) == q.LastIncludedTerm {
		off := q.LastIncludedIndex - n.snapIndex
		n.log = append([]Entry{{Term: q.LastIncludedTerm}}, n.log[off+1:]...)
	} else {
		n.failWaiters(n.snapIndex + 1)
		n.log = []Entry{{Term: q.LastIncludedTerm}}
	}
	n.snapIndex, n.snapTerm = q.LastIncludedIndex, q.LastIncludedTerm
	if q.LastIncludedIndex > n.commit {
		n.commit = q.LastIncludedIndex
	}
	n.must(n.w.compact(n.term, n.votedFor, n.snapIndex, n.log[1:]))
	n.pendingSnap = append([]byte(nil), q.Data...)
	n.pendingSnapIdx = q.LastIncludedIndex
	n.snapCount++
	n.kickApplier()
	return SnapshotResp{Term: n.term}, true
}

// applier feeds committed entries and installed snapshots to the state machine,
// and performs log compaction/snapshotting so only applier mutates the store.
func (n *Node) applier() {
	for {
		select {
		case <-n.stop:
			return
		case <-n.kick:
		}
		for {
			n.mu.Lock()
			if n.stopped {
				n.mu.Unlock()
				return
			}
			if n.pendingSnap != nil {
				snap := n.pendingSnap
				snapIdx := n.pendingSnapIdx
				n.pendingSnap = nil
				n.mu.Unlock()

				if n.cfg.Restore != nil {
					if err := n.cfg.Restore(snap); err != nil {
						panic("raft: restore snapshot failed: " + err.Error())
					}
				}
				n.mu.Lock()
				if snapIdx > n.applied {
					n.applied = snapIdx
				}
				n.resolveReadWaiters()
				n.mu.Unlock()
				continue
			}
			if n.applied < n.commit {
				idx := n.applied + 1
				e := n.logEntry(idx)
				n.mu.Unlock()

				var res any
				if len(e.Cmd) > 0 && string(e.Cmd) != "null" {
					res = n.cfg.Apply(e.Cmd)
				}
				n.mu.Lock()
				if idx > n.applied {
					n.applied = idx
				}
				if w, ok := n.waiters[idx]; ok {
					delete(n.waiters, idx)
					if w.term == e.Term {
						w.ch <- result{v: res}
					} else {
						w.ch <- result{err: ErrLost}
					}
				}
				n.resolveReadWaiters()
				n.maybeSnapshotLocked()
				n.mu.Unlock()
				continue
			}
			n.maybeSnapshotLocked()
			n.mu.Unlock()
			break
		}
	}
}

// maybeSnapshotLocked checks if an automatic or manual snapshot should run.
// Called with n.mu held; temporarily releases n.mu to respect snapMu -> mu order.
func (n *Node) maybeSnapshotLocked() {
	if n.cfg.Snapshot == nil {
		for _, ch := range n.snapWaiters {
			ch <- nil
		}
		n.snapWaiters = nil
		return
	}
	wantManual := len(n.snapWaiters) > 0
	wantAuto := n.cfg.SnapshotThreshold > 0 && n.applied > n.snapIndex &&
		n.applied-n.snapIndex >= uint64(n.cfg.SnapshotThreshold)
	if !wantAuto && !wantManual {
		return
	}
	if n.applied <= n.snapIndex {
		for _, ch := range n.snapWaiters {
			ch <- nil
		}
		n.snapWaiters = nil
		return
	}
	snapIdx := n.applied
	snapTerm := n.logTerm(snapIdx)
	waiters := n.snapWaiters
	n.snapWaiters = nil
	n.mu.Unlock()

	n.snapMu.Lock()
	data, err := n.cfg.Snapshot()
	if err == nil {
		err = writeSnapshot(n.cfg.Dir, Snapshot{
			Index: snapIdx,
			Term:  snapTerm,
			Data:  data,
		}, n.cfg.Fsync)
	}
	n.mu.Lock()
	if n.stopped {
		err = ErrLost
	} else if err == nil && snapIdx > n.snapIndex {
		off := snapIdx - n.snapIndex
		n.log = append([]Entry{{Term: snapTerm}}, n.log[off+1:]...)
		n.snapIndex, n.snapTerm = snapIdx, snapTerm
		n.must(n.w.compact(n.term, n.votedFor, n.snapIndex, n.log[1:]))
		n.snapCount++
	}
	for _, ch := range waiters {
		ch <- err
	}
	n.snapMu.Unlock()
}

// call performs one RPC. It must NOT be called with n.mu held for long, but the
// goroutines that use it never hold the lock while it runs.
func (n *Node) call(addr, path string, req, resp any) bool {
	b, _ := json.Marshal(req)
	r, err := n.client.Post("http://"+addr+path, "application/json", bytes.NewReader(b))
	if err != nil {
		return false
	}
	defer r.Body.Close()
	if r.StatusCode != http.StatusOK {
		io.Copy(io.Discard, r.Body)
		return false
	}
	return json.NewDecoder(r.Body).Decode(resp) == nil
}
