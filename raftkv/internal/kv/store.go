// Package kv is the replicated state machine (an in-memory map) and its HTTP API.
package kv

import (
	"encoding/json"
	"sort"
	"sync"
)

// Cmd is the replicated command. (CID, Seq) gives exactly-once semantics:
// a client retrying after a timeout reuses the same pair and is deduplicated.
type Cmd struct {
	Op  string `json:"op"` // get | put | delete
	Key string `json:"key"`
	Val string `json:"val,omitempty"`
	CID string `json:"cid"`
	Seq uint64 `json:"seq"`
}

type Result struct {
	Found bool   `json:"found"`
	Val   string `json:"val,omitempty"`
}

type session struct {
	Seq uint64 `json:"seq"`
	Res Result `json:"res"`
}

type snapshotState struct {
	Data map[string]string  `json:"data"`
	Sess map[string]session `json:"sess"`
}

type Store struct {
	mu   sync.RWMutex
	data map[string]string
	sess map[string]session
}

func NewStore() *Store {
	return &Store{data: map[string]string{}, sess: map[string]session{}}
}

// Apply executes a committed command. It must be deterministic.
func (s *Store) Apply(b []byte) any {
	var c Cmd
	if json.Unmarshal(b, &c) != nil {
		return Result{}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if ss, ok := s.sess[c.CID]; ok && c.Seq <= ss.Seq {
		if c.Seq == ss.Seq {
			return ss.Res // duplicate of the latest request: replay its result
		}
		return Result{} // older duplicate; the client has long moved on
	}
	var r Result
	switch c.Op {
	case "put":
		s.data[c.Key] = c.Val
	case "delete":
		delete(s.data, c.Key)
	case "get":
		r.Val, r.Found = s.data[c.Key]
	}
	s.sess[c.CID] = session{Seq: c.Seq, Res: r}
	return r
}

// Local reads without consensus. Used by ReadIndex (after quorum+apply check)
// and by the deliberately buggy -stale-reads mode.
func (s *Store) Local(key string) Result {
	s.mu.RLock()
	defer s.mu.RUnlock()
	v, ok := s.data[key]
	return Result{Found: ok, Val: v}
}

// Snapshot serializes both the key-value data and client deduplication sessions.
func (s *Store) Snapshot() ([]byte, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return json.Marshal(snapshotState{
		Data: s.data,
		Sess: s.sess,
	})
}

// Restore replaces the state machine contents from a snapshot produced by Snapshot.
func (s *Store) Restore(b []byte) error {
	var st snapshotState
	if len(b) > 0 {
		if err := json.Unmarshal(b, &st); err != nil {
			return err
		}
	}
	if st.Data == nil {
		st.Data = map[string]string{}
	}
	if st.Sess == nil {
		st.Sess = map[string]session{}
	}
	s.mu.Lock()
	s.data = st.Data
	s.sess = st.Sess
	s.mu.Unlock()
	return nil
}

// Entry is one key-value pair returned by List for UI inspection.
type Entry struct {
	Key string `json:"key"`
	Val string `json:"val"`
}

// List returns up to limit sorted key-value entries and the total key count.
func (s *Store) List(limit int) ([]Entry, int) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	total := len(s.data)
	keys := make([]string, 0, total)
	for k := range s.data {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	if limit > 0 && len(keys) > limit {
		keys = keys[:limit]
	}
	out := make([]Entry, 0, len(keys))
	for _, k := range keys {
		out = append(out, Entry{Key: k, Val: s.data[k]})
	}
	return out, total
}
