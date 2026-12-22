package kvclient

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// ErrNotFound is returned when a key does not exist in RaftKV.
var ErrNotFound = errors.New("key not found")

// Store defines the minimal key-value operations required by ProofGrid.
// RaftKV only needs GET, PUT, and DELETE.
type Store interface {
	Get(key string) (string, error)
	Put(key, val string) error
	Delete(key string) error
}

// NodeStatus mirrors raftkv's /status JSON output.
type NodeStatus struct {
	ID        string            `json:"id"`
	Role      string            `json:"role"`
	Term      uint64            `json:"term"`
	Commit    uint64            `json:"commit"`
	Applied   uint64            `json:"applied"`
	LastIndex uint64            `json:"last_index"`
	SnapIndex uint64            `json:"snap_index"`
	SnapCount uint64            `json:"snap_count"`
	WALBytes  int64             `json:"wal_bytes"`
	Leader    string            `json:"leader"`
	Online    bool              `json:"online"`
	Addr      string            `json:"addr"`
	Error     string            `json:"error,omitempty"`
	Lag       map[string]uint64 `json:"lag,omitempty"`
}

// Client talks to a 3-node RaftKV HTTP cluster with automatic leader discovery,
// retry on failover, and (CID, Seq) exactly-once deduplication.
type Client struct {
	addrs  []string
	http   *http.Client
	mu     sync.RWMutex
	leader int
	cid    string
	seq    atomic.Uint64
}

func NewClient(addrs []string) *Client {
	clean := make([]string, 0, len(addrs))
	for _, a := range addrs {
		a = strings.TrimSpace(strings.TrimRight(a, "/"))
		if a != "" {
			if !strings.HasPrefix(a, "http://") && !strings.HasPrefix(a, "https://") {
				a = "http://" + a
			}
			clean = append(clean, a)
		}
	}
	var b [8]byte
	_, _ = rand.Read(b[:])
	return &Client{
		addrs: clean,
		http:  &http.Client{Timeout: 2500 * time.Millisecond},
		cid:   "pg-" + hex.EncodeToString(b[:]),
	}
}

func (c *Client) Addrs() []string {
	out := make([]string, len(c.addrs))
	copy(out, c.addrs)
	return out
}

func (c *Client) Get(key string) (string, error) {
	return c.do(http.MethodGet, key, "")
}

func (c *Client) Put(key, val string) error {
	_, err := c.do(http.MethodPut, key, val)
	return err
}

func (c *Client) Delete(key string) error {
	_, err := c.do(http.MethodDelete, key, "")
	return err
}

func (c *Client) do(method, key, val string) (string, error) {
	if len(c.addrs) == 0 {
		return "", errors.New("no raftkv addresses configured")
	}
	seq := c.seq.Add(1)
	escapedKey := escapeKVKey(key)

	var lastErr error
	// Try up to 4 rounds so leader election (typically ~300-600 ms) has time to settle.
	for attempt := 0; attempt < 12; attempt++ {
		c.mu.RLock()
		startIdx := c.leader
		c.mu.RUnlock()

		for off := 0; off < len(c.addrs); off++ {
			idx := (startIdx + off) % len(c.addrs)
			base := c.addrs[idx]
			var body io.Reader
			if method == http.MethodPut {
				body = bytes.NewBufferString(val)
			}
			req, err := http.NewRequest(method, base+"/kv/"+escapedKey, body)
			if err != nil {
				return "", err
			}
			req.Header.Set("X-Client-Id", c.cid)
			req.Header.Set("X-Seq", strconv.FormatUint(seq, 10))

			resp, err := c.http.Do(req)
			if err != nil {
				lastErr = err
				continue
			}
			b, _ := io.ReadAll(resp.Body)
			_ = resp.Body.Close()

			switch resp.StatusCode {
			case http.StatusOK:
				c.setLeader(idx)
				return string(b), nil
			case http.StatusNoContent:
				c.setLeader(idx)
				return "", nil
			case http.StatusNotFound:
				c.setLeader(idx)
				return "", ErrNotFound
			case http.StatusServiceUnavailable:
				lastErr = fmt.Errorf("%s not leader (X-Leader=%s)", base, resp.Header.Get("X-Leader"))
			case http.StatusGatewayTimeout:
				lastErr = fmt.Errorf("%s timeout: %s", base, strings.TrimSpace(string(b)))
			default:
				lastErr = fmt.Errorf("%s returned %d: %s", base, resp.StatusCode, strings.TrimSpace(string(b)))
			}
		}
		time.Sleep(150 * time.Millisecond)
	}
	if lastErr == nil {
		lastErr = errors.New("raftkv request failed")
	}
	return "", lastErr
}

func (c *Client) setLeader(idx int) {
	c.mu.Lock()
	c.leader = idx
	c.mu.Unlock()
}

func escapeKVKey(key string) string {
	// Keep colons readable while escaping spaces/slashes/queries.
	segs := strings.Split(key, "/")
	for i, s := range segs {
		segs[i] = url.PathEscape(s)
	}
	return strings.Join(segs, "/")
}

// ClusterStatus queries /status on all configured RaftKV nodes in parallel.
func (c *Client) ClusterStatus() []NodeStatus {
	out := make([]NodeStatus, len(c.addrs))
	var wg sync.WaitGroup
	short := &http.Client{Timeout: 800 * time.Millisecond}
	for i, addr := range c.addrs {
		wg.Add(1)
		go func(idx int, a string) {
			defer wg.Done()
			st := NodeStatus{Addr: a}
			resp, err := short.Get(a + "/status")
			if err != nil {
				st.Online = false
				st.Error = err.Error()
				out[idx] = st
				return
			}
			defer resp.Body.Close()
			if err := json.NewDecoder(resp.Body).Decode(&st); err != nil {
				st.Online = false
				st.Error = err.Error()
				out[idx] = st
				return
			}
			st.Addr = a
			st.Online = true
			out[idx] = st
		}(i, addr)
	}
	wg.Wait()
	return out
}

// MemoryStore is an in-memory Store for fast unit tests and crash-simulation tests.
type MemoryStore struct {
	mu   sync.RWMutex
	data map[string]string
}

func NewMemoryStore() *MemoryStore {
	return &MemoryStore{data: map[string]string{}}
}

func (m *MemoryStore) Get(key string) (string, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	v, ok := m.data[key]
	if !ok {
		return "", ErrNotFound
	}
	return v, nil
}

func (m *MemoryStore) Put(key, val string) error {
	m.mu.Lock()
	m.data[key] = val
	m.mu.Unlock()
	return nil
}

func (m *MemoryStore) Delete(key string) error {
	m.mu.Lock()
	delete(m.data, key)
	m.mu.Unlock()
	return nil
}
