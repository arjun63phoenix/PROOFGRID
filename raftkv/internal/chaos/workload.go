package chaos

import (
	"context"
	"fmt"
	"io"
	"math/rand"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/arjun63phoenix/raftkv/internal/checker"
)

const opDeadline = 6 * time.Second // after this the client gives up: outcome indeterminate

type client struct {
	id    int
	c     *Cluster
	hc    *http.Client
	rng   *rand.Rand
	seq   uint64
	t0    time.Time
	nonce int64 // makes client ids unique per run so server-side sessions never collide
}

func (cl *client) now() int64 { return time.Since(cl.t0).Nanoseconds() }

// do runs one operation, retrying across nodes (with the same client id and
// sequence number, so the server deduplicates) until it succeeds or gives up.
func (cl *client) do(kind, key, val string) checker.Op {
	cl.seq++
	op := checker.Op{Client: cl.id, Kind: kind, Key: key, Val: val, Call: cl.now()}
	method := map[string]string{"get": "GET", "put": "PUT", "delete": "DELETE"}[kind]
	target := cl.rng.Intn(cl.c.N)
	for end := time.Now().Add(opDeadline); time.Now().Before(end); {
		req, _ := http.NewRequest(method, "http://"+cl.c.HTTP(target)+"/kv/"+key, strings.NewReader(val))
		req.Header.Set("X-Client-Id", fmt.Sprintf("r%d-c%d", cl.nonce, cl.id))
		req.Header.Set("X-Seq", strconv.FormatUint(cl.seq, 10))
		resp, err := cl.hc.Do(req)
		if err == nil {
			body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
			resp.Body.Close()
			switch resp.StatusCode {
			case 200, 204, 404:
				op.Ret = cl.now()
				if kind == "get" {
					op.Found, op.Val = resp.StatusCode == 200, string(body)
				}
				return op
			case 503:
				if l, e := strconv.Atoi(strings.TrimPrefix(resp.Header.Get("X-Leader"), "n")); e == nil && l >= 0 && l < cl.c.N && l != target {
					target = l
					continue
				}
			}
		}
		target = (target + 1) % cl.c.N
		time.Sleep(30 * time.Millisecond)
	}
	op.Info = true
	return op
}

// RunWorkload runs `clients` concurrent clients over `keys` keys until ctx ends
// and returns the complete operation history. Put values are globally unique.
// If onOp is non-nil, it is called after each completed operation.
func RunWorkload(ctx context.Context, c *Cluster, clients, keys int, seed int64, t0 time.Time, onOp ...func(checker.Op)) []checker.Op {
	var cb func(checker.Op)
	if len(onOp) > 0 {
		cb = onOp[0]
	}
	var (
		mu  sync.Mutex
		all []checker.Op
		wg  sync.WaitGroup
	)
	for i := 0; i < clients; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			cl := newClient(i, c, seed, t0)
			var mine []checker.Op
			for ctx.Err() == nil {
				key, r := fmt.Sprintf("k%d", cl.rng.Intn(keys)), cl.rng.Intn(100)
				var op checker.Op
				switch {
				case r < 45:
					op = cl.do("get", key, "")
				case r < 92:
					op = cl.do("put", key, fmt.Sprintf("c%d-%d", i, cl.seq+1))
				default:
					op = cl.do("delete", key, "")
				}
				if cb != nil {
					cb(op)
				}
				mine = append(mine, op)
			}
			mu.Lock()
			all = append(all, mine...)
			mu.Unlock()
		}(i)
	}
	wg.Wait()
	return all
}

func newClient(id int, c *Cluster, seed int64, t0 time.Time) *client {
	return &client{id: id, c: c, t0: t0, nonce: seed, rng: rand.New(rand.NewSource(seed + int64(id))),
		hc: &http.Client{Timeout: 1800 * time.Millisecond}}
}

// FinalReads reads every key once after the cluster has healed.
func FinalReads(c *Cluster, keys int, clientID int, seed int64, t0 time.Time) []checker.Op {
	cl := newClient(clientID, c, seed, t0)
	var ops []checker.Op
	for k := 0; k < keys; k++ {
		ops = append(ops, cl.do("get", fmt.Sprintf("k%d", k), ""))
	}
	return ops
}

// Probe executes a single client operation via the cluster (following leader redirects)
// and returns the HTTP status code, served-by node ID, latency, and response body.
func Probe(c *Cluster, method, key, val string) (status int, nodeID string, latency time.Duration, body string, err error) {
	hc := &http.Client{Timeout: 2 * time.Second}
	start := time.Now()
	target := 0
	if l, ok := c.Leader(); ok {
		target = l
	}
	for attempt := 0; attempt < c.N*2; attempt++ {
		req, rerr := http.NewRequest(method, "http://"+c.HTTP(target)+"/kv/"+key, strings.NewReader(val))
		if rerr != nil {
			return 0, "", 0, "", rerr
		}
		resp, derr := hc.Do(req)
		if derr == nil {
			b, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
			resp.Body.Close()
			if resp.StatusCode == 503 {
				if l, e := strconv.Atoi(strings.TrimPrefix(resp.Header.Get("X-Leader"), "n")); e == nil && l >= 0 && l < c.N && l != target {
					target = l
					continue
				}
			}
			return resp.StatusCode, c.ID(target), time.Since(start), strings.TrimSpace(string(b)), nil
		}
		err = derr
		target = (target + 1) % c.N
	}
	return 0, "", time.Since(start), "", err
}
