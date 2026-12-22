// chaos is a Jepsen-style test harness: it starts a cluster of kvnode processes,
// hammers it with concurrent clients while killing nodes and breaking the
// network, then checks that the recorded history is linearizable.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"math/rand"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/arjun63phoenix/raftkv/internal/chaos"
	"github.com/arjun63phoenix/raftkv/internal/checker"
)

func main() { os.Exit(run()) }

func run() int {
	bin := flag.String("bin", "bin/kvnode", "path to the kvnode binary")
	nodes := flag.Int("nodes", 3, "cluster size")
	clients := flag.Int("clients", 8, "concurrent clients")
	keys := flag.Int("keys", 8, "number of distinct keys")
	dur := flag.Duration("duration", 30*time.Second, "how long to generate load")
	faults := flag.String("faults", "kill,partition,delay", "comma list of: kill,partition,delay (empty = none)")
	seed := flag.Int64("seed", time.Now().UnixNano()%1_000_000, "random seed (printed so failures can be replayed)")
	base := flag.Int("base-port", 20000, "first port used by the cluster")
	hist := flag.String("history", "history.json", "where to write the operation history")
	snapEvery := flag.Int("snapshot-every", 500, "snapshot and compact WAL every N applied entries (0 disables)")
	logReads := flag.Bool("log-reads", false, "route GETs through Raft log instead of ReadIndex")
	stale := flag.Bool("stale-reads", false, "start nodes with the intentional stale-read bug")
	uiAddr := flag.String("ui", "", "serve live web dashboard on this address (e.g. 127.0.0.1:9090)")
	interactive := flag.Bool("interactive", false, "run cluster in interactive dashboard mode until Ctrl+C")
	uiHold := flag.Bool("ui-hold", false, "with -ui, keep dashboard running after chaos run finishes until Ctrl+C")
	check := flag.String("check", "", "only check this history file, don't run a cluster")
	flag.Parse()

	if *check != "" {
		var ops []checker.Op
		b, err := os.ReadFile(*check)
		if err == nil {
			err = json.Unmarshal(b, &ops)
		}
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 2
		}
		ok, key := report(ops)
		if !ok {
			fmt.Printf("RESULT: NOT LINEARIZABLE (violation on key %q)\n", key)
			return 1
		}
		fmt.Println("RESULT: LINEARIZABLE")
		return 0
	}

	if *interactive && *uiAddr == "" {
		*uiAddr = "127.0.0.1:9090"
	}

	dir, err := os.MkdirTemp("", "raftkv-chaos-")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	defer os.RemoveAll(dir)

	c := &chaos.Cluster{
		N:             *nodes,
		Bin:           *bin,
		Dir:           dir,
		Base:          *base,
		Stale:         *stale,
		SnapshotEvery: *snapEvery,
		LogReads:      *logReads,
	}
	if err := c.Start(); err != nil {
		fmt.Fprintln(os.Stderr, "start cluster:", err)
		return 2
	}
	defer c.Stop()

	sigCtx, stopSig := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stopSig()

	t0 := time.Now()
	var dash *chaos.Dashboard
	if *uiAddr != "" {
		dash = chaos.NewDashboard(c, t0, *seed, *interactive)
		srv := &http.Server{Addr: *uiAddr, Handler: dash.Handler()}
		go func() {
			if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
				fmt.Fprintln(os.Stderr, "dashboard server:", err)
			}
		}()
		defer srv.Close()
		fmt.Printf("dashboard: http://%s\n", *uiAddr)
	}

	logf := func(f string, a ...any) {
		msg := fmt.Sprintf(f, a...)
		fmt.Printf("[%6.1fs] %s\n", time.Since(t0).Seconds(), msg)
		if dash != nil {
			dash.LogEvent(msg)
		}
	}

	if _, ok := c.WaitLeader(15 * time.Second); !ok {
		fmt.Fprintln(os.Stderr, "no leader elected; is bin/kvnode built? (make build)")
		return 2
	}

	if *interactive {
		return runInteractive(sigCtx, c, dash, *clients, *keys, *seed, t0, logf)
	}

	var kinds []string
	for _, k := range strings.Split(*faults, ",") {
		if k = strings.TrimSpace(k); k != "" {
			kinds = append(kinds, k)
		}
	}
	logf("cluster up: %d nodes, %d clients, %d keys, faults=%v, seed=%d, readIndex=%v, snapEvery=%d, stale-reads=%v",
		*nodes, *clients, *keys, kinds, *seed, !*logReads, *snapEvery, *stale)

	ctx, cancel := context.WithTimeout(sigCtx, *dur)
	defer cancel()
	go func() {
		for t := time.NewTicker(2 * time.Second); ; {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				logf("%s", c.Line())
			}
		}
	}()
	counts := make(chan map[string]int, 1)
	go func() {
		fc := chaos.Nemesis(ctx, c, kinds, rand.New(rand.NewSource(*seed)), logf)
		if dash != nil {
			dash.SetFaultCounts(fc)
		}
		counts <- fc
	}()
	var onOp func(checker.Op)
	if dash != nil {
		onOp = dash.RecordOp
	}
	ops := chaos.RunWorkload(ctx, c, *clients, *keys, *seed, t0, onOp)
	faultCounts := <-counts // nemesis has healed the cluster by now

	if sigCtx.Err() != nil {
		return 1
	}
	if _, ok := c.WaitLeader(20 * time.Second); !ok {
		fmt.Fprintln(os.Stderr, "FAIL (liveness): cluster did not recover a leader after faults healed")
		return 1
	}
	finalOps := chaos.FinalReads(c, *keys, *clients, *seed, t0)
	if dash != nil {
		for _, o := range finalOps {
			dash.RecordOp(o)
		}
	}
	ops = append(ops, finalOps...)
	logf("final: %s", c.Line())

	if b, err := json.MarshalIndent(ops, "", " "); err == nil {
		os.WriteFile(*hist, b, 0o644)
	}
	fmt.Printf("faults injected: %v\n", faultCounts)
	start := time.Now()
	ok, key := report(ops)
	elapsed := time.Since(start)
	if dash != nil {
		dash.SetVerdict(ok, key, len(ops), elapsed)
	}
	if !ok {
		fmt.Printf("RESULT: NOT LINEARIZABLE (violation on key %q; history saved)\n", key)
		if *uiHold && dash != nil {
			fmt.Println("holding dashboard open (Ctrl+C to exit)...")
			<-sigCtx.Done()
		}
		return 1
	}
	fmt.Println("RESULT: LINEARIZABLE")
	if *uiHold && dash != nil {
		fmt.Println("holding dashboard open (Ctrl+C to exit)...")
		<-sigCtx.Done()
	}
	return 0
}

func runInteractive(ctx context.Context, c *chaos.Cluster, dash *chaos.Dashboard, clients, keys int, seed int64, t0 time.Time, logf func(string, ...any)) int {
	// Keep interactive client load light (at most 3 clients) for 8GB/dual-core systems.
	if clients > 3 {
		clients = 3
	}
	logf("interactive dashboard ready (%d nodes, %d background clients); Ctrl+C to stop", c.N, clients)

	var (
		mu         sync.Mutex
		loadCancel context.CancelFunc
	)
	startLoad := func() {
		mu.Lock()
		if loadCancel != nil {
			mu.Unlock()
			return
		}
		lctx, cancel := context.WithCancel(ctx)
		loadCancel = cancel
		mu.Unlock()
		go func() {
			chaos.RunWorkload(lctx, c, clients, keys, seed, t0, dash.RecordOp)
		}()
	}
	stopLoad := func() {
		mu.Lock()
		if loadCancel != nil {
			loadCancel()
			loadCancel = nil
		}
		mu.Unlock()
	}
	dash.SetLoadHook(true, func(on bool) {
		if on {
			startLoad()
			logf("background workload resumed")
		} else {
			stopLoad()
			logf("background workload paused")
		}
	})
	startLoad()
	<-ctx.Done()
	stopLoad()
	return 0
}

func report(ops []checker.Op) (bool, string) {
	var info int
	for _, o := range ops {
		if o.Info {
			info++
		}
	}
	start := time.Now()
	ok, key := checker.Check(ops)
	fmt.Printf("operations: %d (%d indeterminate); checked in %v\n", len(ops), info, time.Since(start).Round(time.Millisecond))
	return ok, key
}
