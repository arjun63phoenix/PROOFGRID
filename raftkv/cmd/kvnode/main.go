// kvnode runs one replica of the Raft key-value store.
package main

import (
	"flag"
	"log"
	"net/http"
	"strings"

	"github.com/arjun63phoenix/raftkv/internal/kv"
	"github.com/arjun63phoenix/raftkv/internal/raft"
)

func main() {
	id := flag.String("id", "", "node id, e.g. n0 (required)")
	httpAddr := flag.String("http", "127.0.0.1:8000", "client API listen address")
	raftAddr := flag.String("raft", "127.0.0.1:7000", "raft RPC listen address")
	peers := flag.String("peers", "", "other nodes' raft addresses: id=host:port,id=host:port")
	dir := flag.String("data", "data", "data directory (holds WAL and snapshots)")
	fsync := flag.Bool("fsync", true, "fsync the WAL before acknowledging (durability)")
	snapEvery := flag.Int("snapshot-every", 500, "take a snapshot and compact WAL after N applied entries (0 disables)")
	readIndex := flag.Bool("read-index", true, "serve linearizable GETs via ReadIndex without writing to the log")
	stale := flag.Bool("stale-reads", false, "BUG: serve reads from local state (to demo the checker)")
	flag.Parse()
	if *id == "" {
		log.Fatal("-id is required")
	}
	pm := map[string]string{}
	for _, p := range strings.Split(*peers, ",") {
		if k, v, ok := strings.Cut(p, "="); ok {
			pm[k] = v
		}
	}
	store := kv.NewStore()
	node, err := raft.New(raft.Config{
		ID:                *id,
		Peers:             pm,
		Dir:               *dir,
		Fsync:             *fsync,
		SnapshotThreshold: *snapEvery,
		Apply:             store.Apply,
		Snapshot:          store.Snapshot,
		Restore:           store.Restore,
	})
	if err != nil {
		log.Fatal(err)
	}
	node.Start()
	go func() { log.Fatal(http.ListenAndServe(*raftAddr, node.Handler())) }()
	log.Printf("node %s: api=%s raft=%s peers=%d snap=%d readIndex=%v", *id, *httpAddr, *raftAddr, len(pm), *snapEvery, *readIndex)
	log.Fatal(http.ListenAndServe(*httpAddr, (&kv.Server{
		Node:       node,
		Store:      store,
		StaleReads: *stale,
		LogReads:   !*readIndex,
	}).Handler()))
}
