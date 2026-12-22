package raft

import (
	"os"
	"path/filepath"
	"testing"
)

// A crash mid-write leaves a partial last line; it must be dropped and later
// writes must land cleanly after the last complete record.
func TestWALTornTail(t *testing.T) {
	dir := t.TempDir()
	w, _, _, _, _, err := openWAL(dir, false)
	if err != nil {
		t.Fatal(err)
	}
	w.write(rec{T: "m", Term: 3, Vote: "a"}, rec{T: "e", I: 1, Term: 3, Cmd: []byte(`1`)})
	w.f.Write([]byte(`{"t":"e","i":2,"te`)) // torn
	w.f.Close()

	w, term, vote, snap, lg, err := openWAL(dir, false)
	if err != nil {
		t.Fatal(err)
	}
	if snap.Index != 0 || term != 3 || vote != "a" || len(lg) != 1 {
		t.Fatalf("replay: snap=%d term=%d vote=%q len=%d", snap.Index, term, vote, len(lg))
	}
	w.write(rec{T: "e", I: 2, Term: 3, Cmd: []byte(`2`)})
	w.f.Close()
	w, _, _, _, lg, err = openWAL(dir, false)
	if err != nil || len(lg) != 2 {
		t.Fatalf("after append: len=%d err=%v", len(lg), err)
	}
	w.f.Close() // Windows cannot delete the temp dir while the file is open
	os.Remove(filepath.Join(dir, "raft.wal"))
}

func TestWALSnapshotAndCompact(t *testing.T) {
	dir := t.TempDir()
	w, _, _, _, _, err := openWAL(dir, false)
	if err != nil {
		t.Fatal(err)
	}
	w.write(
		rec{T: "m", Term: 2, Vote: "n0"},
		rec{T: "e", I: 1, Term: 2, Cmd: []byte(`"a"`)},
		rec{T: "e", I: 2, Term: 2, Cmd: []byte(`"b"`)},
		rec{T: "e", I: 3, Term: 2, Cmd: []byte(`"c"`)},
	)
	// Crash window simulation: snapshot is written for index 2 before WAL is compacted.
	if err := writeSnapshot(dir, Snapshot{Index: 2, Term: 2, Data: []byte(`snap2`)}, false); err != nil {
		t.Fatal(err)
	}
	w.f.Close()

	w, term, vote, snap, lg, err := openWAL(dir, false)
	if err != nil {
		t.Fatal(err)
	}
	if term != 2 || vote != "n0" || snap.Index != 2 || string(snap.Data) != "snap2" || len(lg) != 1 || string(lg[0].Cmd) != `"c"` {
		t.Fatalf("unexpected recovery: term=%d vote=%q snap=%+v lg=%+v", term, vote, snap, lg)
	}

	if err := w.compact(term, vote, snap.Index, lg); err != nil {
		t.Fatal(err)
	}
	w.write(rec{T: "e", I: 4, Term: 3, Cmd: []byte(`"d"`)})
	w.f.Close()

	w, term, vote, snap, lg, err = openWAL(dir, false)
	if err != nil {
		t.Fatal(err)
	}
	defer w.f.Close()
	if term != 2 || snap.Index != 2 || len(lg) != 2 || string(lg[1].Cmd) != `"d"` {
		t.Fatalf("after compact: term=%d snap=%d lg=%+v", term, snap.Index, lg)
	}
}
