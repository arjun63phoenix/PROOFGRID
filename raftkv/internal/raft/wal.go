package raft

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
)

// rec is one line of the write-ahead log. "m" records persist (term, vote);
// "e" records persist the log entry at index I. Writing an "e" record for an
// index that already exists implicitly truncates the log from that index on.
type rec struct {
	T    string          `json:"t"`
	I    uint64          `json:"i,omitempty"`
	Term uint64          `json:"term,omitempty"`
	Vote string          `json:"vote,omitempty"`
	Cmd  json.RawMessage `json:"cmd,omitempty"`
}

// Snapshot holds a point-in-time state machine image up through Index/Term.
type Snapshot struct {
	Index uint64 `json:"index"`
	Term  uint64 `json:"term"`
	Data  []byte `json:"data,omitempty"`
}

type wal struct {
	dir   string
	f     *os.File
	fsync bool
	size  int64
}

func readSnapshot(dir string) (Snapshot, error) {
	var snap Snapshot
	b, err := os.ReadFile(filepath.Join(dir, "raft.snap"))
	if err != nil {
		if os.IsNotExist(err) {
			return snap, nil
		}
		return snap, err
	}
	if err := json.Unmarshal(b, &snap); err != nil {
		return Snapshot{}, err
	}
	return snap, nil
}

func writeSnapshot(dir string, snap Snapshot, fsync bool) error {
	b, err := json.Marshal(snap)
	if err != nil {
		return err
	}
	tmp := filepath.Join(dir, "raft.snap.tmp")
	dst := filepath.Join(dir, "raft.snap")
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
	if err != nil {
		return err
	}
	if _, err := f.Write(b); err != nil {
		f.Close()
		return err
	}
	if fsync {
		if err := f.Sync(); err != nil {
			f.Close()
			return err
		}
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp, dst); err != nil {
		return err
	}
	if fsync {
		if d, err := os.Open(dir); err == nil {
			d.Sync()
			d.Close()
		}
	}
	return nil
}

// openWAL loads any snapshot in dir and replays dir/raft.wal on top of it.
// A torn final line (crash mid-write) is dropped.
func openWAL(dir string, fsync bool) (*wal, uint64, string, Snapshot, []Entry, error) {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, 0, "", Snapshot{}, nil, err
	}
	snap, err := readSnapshot(dir)
	if err != nil {
		return nil, 0, "", Snapshot{}, nil, err
	}
	path := filepath.Join(dir, "raft.wal")
	data, err := os.ReadFile(path)
	if err != nil && !os.IsNotExist(err) {
		return nil, 0, "", Snapshot{}, nil, err
	}
	var (
		term uint64
		vote string
		lg   []Entry
		off  int
	)
	for off < len(data) {
		nl := bytes.IndexByte(data[off:], '\n')
		if nl < 0 {
			break
		}
		var r rec
		if json.Unmarshal(data[off:off+nl], &r) != nil {
			break
		}
		switch r.T {
		case "m":
			term, vote = r.Term, r.Vote
		case "e":
			if r.I <= snap.Index {
				// Already covered by raft.snap (e.g. crash between snap rename and WAL compact).
				off += nl + 1
				continue
			}
			pos := r.I - snap.Index
			if pos < 1 || pos-1 > uint64(len(lg)) {
				return nil, 0, "", Snapshot{}, nil, errors.New("wal: corrupt entry index")
			}
			lg = append(lg[:pos-1], Entry{Term: r.Term, Cmd: r.Cmd})
		}
		off += nl + 1
	}
	if off < len(data) {
		// Torn tail from a crash mid-write: keep only the valid prefix. WriteFile
		// truncates portably (File.Truncate is rejected on some Windows setups).
		if err := os.WriteFile(path, data[:off], 0o644); err != nil {
			return nil, 0, "", Snapshot{}, nil, err
		}
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o644) // not O_APPEND, see above
	if err != nil {
		return nil, 0, "", Snapshot{}, nil, err
	}
	sz, err := f.Seek(0, io.SeekEnd) // single writer: seek-to-end == append
	if err != nil {
		f.Close()
		return nil, 0, "", Snapshot{}, nil, err
	}
	if d, err := os.Open(dir); err == nil {
		d.Sync()
		d.Close()
	}
	return &wal{dir: dir, f: f, fsync: fsync, size: sz}, term, vote, snap, lg, nil
}

// write appends records and (optionally) fsyncs once for the whole batch.
func (w *wal) write(recs ...rec) error {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	for _, r := range recs {
		if err := enc.Encode(r); err != nil {
			return err
		}
	}
	n, err := w.f.Write(buf.Bytes())
	w.size += int64(n)
	if err != nil {
		return err
	}
	if w.fsync {
		return w.f.Sync()
	}
	return nil
}

// compact atomically replaces raft.wal with metadata + entries starting after snapIndex.
func (w *wal) compact(term uint64, vote string, snapIndex uint64, entries []Entry) error {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	if err := enc.Encode(rec{T: "m", Term: term, Vote: vote}); err != nil {
		return err
	}
	for i, e := range entries {
		if err := enc.Encode(rec{T: "e", I: snapIndex + 1 + uint64(i), Term: e.Term, Cmd: e.Cmd}); err != nil {
			return err
		}
	}
	tmp := filepath.Join(w.dir, "raft.wal.tmp")
	dst := filepath.Join(w.dir, "raft.wal")
	tf, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
	if err != nil {
		return err
	}
	if _, err := tf.Write(buf.Bytes()); err != nil {
		tf.Close()
		return err
	}
	if w.fsync {
		if err := tf.Sync(); err != nil {
			tf.Close()
			return err
		}
	}
	if err := tf.Close(); err != nil {
		return err
	}
	if err := w.f.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp, dst); err != nil {
		// Reopen the previous WAL if rename failed before panicking.
		if rf, rerr := os.OpenFile(dst, os.O_CREATE|os.O_RDWR, 0o644); rerr == nil {
			w.f = rf
		}
		return err
	}
	nf, err := os.OpenFile(dst, os.O_CREATE|os.O_RDWR, 0o644)
	if err != nil {
		return err
	}
	sz, err := nf.Seek(0, io.SeekEnd)
	if err != nil {
		nf.Close()
		return err
	}
	w.f, w.size = nf, sz
	return nil
}
