// Package checker verifies linearizability of key-value histories using the
// Wing & Gong / Lowe (WGL) search with memoization, partitioned per key.
package checker

import (
	"math"
	"sort"
)

// Op is one client operation. Info marks an indeterminate outcome (the client
// gave up): it may or may not have taken effect, at any point after Call.
type Op struct {
	Client int    `json:"client"`
	Kind   string `json:"kind"` // get | put | delete
	Key    string `json:"key"`
	Val    string `json:"val,omitempty"`   // put: value written; get: value read
	Found  bool   `json:"found,omitempty"` // get: key existed
	Call   int64  `json:"call"`
	Ret    int64  `json:"ret"`
	Info   bool   `json:"info,omitempty"`
}

type state struct {
	found bool
	val   string
}

func step(s state, o Op) (state, bool) {
	switch o.Kind {
	case "put":
		return state{true, o.Val}, true
	case "delete":
		return state{}, true
	}
	return s, o.Found == s.found && (!o.Found || o.Val == s.val)
}

// Check reports whether the history is linearizable. On failure it returns a key
// whose sub-history has no valid linearization.
func Check(ops []Op) (bool, string) {
	byKey := map[string][]Op{}
	for _, o := range ops {
		byKey[o.Key] = append(byKey[o.Key], o)
	}
	keys := make([]string, 0, len(byKey))
	for k := range byKey {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		if !checkKey(prune(byKey[k])) {
			return false, k
		}
	}
	return true, ""
}

// prune drops operations that cannot affect the verdict: indeterminate reads, and
// indeterminate puts whose (unique) value no read ever observed. Such a put is
// either a no-op or can be ordered last, so removing it changes nothing.
func prune(ops []Op) []Op {
	seen := map[string]bool{}
	for _, o := range ops {
		if o.Kind == "get" && o.Found && !o.Info {
			seen[o.Val] = true
		}
	}
	out := ops[:0:0]
	for _, o := range ops {
		if o.Info && (o.Kind == "get" || (o.Kind == "put" && !seen[o.Val])) {
			continue
		}
		out = append(out, o)
	}
	return out
}

type entry struct {
	id         int
	call       bool
	match      *entry
	prev, next *entry
}

func lift(c *entry) {
	c.prev.next = c.next
	if c.next != nil {
		c.next.prev = c.prev
	}
	r := c.match
	r.prev.next = r.next
	if r.next != nil {
		r.next.prev = r.prev
	}
}

func unlift(c *entry) {
	r := c.match
	r.prev.next = r
	if r.next != nil {
		r.next.prev = r
	}
	c.prev.next = c
	if c.next != nil {
		c.next.prev = c
	}
}

func checkKey(ops []Op) bool {
	if len(ops) == 0 {
		return true
	}
	type ev struct {
		t    int64
		call bool
		id   int
	}
	evs := make([]ev, 0, 2*len(ops))
	for i, o := range ops {
		ret := o.Ret
		if o.Info {
			ret = math.MaxInt64
		}
		evs = append(evs, ev{o.Call, true, i}, ev{ret, false, i})
	}
	// Ties: calls first, i.e. treat simultaneous events as concurrent (never a false alarm).
	sort.SliceStable(evs, func(a, b int) bool {
		if evs[a].t != evs[b].t {
			return evs[a].t < evs[b].t
		}
		return evs[a].call && !evs[b].call
	})
	head := &entry{}
	calls := make([]*entry, len(ops))
	last := head
	for _, e := range evs {
		n := &entry{id: e.id, call: e.call, prev: last}
		last.next = n
		last = n
		if e.call {
			calls[e.id] = n
		} else {
			calls[e.id].match = n
		}
	}

	type frame struct {
		e *entry
		s state
	}
	var stack []frame
	lin := make([]uint64, (len(ops)+63)/64)
	cache := map[string]struct{}{}
	key := func(s state) string {
		b := make([]byte, 0, len(lin)*8+1+len(s.val))
		for _, w := range lin {
			for i := 0; i < 8; i++ {
				b = append(b, byte(w>>(8*i)))
			}
		}
		if s.found {
			b = append(b, 1)
		} else {
			b = append(b, 0)
		}
		return string(append(b, s.val...))
	}

	cur, e := state{}, head.next
	for head.next != nil {
		if e.call {
			if ns, ok := step(cur, ops[e.id]); ok {
				lin[e.id/64] |= 1 << (e.id % 64)
				k := key(ns)
				if _, seen := cache[k]; !seen {
					cache[k] = struct{}{}
					stack = append(stack, frame{e, cur})
					cur = ns
					lift(e)
					e = head.next
					continue
				}
				lin[e.id/64] &^= 1 << (e.id % 64)
			}
			e = e.next
			continue
		}
		// Reached a return whose call was not linearized: backtrack.
		if len(stack) == 0 {
			return false
		}
		f := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		cur = f.s
		lin[f.e.id/64] &^= 1 << (f.e.id % 64)
		unlift(f.e)
		e = f.e.next
	}
	return true
}
