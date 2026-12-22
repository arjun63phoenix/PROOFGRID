// Package chaos runs a real multi-process cluster behind a fault-injecting
// network, drives a concurrent workload and injects node and network faults.
package chaos

import (
	"net"
	"sync"
	"sync/atomic"
	"time"
)

// Link is a TCP proxy for one directed node-to-node path. It can be blocked
// (existing connections are cut, new ones refused) or delayed.
type Link struct {
	ln      net.Listener
	target  string
	blocked atomic.Bool
	delay   atomic.Int64
	mu      sync.Mutex
	conns   map[net.Conn]struct{}
}

func NewLink(listen, target string) (*Link, error) {
	ln, err := net.Listen("tcp", listen)
	if err != nil {
		return nil, err
	}
	l := &Link{ln: ln, target: target, conns: map[net.Conn]struct{}{}}
	go l.serve()
	return l, nil
}

func (l *Link) Close()                   { l.ln.Close(); l.Block(true) }
func (l *Link) SetDelay(d time.Duration) { l.delay.Store(int64(d)) }
func (l *Link) Blocked() bool            { return l.blocked.Load() }
func (l *Link) Delay() time.Duration     { return time.Duration(l.delay.Load()) }
func (l *Link) track(cs ...net.Conn) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.blocked.Load() {
		return false
	}
	for _, c := range cs {
		l.conns[c] = struct{}{}
	}
	return true
}

func (l *Link) Block(b bool) {
	l.blocked.Store(b)
	if b {
		l.mu.Lock()
		for c := range l.conns {
			c.Close()
		}
		l.conns = map[net.Conn]struct{}{}
		l.mu.Unlock()
	}
}

func (l *Link) serve() {
	for {
		c, err := l.ln.Accept()
		if err != nil {
			return
		}
		if l.blocked.Load() {
			c.Close()
			continue
		}
		go l.pipe(c)
	}
}

func (l *Link) pipe(c net.Conn) {
	u, err := net.DialTimeout("tcp", l.target, time.Second)
	if err != nil {
		c.Close()
		return
	}
	if !l.track(c, u) {
		c.Close()
		u.Close()
		return
	}
	var once sync.Once
	closeBoth := func() {
		c.Close()
		u.Close()
		l.mu.Lock()
		delete(l.conns, c)
		delete(l.conns, u)
		l.mu.Unlock()
	}
	cp := func(dst, src net.Conn) {
		buf := make([]byte, 32<<10)
		for {
			n, err := src.Read(buf)
			if n > 0 {
				if d := l.delay.Load(); d > 0 {
					time.Sleep(time.Duration(d))
				}
				if _, werr := dst.Write(buf[:n]); werr != nil {
					break
				}
			}
			if err != nil {
				break
			}
		}
		once.Do(closeBoth)
	}
	go cp(u, c)
	cp(c, u)
}
