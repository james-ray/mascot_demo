package main

// Point-to-point TCP network layer between the 3 parties.
// Every message on a connection carries a tag; a reader goroutine dispatches messages by tag into unbounded queues,
// so several sub-protocols can run concurrently between the same pair (e.g. OTs in the i->j and j->i directions).

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"time"
)

type queue struct {
	mu     sync.Mutex
	cond   *sync.Cond
	items  [][]byte
	closed error
}

func newQueue() *queue {
	q := &queue{}
	q.cond = sync.NewCond(&q.mu)
	return q
}

func (q *queue) push(b []byte) {
	q.mu.Lock()
	q.items = append(q.items, b)
	q.mu.Unlock()
	q.cond.Broadcast()
}

func (q *queue) close(err error) {
	q.mu.Lock()
	if q.closed == nil {
		q.closed = err
	}
	q.mu.Unlock()
	q.cond.Broadcast()
}

func (q *queue) pop() ([]byte, error) {
	q.mu.Lock()
	defer q.mu.Unlock()
	for len(q.items) == 0 && q.closed == nil {
		q.cond.Wait()
	}
	if len(q.items) > 0 {
		b := q.items[0]
		q.items = q.items[1:]
		return b, nil
	}
	return nil, q.closed
}

type peerConn struct {
	c      net.Conn
	w      *bufio.Writer
	wmu    sync.Mutex
	mu     sync.Mutex
	queues map[string]*queue
	err    error
}

func (pc *peerConn) q(tag string) *queue {
	pc.mu.Lock()
	defer pc.mu.Unlock()
	q, ok := pc.queues[tag]
	if !ok {
		q = newQueue()
		if pc.err != nil {
			q.closed = pc.err
		}
		pc.queues[tag] = q
	}
	return q
}

func (pc *peerConn) readLoop() {
	r := bufio.NewReaderSize(pc.c, 1<<16)
	var err error
	for {
		var tl [1]byte
		if _, err = io.ReadFull(r, tl[:]); err != nil {
			break
		}
		tag := make([]byte, tl[0])
		if _, err = io.ReadFull(r, tag); err != nil {
			break
		}
		var ln [4]byte
		if _, err = io.ReadFull(r, ln[:]); err != nil {
			break
		}
		data := make([]byte, binary.LittleEndian.Uint32(ln[:]))
		if _, err = io.ReadFull(r, data); err != nil {
			break
		}
		pc.q(string(tag)).push(data)
	}
	err = fmt.Errorf("peer connection closed: %w", err)
	pc.mu.Lock()
	pc.err = err
	qs := pc.queues
	pc.mu.Unlock()
	for _, q := range qs {
		q.close(err)
	}
}

type Net struct {
	id, n int
	peers []*peerConn
	stats *Stats
}

// Connect: party i listens on addrs[i], dials every j<i and accepts connections from every j>i.
func Connect(id int, addrs []string, stats *Stats) (*Net, error) {
	n := len(addrs)
	nt := &Net{id: id, n: n, peers: make([]*peerConn, n), stats: stats}
	ln, err := net.Listen("tcp", addrs[id])
	if err != nil {
		return nil, err
	}
	defer ln.Close()
	for j := 0; j < id; j++ {
		var c net.Conn
		deadline := time.Now().Add(30 * time.Second)
		for {
			c, err = net.Dial("tcp", addrs[j])
			if err == nil {
				break
			}
			if time.Now().After(deadline) {
				return nil, fmt.Errorf("dial P%d: %w", j, err)
			}
			time.Sleep(50 * time.Millisecond)
		}
		if _, err := c.Write([]byte{byte(id)}); err != nil {
			return nil, err
		}
		nt.peers[j] = &peerConn{c: c}
	}
	for k := id + 1; k < n; k++ {
		c, err := ln.Accept()
		if err != nil {
			return nil, err
		}
		var b [1]byte
		if _, err := io.ReadFull(c, b[:]); err != nil {
			return nil, err
		}
		j := int(b[0])
		if j <= id || j >= n || nt.peers[j] != nil {
			return nil, fmt.Errorf("unexpected peer id %d", j)
		}
		nt.peers[j] = &peerConn{c: c}
	}
	for _, pc := range nt.peers {
		if pc == nil {
			continue
		}
		pc.w = bufio.NewWriterSize(pc.c, 1<<16)
		pc.queues = map[string]*queue{}
		go pc.readLoop()
	}
	return nt, nil
}

func (nt *Net) Close() {
	for _, pc := range nt.peers {
		if pc != nil {
			pc.c.Close()
		}
	}
}

func (nt *Net) Send(peer int, tag string, data []byte) error {
	pc := nt.peers[peer]
	if len(tag) > 255 {
		return errors.New("tag too long")
	}
	pc.wmu.Lock()
	defer pc.wmu.Unlock()
	hdr := make([]byte, 0, 1+len(tag)+4)
	hdr = append(hdr, byte(len(tag)))
	hdr = append(hdr, tag...)
	hdr = binary.LittleEndian.AppendUint32(hdr, uint32(len(data)))
	if _, err := pc.w.Write(hdr); err != nil {
		return err
	}
	if _, err := pc.w.Write(data); err != nil {
		return err
	}
	nt.stats.bytes.Add(int64(len(hdr) + len(data)))
	nt.stats.msgs.Add(1)
	return pc.w.Flush()
}

func (nt *Net) Recv(peer int, tag string) ([]byte, error) {
	return nt.peers[peer].q(tag).pop()
}

// Exchange: sends data to every other party and collects the message with the same tag from each of them.
// Returns a slice indexed by party id (our own slot holds data).
func (nt *Net) Exchange(tag string, data []byte) ([][]byte, error) {
	out := make([][]byte, nt.n)
	out[nt.id] = data
	for j := 0; j < nt.n; j++ {
		if j != nt.id {
			if err := nt.Send(j, tag, data); err != nil {
				return nil, err
			}
		}
	}
	for j := 0; j < nt.n; j++ {
		if j != nt.id {
			b, err := nt.Recv(j, tag)
			if err != nil {
				return nil, err
			}
			out[j] = b
		}
	}
	return out, nil
}
