// SPDX-License-Identifier: AGPL-3.0-only

package keys

import (
	"bytes"
	"errors"
	"fmt"
	"net/netip"
	"runtime"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/apoxy-dev/softpsp/engine"
	"github.com/apoxy-dev/softpsp/psp"
)

const (
	testVNI = 0x42
	testMTU = 1280
	life    = engine.DefaultLifetime
	master  = DefaultMasterLifetime
	overlap = min(life, master) / 4 // V: the SAs of an old master key end at R+V.
)

var t0 = time.Unix(1_000_000, 0)

func newReceiver(tb testing.TB, rowBits int, v psp.Version) (*Receiver, *engine.RxTable) {
	tb.Helper()
	tab, err := engine.NewRxTable(engine.RxConfig{RowBits: rowBits, Queues: MaxLanes})
	if err != nil {
		tb.Fatal(err)
	}
	r, err := NewReceiver(tab, ReceiverConfig{Version: v})
	if err != nil {
		tb.Fatal(err)
	}
	return r, tab
}

// testRoutes routes the source of inner to the test peer.
var testRoutes = func() *engine.Routes[string] {
	r := new(engine.Routes[string])
	if err := r.Add(netip.MustParsePrefix("10.1.0.0/24"), "test"); err != nil {
		panic(err)
	}
	return r
}()

func newPeer(tb testing.TB, r *Receiver, lanes int) *Peer {
	tb.Helper()
	p, err := r.NewPeer(PeerConfig{
		VNI:     testVNI,
		MTU:     testMTU,
		Lanes:   lanes,
		Sources: testRoutes.Sources("test"),
	})
	if err != nil {
		tb.Fatal(err)
	}
	return p
}

func newSender(tb testing.TB) *Sender {
	tb.Helper()
	s, err := NewSender(testMTU)
	if err != nil {
		tb.Fatal(err)
	}
	return s
}

// offer runs Offer and applies the request at the sender.
func offer(tb testing.TB, p *Peer, tp *TxPeer, now time.Time) Request {
	tb.Helper()
	req, err := p.Offer(now)
	if err != nil {
		tb.Fatal(err)
	}
	apply(tb, tp, req, now)
	return req
}

func apply(tb testing.TB, tp *TxPeer, req Request, now time.Time) {
	tb.Helper()
	if refused, err := tp.Apply(req, now); err != nil || len(refused) != 0 {
		tb.Fatalf("Apply: refused %x, %v", refused, err)
	}
}

// ticks runs Tick once a second from from to to, and gives the updates of
// each Tick to each.
func ticks(tb testing.TB, r *Receiver, from, to time.Time, each func(now time.Time, ups []Update)) {
	tb.Helper()
	for now := from; !now.After(to); now = now.Add(time.Second) {
		ups, err := r.Tick(now)
		if err != nil {
			tb.Fatalf("Tick at %v: %v", now.Sub(t0), err)
		}
		each(now, ups)
	}
}

// tick runs Tick and wants n updates.
func tick(tb testing.TB, r *Receiver, now time.Time, n int) []Update {
	tb.Helper()
	ups, err := r.Tick(now)
	if err != nil || len(ups) != n {
		tb.Fatalf("Tick at %v: %d updates, %v, want %d", now.Sub(t0), len(ups), err, n)
	}
	return ups
}

var inner = func() []byte {
	p := make([]byte, 60)
	p[0] = 0x45
	copy(p[12:16], []byte{10, 1, 0, 5})
	return p
}()

func seal(tb testing.TB, tx *engine.TxSA) []byte {
	tb.Helper()
	if tx == nil {
		tb.Fatal("no transmit SA")
	}
	pkt := make([]byte, len(inner)+psp.Overhead)
	if _, err := tx.Seal(pkt, inner); err != nil {
		tb.Fatal(err)
	}
	return pkt
}

// sealSeq seals a packet for sa with the sequence number seq.
func sealSeq(tb testing.TB, sa SA, seq uint32) []byte {
	tb.Helper()
	aead, err := psp.NewAEAD(sa.Key)
	if err != nil {
		tb.Fatal(err)
	}
	h := psp.Header{SPI: sa.SPI, IV: uint64(seq), VNI: sa.VNI, Flags: psp.FlagSeq, Seq: seq}
	pkt := make([]byte, len(inner)+psp.Overhead)
	if _, err := psp.Seal(aead, h, pkt, inner); err != nil {
		tb.Fatal(err)
	}
	return pkt
}

// receive wants the queue of lane to accept pkt, or to drop it with want.
func receive(tb testing.TB, tab *engine.RxTable, lane int, pkt []byte, want error) {
	tb.Helper()
	got, vni, err := tab.Queue(lane).Receive(bytes.Clone(pkt))
	if !errors.Is(err, want) {
		tb.Fatalf("Receive: got %v, want %v", err, want)
	}
	if err == nil && (!bytes.Equal(got, inner) || vni != testVNI) {
		tb.Fatalf("Receive: inner %x VNI %#x", got, vni)
	}
}

func TestOffer(t *testing.T) {
	cases := []struct {
		lanes int
		v     psp.Version
	}{{1, psp.AESGCM128}, {4, psp.AESGCM256}, {MaxLanes, psp.AESGCM128}}
	for _, tc := range cases {
		t.Run(fmt.Sprintf("%d lanes v%d", tc.lanes, tc.v), func(t *testing.T) {
			r, tab := newReceiver(t, 8, tc.v)
			p := newPeer(t, r, tc.lanes)
			tp := newSender(t).NewPeer()
			req := offer(t, p, tp, t0)
			if req.Op != OpOffer || len(req.SAs) != tc.lanes {
				t.Fatalf("got op %d with %d SAs, want an offer of %d", req.Op, len(req.SAs), tc.lanes)
			}
			seen := map[uint32]bool{}
			for i, sa := range req.SAs {
				key, _ := psp.DeriveSAKey(r.masters[0], sa.SPI, tc.v)
				if sa.Lane != i || sa.VNI != testVNI || sa.ExpiresIn != life || !bytes.Equal(sa.Key, key) ||
					psp.MasterKeyIndex(sa.SPI) != 0 || seen[sa.SPI] {
					t.Fatalf("SA %d: %+v", i, sa)
				}
				seen[sa.SPI] = true
				receive(t, tab, i, seal(t, tp.SA(i)), nil)
			}
			if r.live != [2]int{tc.lanes, 0} {
				t.Fatalf("live SAs %v", r.live)
			}
		})
	}
}

// TestLaneOwners checks that queue lane%queues owns each lane of a peer.
func TestLaneOwners(t *testing.T) {
	cases := []struct {
		queues, lanes int
	}{{1, 4}, {2, 5}, {4, 4}, {1, MaxLanes}}
	for _, tc := range cases {
		t.Run(fmt.Sprintf("%d queues %d lanes", tc.queues, tc.lanes), func(t *testing.T) {
			tab, err := engine.NewRxTable(engine.RxConfig{RowBits: 8, Queues: tc.queues})
			if err != nil {
				t.Fatal(err)
			}
			r, err := NewReceiver(tab, ReceiverConfig{Version: psp.AESGCM128})
			if err != nil {
				t.Fatal(err)
			}
			p := newPeer(t, r, tc.lanes)
			tp := newSender(t).NewPeer()
			offer(t, p, tp, t0)
			for lane := range tc.lanes {
				owner := lane % tc.queues
				if tc.queues > 1 {
					// Another queue hands the packet to the owner.
					receive(t, tab, (owner+1)%tc.queues, seal(t, tp.SA(lane)), engine.ErrHandoff)
				}
				receive(t, tab, owner, seal(t, tp.SA(lane)), nil)
			}
		})
	}
}

func TestRekeyTime(t *testing.T) {
	r, tab := newReceiver(t, 8, psp.AESGCM128)
	p := newPeer(t, r, 2)
	tp := newSender(t).NewPeer()
	first := offer(t, p, tp, t0)
	old1, old2 := seal(t, tp.SA(0)), seal(t, tp.SA(0))

	tick(t, r, t0.Add(life/2), 0)
	ups := tick(t, r, t0.Add(life*3/4), 1)
	if u := ups[0]; u.Peer != p || u.Op != OpRekey || len(u.SAs) != 2 || u.SAs[0].SPI == first.SAs[0].SPI {
		t.Fatalf("update %+v", u)
	}
	apply(t, tp, ups[0].Request, t0.Add(life*3/4))
	if tp.SA(0).SPI() != ups[0].SAs[0].SPI || tp.SA(1).SPI() != ups[0].SAs[1].SPI {
		t.Fatal("the sender did not change to the new SAs")
	}
	receive(t, tab, 0, seal(t, tp.SA(0)), nil)
	receive(t, tab, 1, seal(t, tp.SA(1)), nil)
	receive(t, tab, 0, old1, nil) // The old SA stays for the overlap.

	tick(t, r, t0.Add(life-1), 0)
	receive(t, tab, 0, old2, nil)
	tick(t, r, t0.Add(life), 0)
	receive(t, tab, 0, old2, engine.ErrUnknownSA)
	if r.live != [2]int{2, 0} {
		t.Fatalf("live SAs %v", r.live)
	}
}

func TestRekeyPacketLimit(t *testing.T) {
	r, tab := newReceiver(t, 8, psp.AESGCM128)
	p := newPeer(t, r, 2)
	req := offer(t, p, newSender(t).NewPeer(), t0)
	limit := psp.PacketLimit(testMTU)
	at := limit - limit/4

	receive(t, tab, 1, sealSeq(t, req.SAs[1], at-1), nil)
	tick(t, r, t0.Add(time.Second), 0)
	receive(t, tab, 1, sealSeq(t, req.SAs[1], at), nil)
	ups := tick(t, r, t0.Add(time.Second), 1)
	if len(ups[0].SAs) != 1 || ups[0].SAs[0].Lane != 1 {
		t.Fatalf("got %+v, want a rekey of lane 1", ups[0].SAs)
	}
	receive(t, tab, 1, sealSeq(t, req.SAs[1], at+1), nil) // The overlap.
}

// TestRekeyFull checks that a rekey that does not fit changes nothing, and that
// the next Tick tries again.
func TestRekeyFull(t *testing.T) {
	r, tab := newReceiver(t, 2, psp.AESGCM128) // Rows 1 to 3.
	p := newPeer(t, r, 2)
	tp := newSender(t).NewPeer()
	offer(t, p, tp, t0)
	pkt := seal(t, tp.SA(0))

	if ups, err := r.Tick(t0.Add(life * 3 / 4)); !errors.Is(err, engine.ErrFull) || len(ups) != 0 {
		t.Fatalf("Tick: %d updates, %v, want %v", len(ups), err, engine.ErrFull)
	}
	receive(t, tab, 0, pkt, nil)
	if r.live != [2]int{2, 0} || len(p.old) != 0 {
		t.Fatalf("live SAs %v, %d old", r.live, len(p.old))
	}
	ups := tick(t, r, t0.Add(life), 1) // The SAs expired, so the rows are free.
	apply(t, tp, ups[0].Request, t0.Add(life))
	receive(t, tab, 1, seal(t, tp.SA(1)), nil)
}

func TestRevoke(t *testing.T) {
	r, tab := newReceiver(t, 8, psp.AESGCM128)
	p := newPeer(t, r, 2)
	s := newSender(t)
	tp := s.NewPeer()
	offer(t, p, tp, t0)
	old := seal(t, tp.SA(0))
	ups := tick(t, r, t0.Add(life*3/4), 1)
	apply(t, tp, ups[0].Request, t0.Add(life*3/4))
	cur := seal(t, tp.SA(1))

	req := p.Revoke()
	if req.Op != OpRevoke || len(req.SPIs) != 4 {
		t.Fatalf("got %+v, want a revoke of 4 SPIs", req)
	}
	apply(t, tp, req, t0.Add(life*3/4))
	if tp.SA(0) != nil || tp.SA(1) != nil || len(s.spis) != 0 {
		t.Fatal("the sender still has SAs")
	}
	receive(t, tab, 0, old, engine.ErrUnknownSA)
	receive(t, tab, 1, cur, engine.ErrUnknownSA)
	if r.live != [2]int{} || len(r.peers) != 0 {
		t.Fatalf("live SAs %v, %d peers", r.live, len(r.peers))
	}
	tick(t, r, t0.Add(life), 0)

	offer(t, p, tp, t0.Add(life))
	receive(t, tab, 0, seal(t, tp.SA(0)), nil)
}

func TestClose(t *testing.T) {
	r, tab := newReceiver(t, 8, psp.AESGCM128)
	p := newPeer(t, r, 1)
	s := newSender(t)
	tp := s.NewPeer()
	offer(t, p, tp, t0)
	p.Close()
	tick(t, r, t0.Add(life*3/4), 0)
	receive(t, tab, 0, seal(t, tp.SA(0)), nil)
	if n := s.Expire(t0.Add(life - 1)); n != 0 {
		t.Fatalf("Expire removed %d SAs before the lifetime", n)
	}

	pkt := seal(t, tp.SA(0))
	tick(t, r, t0.Add(life), 0)
	receive(t, tab, 0, pkt, engine.ErrUnknownSA)
	if r.live != [2]int{} || len(r.peers) != 0 {
		t.Fatalf("live SAs %v, %d peers", r.live, len(r.peers))
	}
	if n := s.Expire(t0.Add(life)); n != 1 || tp.SA(0) != nil {
		t.Fatalf("Expire removed %d SAs, want 1", n)
	}
}

func TestRefused(t *testing.T) {
	r, tab := newReceiver(t, 8, psp.AESGCM128)
	p := newPeer(t, r, 2)
	s := newSender(t)
	tp1, tp2 := s.NewPeer(), s.NewPeer()
	req := offer(t, p, tp1, t0)

	// Another receiver gives tp2 the SPI of lane 0, and a new SPI for lane 1.
	other := req.SAs[1]
	other.SPI ^= 0x100
	refused, err := tp2.Apply(Request{Op: OpOffer, SAs: []SA{req.SAs[0], other}}, t0)
	if err != nil || len(refused) != 1 || refused[0] != req.SAs[0].SPI {
		t.Fatalf("Apply: refused %x, %v, want %x", refused, err, req.SAs[0].SPI)
	}
	if tp2.SA(0) != nil || tp2.SA(1) == nil || tp1.SA(0).SPI() != req.SAs[0].SPI {
		t.Fatal("the refused SA changed a lane")
	}

	// The receiver gives other SAs for the refused SPIs, at once.
	pkt := sealSeq(t, req.SAs[0], 1)
	again, err := p.Refused([]uint32{req.SAs[0].SPI, 12345}, t0)
	if err != nil || again.Op != OpOffer || len(again.SAs) != 1 || again.SAs[0].Lane != 0 || again.SAs[0].SPI == req.SAs[0].SPI {
		t.Fatalf("Refused: %+v, %v", again, err)
	}
	receive(t, tab, 0, pkt, engine.ErrUnknownSA)
	receive(t, tab, 0, sealSeq(t, again.SAs[0], 1), nil)
	if r.live != [2]int{2, 0} {
		t.Fatalf("live SAs %v", r.live)
	}
}

func TestApplyErrors(t *testing.T) {
	good := SA{SPI: 0x1234, Key: make([]byte, 16), VNI: 1, ExpiresIn: time.Minute, Lane: 0}
	cases := []struct {
		name string
		edit func(*SA)
		op   Op
	}{
		{"unknown op", nil, 0},
		{"lane 16", func(sa *SA) { sa.Lane = MaxLanes }, OpOffer},
		{"lane -1", func(sa *SA) { sa.Lane = -1 }, OpRekey},
		{"no lifetime", func(sa *SA) { sa.ExpiresIn = 0 }, OpOffer},
		{"key 20 bytes", func(sa *SA) { sa.Key = make([]byte, 20) }, OpOffer},
		{"VNI too big", func(sa *SA) { sa.VNI = psp.MaxVNI + 1 }, OpOffer},
		{"reserved SPI", func(sa *SA) { sa.SPI = 0 }, OpOffer},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			bad := good
			bad.SPI, bad.Lane = 0x5678, 1
			if tc.edit != nil {
				tc.edit(&bad)
			}
			tp := newSender(t).NewPeer()
			if _, err := tp.Apply(Request{Op: tc.op, SAs: []SA{good, bad}}, t0); err == nil {
				t.Fatal("Apply accepted the request")
			}
			if tp.SA(0) != nil {
				t.Fatal("Apply used the good SA of a bad request")
			}
		})
	}
}

func TestConfigErrors(t *testing.T) {
	tab, _ := engine.NewRxTable(engine.RxConfig{RowBits: 4})
	if _, err := NewReceiver(tab, ReceiverConfig{Version: 2}); err == nil {
		t.Error("NewReceiver accepted version 2")
	}
	if _, err := NewReceiver(tab, ReceiverConfig{MasterLifetime: -time.Second}); err == nil {
		t.Error("NewReceiver accepted a negative master lifetime")
	}
	sources := testRoutes.Sources("test")
	r, _ := newReceiver(t, 4, psp.AESGCM128)
	for _, lanes := range []int{0, MaxLanes + 1} {
		if _, err := r.NewPeer(PeerConfig{VNI: 1, MTU: testMTU, Lanes: lanes, Sources: sources}); err == nil {
			t.Errorf("NewPeer accepted %d lanes", lanes)
		}
	}
	if _, err := r.NewPeer(PeerConfig{VNI: 1, MTU: testMTU, Lanes: 1}); err == nil {
		t.Error("NewPeer accepted no source check")
	}
	p, _ := r.NewPeer(PeerConfig{VNI: psp.MaxVNI + 1, MTU: testMTU, Lanes: 2, Sources: sources})
	if _, err := p.Offer(t0); err == nil || r.live != [2]int{} || len(r.peers) != 0 {
		t.Errorf("Offer with a bad VNI: %v, live SAs %v", err, r.live)
	}
	if _, err := NewSender(0); err == nil {
		t.Error("NewSender accepted MTU 0")
	}
}

// TestRoutes sends each packet with the SAs of the peer that the route of its
// destination gives.
func TestRoutes(t *testing.T) {
	s := newSender(t)
	var routes engine.Routes[*TxPeer]
	var tabs []*engine.RxTable
	for _, p := range []string{"10.2.0.0/16", "fd00:2::/64"} {
		r, tab := newReceiver(t, 8, psp.AESGCM128)
		tp := s.NewPeer()
		offer(t, newPeer(t, r, 2), tp, t0)
		if err := routes.Add(netip.MustParsePrefix(p), tp); err != nil {
			t.Fatal(err)
		}
		tabs = append(tabs, tab)
	}
	cases := []struct {
		dst  string
		want int // Index of the receiver, or -1 for no route.
	}{{"10.2.3.4", 0}, {"fd00:2::9", 1}, {"10.3.0.1", -1}, {"fd00:3::1", -1}}
	for _, tc := range cases {
		tp, ok := routes.Lookup(netip.MustParseAddr(tc.dst))
		if ok != (tc.want >= 0) {
			t.Fatalf("Lookup(%s): found %v", tc.dst, ok)
		}
		if !ok {
			continue
		}
		for lane := range 2 {
			pkt := seal(t, tp.SA(lane))
			receive(t, tabs[tc.want], lane, pkt, nil)
			if _, _, err := tabs[1-tc.want].Queue(lane).Receive(bytes.Clone(pkt)); err == nil {
				t.Fatalf("%s: the other receiver accepted the packet", tc.dst)
			}
		}
	}
}

// TestConcurrent seals and receives on one goroutine while the receiver
// rekeys. Every packet must pass, because the old SA stays for the overlap.
func TestConcurrent(t *testing.T) {
	tab, err := engine.NewRxTable(engine.RxConfig{RowBits: 8, Queues: MaxLanes})
	if err != nil {
		t.Fatal(err)
	}
	// The Ticks are 3/4 of the SA lifetime apart, more than V/2, so the
	// master key must not change in the 20 Ticks.
	r, err := NewReceiver(tab, ReceiverConfig{MasterLifetime: 24 * time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	p := newPeer(t, r, 2)
	tp := newSender(t).NewPeer()
	offer(t, p, tp, t0)
	stop := make(chan struct{})
	var sent atomic.Int64
	var wg sync.WaitGroup
	wg.Go(func() {
		pkt := make([]byte, len(inner)+psp.Overhead)
		for i := 0; ; i++ {
			select {
			case <-stop:
				return
			default:
			}
			n, err := tp.SA(i%2).Seal(pkt, inner)
			if err == nil {
				_, _, err = tab.Queue(i % 2).Receive(pkt[:n])
			}
			if err != nil {
				t.Error(err)
				return
			}
			sent.Add(1)
		}
	})
	for i := 1; i <= 20; i++ {
		now := t0.Add(time.Duration(i) * life * 3 / 4)
		for _, u := range tick(t, r, now, 1) {
			apply(t, tp, u.Request, now)
		}
		// Each tick moves the clock 3/4 of the lifetime. Wait until a packet
		// sealed after this rekey is received, so that no packet waits across
		// two ticks and finds its SA expired.
		for n := sent.Load(); sent.Load() < n+2 && !t.Failed(); {
			runtime.Gosched()
		}
	}
	close(stop)
	wg.Wait()
}

// FuzzReceiver runs random key changes on two peers, and after each one
// checks that the receiver and the sender agree and that the counts are right.
func FuzzReceiver(f *testing.F) {
	f.Add([]byte{0x00, 0x10, 0x31, 0x02, 0x01, 0x40, 0x13, 0x05, 0x11, 0x04, 0x51})
	f.Add([]byte{0x00, 0x30, 0x41, 0x31, 0x04, 0x71, 0x21, 0x10, 0x04, 0xf1, 0x04})
	f.Fuzz(func(t *testing.T, ops []byte) {
		r, tab := newReceiver(t, 5, psp.AESGCM128)
		s := newSender(t)
		peers := []*Peer{newPeer(t, r, 3), newPeer(t, r, 1)}
		tps := []*TxPeer{s.NewPeer(), s.NewPeer()}
		open := []bool{false, false}
		now := t0
		send := func(i int, req Request) {
			if _, err := tps[i].Apply(req, now); err != nil {
				t.Fatal(err)
			}
		}
		deliver := func() {
			ups, err := r.Tick(now)
			for _, u := range ups {
				i := slices.Index(peers, u.Peer)
				if !open[i] {
					t.Fatalf("Tick rekeyed peer %d, which is not open", i)
				}
				send(i, u.Request)
			}
			s.Expire(now)
			for i, p := range peers {
				if _, ok := r.peers[p]; open[i] && err == nil && (!ok || slices.Contains(p.lanes, nil)) {
					t.Fatalf("peer %d: an open peer has a lane with no SA after Tick", i)
				}
			}
		}
		// ends is the earliest time at which a master key change can delete
		// each SPI, before the sender hears.
		ends := map[uint32]time.Time{}
		ended := func(spi uint32, now time.Time) bool {
			e, ok := ends[spi]
			return ok && !now.Before(e)
		}
		for _, op := range ops {
			i := int(op>>4) & 1
			p := peers[i]
			rotations, slot := r.Stats().Rotations, r.cur
			var held []uint32
			for _, p := range peers {
				for _, sa := range append(p.old, p.lanes...) {
					if sa != nil {
						held = append(held, sa.spi)
					}
				}
			}
			switch op & 0xf {
			case 0:
				if req, err := p.Offer(now); err == nil {
					send(i, req)
					open[i] = true
				}
			case 1:
				now = now.Add(time.Duration(op>>5) * life / 8)
				deliver()
			case 2:
				send(i, p.Revoke())
				open[i] = false
			case 3:
				p.Close()
				open[i] = false
			case 4:
				if err := r.Rotate(now); err != nil {
					t.Fatal(err)
				}
				deliver()
			case 5:
				if sa := p.lanes[int(op>>5)%len(p.lanes)]; sa != nil {
					if req, err := p.Refused([]uint32{sa.spi}, now); err == nil {
						send(i, req)
					}
				}
			}
			if r.Stats().Rotations > rotations {
				for _, spi := range held {
					// The old master key's SAs end at R+V. The SAs of the
					// other slot can be deleted at R.
					end := now.Add(overlap)
					if psp.MasterKeyIndex(spi) != slot {
						end = now
					}
					if e, ok := ends[spi]; !ok || end.Before(e) {
						ends[spi] = end
					}
				}
			}

			for spi := range ends {
				if _, ok := tab.Stats(spi); ok && ended(spi, now) {
					t.Fatalf("SPI %#x has a row after its end", spi)
				}
			}
			var live [2]int
			for i, p := range peers {
				for lane, sa := range p.lanes {
					tx := tps[i].SA(lane)
					if sa == nil && tx != nil && ended(tx.SPI(), now) {
						// A master key change ended the SA before the sender heard.
						receive(t, tab, lane, seal(t, tx), engine.ErrUnknownSA)
						continue
					}
					if (sa == nil) != (tx == nil) || (sa != nil && sa.spi != tx.SPI()) {
						t.Fatalf("peer %d lane %d: the receiver and the sender do not agree", i, lane)
					}
					if tx != nil {
						receive(t, tab, lane, seal(t, tx), nil)
					}
				}
				for _, sa := range append(p.old, p.lanes...) {
					if sa != nil {
						live[psp.MasterKeyIndex(sa.spi)]++
					}
				}
				if _, ok := r.peers[p]; !ok && !p.empty() {
					t.Fatalf("peer %d has SAs but Tick does not see it", i)
				}
			}
			if live != r.live {
				t.Fatalf("live SAs %v, want %v", r.live, live)
			}
		}
	})
}

func TestApplyRepeatedSPI(t *testing.T) {
	cases := []struct {
		name string
		op   Op
		lane int
	}{
		{"repeated offer", OpOffer, 0},
		{"repeated rekey", OpRekey, 0},
		{"move to another lane", OpOffer, 1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r, tab := newReceiver(t, 8, psp.AESGCM128)
			p := newPeer(t, r, 1)
			tp := newSender(t).NewPeer()
			req := offer(t, p, tp, t0)
			before := tp.SA(0)
			receive(t, tab, 0, seal(t, before), nil)
			req.Op, req.SAs[0].Lane = tc.op, tc.lane
			refused, err := tp.Apply(req, t0.Add(time.Second))
			if err != nil || !slices.Equal(refused, []uint32{req.SAs[0].SPI}) {
				t.Fatalf("Apply = %v, %v; want the held SPI refused", refused, err)
			}
			if tp.SA(0) != before || tp.SA(1) != nil {
				t.Fatal("a repeated SPI changed a transmit SA")
			}
			// The receiver must accept the next sequence number.
			receive(t, tab, 0, seal(t, tp.SA(0)), nil)
		})
	}
}

func newTrunkPeer(tb testing.TB, r *Receiver) *Peer {
	tb.Helper()
	p, err := r.NewPeer(PeerConfig{MTU: testMTU, Lanes: 2, Trunk: true})
	if err != nil {
		tb.Fatal(err)
	}
	return p
}

// openTrunk opens a trunk packet in place with key as the relay does:
// ParseTrunkHeader, the AEAD open with the prefix as AAD, then CheckTrunk.
func openTrunk(tb testing.TB, key, pkt []byte) []byte {
	tb.Helper()
	if _, err := psp.ParseTrunkHeader(pkt); err != nil {
		tb.Fatalf("ParseTrunkHeader: %v", err)
	}
	aead, err := psp.NewAEAD(key)
	if err != nil {
		tb.Fatal(err)
	}
	ct := pkt[psp.PrefixLen:]
	payload, err := aead.Open(ct[:0], pkt[4:psp.HeaderLen], ct, pkt[:psp.PrefixLen])
	if err != nil {
		tb.Fatalf("open: %v", err)
	}
	if err := psp.CheckTrunk(pkt, payload); err != nil {
		tb.Fatalf("CheckTrunk: %v", err)
	}
	return payload
}

// TestTrunkPeer checks that the key of each offered trunk SA opens its lane and
// that Receive refuses the packet with ErrSource, also after a rekey.
func TestTrunkPeer(t *testing.T) {
	r, tab := newReceiver(t, 8, psp.AESGCM128)
	s := newSender(t)
	p, tp := newTrunkPeer(t, r), s.NewPeer()
	agent, agentTx := newPeer(t, r, 1), s.NewPeer()
	offer(t, agent, agentTx, t0)

	check := func(sas []SA) {
		t.Helper()
		if len(sas) != 2 {
			t.Fatalf("got %d SAs, want 2", len(sas))
		}
		for i, sa := range sas {
			if sa.Lane != i || sa.VNI != 0 || tp.SA(i).SPI() != sa.SPI {
				t.Fatalf("SA %d: %+v", i, sa)
			}
			pkt := make([]byte, len(inner)+psp.Overhead)
			if _, err := tp.SA(i).Seal(pkt, inner); err != nil {
				t.Fatal(err)
			}
			if _, _, err := tab.Queue(i).Receive(bytes.Clone(pkt)); !errors.Is(err, engine.ErrSource) {
				t.Fatalf("Receive: got %v, want %v", err, engine.ErrSource)
			}
			if got := openTrunk(t, sa.Key, pkt); !bytes.Equal(got, inner) {
				t.Fatalf("lane %d: inner %x", i, got)
			}
		}
	}
	req := offer(t, p, tp, t0)
	check(req.SAs)

	for _, u := range tick(t, r, t0.Add(life*3/4), 2) {
		if u.Peer != p {
			apply(t, agentTx, u.Request, t0.Add(life*3/4))
			continue
		}
		if u.Op != OpRekey || u.SAs[0].SPI == req.SAs[0].SPI {
			t.Fatalf("update %+v", u)
		}
		apply(t, tp, u.Request, t0.Add(life*3/4))
		check(u.SAs)
	}
}

func TestTrunkConfigErrors(t *testing.T) {
	sources := testRoutes.Sources("test")
	cases := []struct {
		name string
		cfg  PeerConfig
	}{
		{"trunk peer with a VNI", PeerConfig{VNI: 1, MTU: testMTU, Lanes: 2, Trunk: true}},
		{"trunk peer with a source check", PeerConfig{MTU: testMTU, Lanes: 2, Trunk: true, Sources: sources}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r, _ := newReceiver(t, 4, psp.AESGCM128)
			if _, err := r.NewPeer(tc.cfg); err == nil {
				t.Fatal("NewPeer accepted the config")
			}
		})
	}
}

// startRotation ticks r at t0, so that the age of the master key starts there,
// and offers the SAs of p at start. The rekeys before R then are not at R.
func startRotation(tb testing.TB, r *Receiver, p *Peer, tp *TxPeer) (start time.Time) {
	tb.Helper()
	tick(tb, r, t0, 0)
	start = t0.Add(100 * time.Second)
	offer(tb, p, tp, start)
	return start
}

// TestRotationEndsOldSAs checks that the SAs of the old master key open packets
// until R+V, or until their own earlier end, and not after. This applies to
// open, delayed and closed peers.
func TestRotationEndsOldSAs(t *testing.T) {
	const lanes = MaxLanes
	cases := []struct {
		name     string
		lifetime time.Duration // MasterLifetime.
		offerAt  time.Duration // Time of the offer after t0, the first Tick.
		closeAt  time.Duration // Close the peer after the Tick at this time after t0. Zero: never.
		reoffer  bool          // Offer again just before R, so that the first SAs are replaced.
		deliver  bool          // The sender applies the rekeys after R.
		end      time.Duration // The old SAs end at R+end.
		wantCur  error         // Receive result at R+end for a packet of the transmit SA.
	}{
		{name: "overlap expiry", lifetime: master, offerAt: 100 * time.Second, deliver: true, end: overlap},
		{name: "offer at master key birth", lifetime: master, deliver: true, end: overlap},
		{name: "replaced SA", lifetime: 8 * time.Minute, offerAt: 100 * time.Second, reoffer: true, deliver: true, end: 2 * time.Minute},
		{name: "delayed peer", lifetime: master, offerAt: 100 * time.Second, end: overlap, wantCur: engine.ErrUnknownSA},
		{name: "closed peer", lifetime: master, offerAt: 100 * time.Second, closeAt: master - time.Second, end: overlap, wantCur: engine.ErrUnknownSA},
		{name: "closed peer, own end first", lifetime: master, offerAt: master - life + time.Second, closeAt: master - life + time.Second, end: time.Second, wantCur: engine.ErrUnknownSA},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tab, err := engine.NewRxTable(engine.RxConfig{RowBits: 8, Queues: MaxLanes})
			if err != nil {
				t.Fatal(err)
			}
			r, err := NewReceiver(tab, ReceiverConfig{MasterLifetime: tc.lifetime})
			if err != nil {
				t.Fatal(err)
			}
			p := newPeer(t, r, lanes)
			tp := newSender(t).NewPeer()
			tick(t, r, t0, 0) // The age of the master key starts.
			start := t0.Add(tc.offerAt)
			offer(t, p, tp, start)
			rot, v := t0.Add(tc.lifetime), min(life, tc.lifetime)/4
			ticks(t, r, start, rot.Add(-time.Second), func(now time.Time, ups []Update) {
				for _, u := range ups {
					apply(t, tp, u.Request, now)
				}
				if tc.closeAt > 0 && now.Equal(t0.Add(tc.closeAt)) {
					p.Close()
				}
			})
			var olds [lanes][2][]byte // Two packets of each old transmit SA.
			for lane := range lanes {
				olds[lane] = [2][]byte{seal(t, tp.SA(lane)), seal(t, tp.SA(lane))}
			}
			if tc.reoffer {
				offer(t, p, tp, rot.Add(-time.Second))
			}

			end := rot.Add(tc.end)
			newSAs := map[int]SA{}
			times := map[time.Time]bool{}
			ticks(t, r, rot, end.Add(-time.Second), func(now time.Time, ups []Update) {
				for _, u := range ups {
					// Due before R+V/2, so the Tick at R+V/2 is the last one.
					if now.After(rot.Add(v/2)) || !u.Ends.Equal(rot.Add(v)) {
						t.Fatalf("update at R+%v with end R+%v, want by R+V/2 with end R+V", now.Sub(rot), u.Ends.Sub(rot))
					}
					for _, sa := range u.SAs {
						if psp.MasterKeyIndex(sa.SPI) != 1 {
							t.Fatalf("SA %#x does not use master key 1", sa.SPI)
						}
						newSAs[sa.Lane] = sa
					}
					times[now] = true
					if tc.deliver {
						apply(t, tp, u.Request, now)
					}
				}
			})
			switch {
			case tc.closeAt > 0 && len(newSAs) != 0:
				t.Fatalf("%d lanes of a closed peer rekeyed", len(newSAs))
			case tc.closeAt == 0 && (len(newSAs) != lanes || len(times) < 2):
				t.Fatalf("%d lanes rekeyed at %d times, want %d lanes spread over more than one Tick", len(newSAs), len(times), lanes)
			}
			if st := r.Stats(); st != (ReceiverStats{Rotations: 1}) {
				t.Fatalf("stats %+v", st)
			}

			tick(t, r, end.Add(-1), 0)
			for lane := range lanes {
				receive(t, tab, lane, olds[lane][0], nil)
			}
			tick(t, r, end, 0)
			for lane := range lanes {
				receive(t, tab, lane, olds[lane][1], engine.ErrUnknownSA)
				receive(t, tab, lane, seal(t, tp.SA(lane)), tc.wantCur)
				if sa, ok := newSAs[lane]; ok {
					receive(t, tab, lane, sealSeq(t, sa, 100), nil) // The new SA of the lane works.
				}
			}
		})
	}
}

// TestRotationZeroOverlap checks that with V zero, the Tick of the change
// deletes the old SAs of open and closed peers, and rekeys the open peer.
func TestRotationZeroOverlap(t *testing.T) {
	tab, err := engine.NewRxTable(engine.RxConfig{RowBits: 8, Queues: MaxLanes})
	if err != nil {
		t.Fatal(err)
	}
	r, err := NewReceiver(tab, ReceiverConfig{MasterLifetime: 3})
	if err != nil {
		t.Fatal(err)
	}
	s := newSender(t)
	open, openTx := newPeer(t, r, 1), s.NewPeer()
	closed, closedTx := newPeer(t, r, 1), s.NewPeer()
	offer(t, open, openTx, t0)
	offer(t, closed, closedTx, t0)
	closed.Close()
	pkts := [][]byte{seal(t, openTx.SA(0)), seal(t, closedTx.SA(0))}

	now := t0.Add(time.Second)
	ups := tick(t, r, now, 1)
	if u := ups[0]; u.Peer != open || u.Op != OpRekey || len(u.SAs) != 1 || psp.MasterKeyIndex(u.SAs[0].SPI) != 1 {
		t.Fatalf("update %+v, want a rekey of the open peer with master key 1", u)
	}
	for _, pkt := range pkts {
		receive(t, tab, 0, pkt, engine.ErrUnknownSA)
	}
	apply(t, openTx, ups[0].Request, now)
	receive(t, tab, 0, seal(t, openTx.SA(0)), nil)
}

// TestRotationRepeats runs 5 master key lifetimes with a sender that applies
// each update. No packet drops, and the master key slot changes each time.
func TestRotationRepeats(t *testing.T) {
	r, tab := newReceiver(t, 8, psp.AESGCM128)
	p := newPeer(t, r, 2)
	tp := newSender(t).NewPeer()
	start := startRotation(t, r, p, tp)
	slots := map[uint64]int{0: 0} // Master key slot of the updates after each rotation count.
	ticks(t, r, start, t0.Add(5*master+overlap), func(now time.Time, ups []Update) {
		n := uint64(now.Sub(t0) / master) // A change at each lifetime, not earlier.
		if got := r.Stats().Rotations; got != n {
			t.Fatalf("%d rotations at %v, want %d", got, now.Sub(t0), n)
		}
		for _, u := range ups {
			for _, sa := range u.SAs {
				if got := psp.MasterKeyIndex(sa.SPI); got != int(n%2) {
					t.Fatalf("after %d rotations: SA %#x uses master key %d", n, sa.SPI, got)
				}
			}
			slots[n] = int(n % 2)
			apply(t, tp, u.Request, now)
		}
		if n > 0 && now.Sub(t0)%master == overlap/2 {
			for lane := range 2 {
				if got := psp.MasterKeyIndex(tp.SA(lane).SPI()); got != int(n%2) {
					t.Fatalf("at R+V/2 of rotation %d: lane %d uses master key %d", n, lane, got)
				}
			}
		}
		if now.Sub(t0)%(30*time.Second) == 0 {
			for lane := range 2 {
				receive(t, tab, lane, seal(t, tp.SA(lane)), nil)
			}
		}
	})
	if st := r.Stats(); st != (ReceiverStats{Rotations: 5}) || len(slots) != 6 {
		t.Fatalf("stats %+v, updates after %d of 6 rotation counts", st, len(slots))
	}
}

// TestRotateBusy checks that a second Rotate inside V deletes the SAs that
// still use the slot, counts them as forced, and changes the master key. SAs
// that ended at V do not count.
func TestRotateBusy(t *testing.T) {
	cases := []struct {
		name       string
		deliver    bool          // Tick and apply the rekeys between the two Rotate calls.
		after      time.Duration // Time from the first Rotate to the second.
		wantForced uint64
	}{
		{"old SAs in the overlap", true, overlap/2 + time.Second, 2},
		{"lanes not rekeyed", false, overlap/2 + time.Second, 2},
		{"old SAs ended", false, overlap, 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r, tab := newReceiver(t, 8, psp.AESGCM128)
			p := newPeer(t, r, 2)
			tp := newSender(t).NewPeer()
			offer(t, p, tp, t0)
			old1, old2 := seal(t, tp.SA(0)), seal(t, tp.SA(0))
			first, saved := r.masters[0], [][]byte{bytes.Clone(r.masters[0])} // The earlier master keys.
			r1 := t0.Add(time.Minute)
			if err := r.Rotate(r1); err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(first, make([]byte, psp.MasterKeyLen)) {
				t.Fatal("Rotate did not zero the old master key")
			}
			deliver := func(slot int) func(time.Time, []Update) {
				return func(now time.Time, ups []Update) {
					for _, u := range ups {
						for _, sa := range u.SAs {
							want, _ := psp.DeriveSAKey(r.masters[slot], sa.SPI, psp.AESGCM128)
							if psp.MasterKeyIndex(sa.SPI) != slot || !bytes.Equal(sa.Key, want) {
								t.Fatalf("SA %#x does not use master key %d", sa.SPI, slot)
							}
							for _, m := range saved {
								if before, _ := psp.DeriveSAKey(m, sa.SPI, psp.AESGCM128); bytes.Equal(sa.Key, before) {
									t.Fatalf("SA %#x uses an earlier master key", sa.SPI)
								}
							}
						}
						apply(t, tp, u.Request, now)
					}
				}
			}
			if tc.deliver {
				ticks(t, r, r1, r1.Add(overlap/2), deliver(1))
				for lane := range 2 {
					if psp.MasterKeyIndex(tp.SA(lane).SPI()) != 1 {
						t.Fatalf("lane %d did not change to master key 1", lane)
					}
				}
			}
			receive(t, tab, 0, old1, nil) // Inside V.

			r2 := r1.Add(tc.after)
			second := r.masters[1]
			saved = append(saved, bytes.Clone(second))
			if err := r.Rotate(r2); err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(second, make([]byte, psp.MasterKeyLen)) {
				t.Fatal("Rotate did not zero the old master key")
			}
			if st := r.Stats(); st != (ReceiverStats{Rotations: 2, Forced: tc.wantForced}) {
				t.Fatalf("stats %+v", st)
			}
			receive(t, tab, 0, old2, engine.ErrUnknownSA)
			ticks(t, r, r2, r2.Add(overlap/2), deliver(0))
			for lane := range 2 {
				if psp.MasterKeyIndex(tp.SA(lane).SPI()) != 0 {
					t.Fatalf("lane %d did not change to master key 0", lane)
				}
				receive(t, tab, lane, seal(t, tp.SA(lane)), nil)
			}
		})
	}
}

// TestRotationAge checks when Tick changes the master key.
func TestRotationAge(t *testing.T) {
	mono := time.Now() // Has a monotonic clock reading.
	cases := []struct {
		name      string
		lifetime  time.Duration
		failOffer bool      // An offer fails at t0, and the first offer is at first.
		first     time.Time // First Tick or offer: the age starts.
		at        time.Time
		want      uint64 // Rotations.
	}{
		{"before the default lifetime", 0, false, t0, t0.Add(master - 1), 0},
		{"at the default lifetime", 0, false, t0, t0.Add(master), 1},
		{"at a set lifetime", 10 * time.Minute, false, t0, t0.Add(10 * time.Minute), 1},
		{"failed offer does not start the age", 0, true, t0.Add(master - time.Second), t0.Add(master), 0},
		{"monotonic clock before the lifetime", 0, false, mono, mono.Add(master - 1), 0},
		{"wall clock jumps forward", 0, false, mono, mono.Round(0).Add(master), 1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tab, err := engine.NewRxTable(engine.RxConfig{RowBits: 8})
			if err != nil {
				t.Fatal(err)
			}
			r, err := NewReceiver(tab, ReceiverConfig{MasterLifetime: tc.lifetime})
			if err != nil {
				t.Fatal(err)
			}
			if tc.failOffer {
				bad, err := r.NewPeer(PeerConfig{VNI: psp.MaxVNI + 1, MTU: testMTU, Lanes: 1, Sources: testRoutes.Sources("test")})
				if err != nil {
					t.Fatal(err)
				}
				if _, err := bad.Offer(t0); err == nil {
					t.Fatal("Offer accepted a bad VNI")
				}
				offer(t, newPeer(t, r, 1), newSender(t).NewPeer(), tc.first)
			} else {
				tick(t, r, tc.first, 0)
			}
			tick(t, r, tc.at, 0)
			if got := r.Stats().Rotations; got != tc.want {
				t.Fatalf("%d rotations, want %d", got, tc.want)
			}
		})
	}
}

// TestRotationPacketLimit checks the packet limit rekey at R and after R.
func TestRotationPacketLimit(t *testing.T) {
	r, tab := newReceiver(t, 8, psp.AESGCM128)
	p := newPeer(t, r, 2)
	tp := newSender(t).NewPeer()
	start, rot := startRotation(t, r, p, tp), t0.Add(master)
	cur := map[int]SA{}
	deliver := func(now time.Time, ups []Update) {
		for _, u := range ups {
			apply(t, tp, u.Request, now)
			for _, sa := range u.SAs {
				cur[sa.Lane] = sa
			}
		}
	}
	ticks(t, r, start, rot.Add(-time.Second), deliver)
	limit := psp.PacketLimit(testMTU)
	at := limit - limit/4

	// Lane 1 reaches the packet limit at R.
	before := cur[1]
	receive(t, tab, 1, sealSeq(t, before, at), nil)
	ups := tick(t, r, rot, 1)
	if i := slices.IndexFunc(ups[0].SAs, func(sa SA) bool { return sa.Lane == 1 }); i < 0 || psp.MasterKeyIndex(ups[0].SAs[i].SPI) != 1 {
		t.Fatalf("got %+v, want a rekey of lane 1 with master key 1", ups[0].SAs)
	}
	deliver(rot, ups)
	ticks(t, r, rot.Add(time.Second), rot.Add(overlap/2), deliver)
	receive(t, tab, 1, sealSeq(t, before, at+1), nil) // The overlap.

	// The new SA of lane 1 reaches the packet limit.
	after := cur[1]
	receive(t, tab, 1, sealSeq(t, after, at), nil)
	ups = tick(t, r, rot.Add(overlap/2+time.Second), 1)
	if sas := ups[0].SAs; len(sas) != 1 || sas[0].Lane != 1 || sas[0].SPI == after.SPI || psp.MasterKeyIndex(sas[0].SPI) != 1 {
		t.Fatalf("got %+v, want a rekey of lane 1 with master key 1", sas)
	}
}

// BenchmarkTick measures a Tick with no due lanes, for 256 peers of 4 lanes.
func BenchmarkTick(b *testing.B) {
	r, _ := newReceiver(b, 12, psp.AESGCM128)
	for range 256 {
		if _, err := newPeer(b, r, 4).Offer(t0); err != nil {
			b.Fatal(err)
		}
	}
	now := t0.Add(time.Second)
	b.ReportAllocs()
	for b.Loop() {
		if _, err := r.Tick(now); err != nil {
			b.Fatal(err)
		}
	}
}
