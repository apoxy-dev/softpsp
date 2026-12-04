// SPDX-License-Identifier: AGPL-3.0-only

package keys

import (
	"bytes"
	"fmt"
	"maps"
	"slices"
	"testing"
	"time"

	"github.com/apoxy-dev/softpsp/engine"
	"github.com/apoxy-dev/softpsp/psp"
)

// TestKeyStoreReceiver checks a Receiver on a KeyStore, as a relay uses it.
// SetSeq must cause the rekey by packet count, Peer.SAs must show each SA
// with its expiry, and the store must keep each key until its SA expires.
func TestKeyStoreReceiver(t *testing.T) {
	limit := psp.PacketLimit(testMTU)
	rekeySeq := limit - limit/4
	// seqQuiet sets the packet count of the last lane to one below the rekey
	// count, and seqDue sets it to the rekey count.
	seqQuiet := func(st *engine.KeyStore, sas []SA) time.Time {
		st.SetSeq(sas[len(sas)-1].SPI, rekeySeq-1)
		return t0.Add(time.Second)
	}
	seqDue := func(_ *testing.T, _ *Receiver, _ *Peer, st *engine.KeyStore, sas []SA, _ map[uint32]PeerSA) (time.Time, time.Time, time.Time) {
		spi := sas[len(sas)-1].SPI
		st.SetSeq(spi, rekeySeq)
		st.SetSeq(spi, rekeySeq-1) // An older sample does not stop the rekey.
		at := t0.Add(time.Second)
		return at, at, at.Add(life / 4)
	}
	cases := []struct {
		name    string
		trunk   bool
		oneLane bool // The peer has one lane, as each peer of a relay.
		// quiet runs after the offer at t0, and returns a time at which Tick
		// gives no rekey. Nil means no such check.
		quiet func(st *engine.KeyStore, sas []SA) time.Time
		// due makes the rekey due and can update want. It returns the first and
		// the last time of a Tick that gives the rekey, and the expiry of the
		// replaced SAs.
		due    func(t *testing.T, r *Receiver, p *Peer, st *engine.KeyStore, sas []SA, want map[uint32]PeerSA) (from, by, end time.Time)
		lanes  []int // The lanes that get a rekey.
		master int   // The master key index of the new SAs.
	}{
		{
			name:  "rekey by time",
			quiet: func(*engine.KeyStore, []SA) time.Time { return t0.Add(life*3/4 - time.Nanosecond) },
			due: func(*testing.T, *Receiver, *Peer, *engine.KeyStore, []SA, map[uint32]PeerSA) (time.Time, time.Time, time.Time) {
				at := t0.Add(life * 3 / 4)
				return at, at, t0.Add(life)
			},
			lanes: []int{0, 1},
		},
		{name: "rekey by SetSeq", quiet: seqQuiet, due: seqDue, lanes: []int{1}},
		{name: "rekey by SetSeq of a trunk SA", trunk: true, oneLane: true, quiet: seqQuiet, due: seqDue, lanes: []int{0}},
		{
			name: "rekey by time after a master key change",
			due: func(t *testing.T, r *Receiver, p *Peer, _ *engine.KeyStore, _ []SA, want map[uint32]PeerSA) (time.Time, time.Time, time.Time) {
				if err := r.Rotate(t0.Add(time.Second)); err != nil {
					t.Fatal(err)
				}
				// The master key change does not change the expiry of the SAs.
				checkSAs(t, p, want, "after the master key change")
				at := t0.Add(life * 3 / 4)
				return at, at, t0.Add(life)
			},
			lanes:  []int{0, 1},
			master: 1,
		},
		{
			name: "late rekey after a master key change",
			due: func(t *testing.T, r *Receiver, _ *Peer, _ *engine.KeyStore, _ []SA, _ map[uint32]PeerSA) (time.Time, time.Time, time.Time) {
				if err := r.Rotate(t0.Add(time.Second)); err != nil {
					t.Fatal(err)
				}
				// The first Tick is late, so each replaced SA keeps its own expiry, which
				// is earlier than 1/4 of the lifetime after the rekey.
				at := t0.Add(life * 9 / 10)
				return at, at, t0.Add(life)
			},
			lanes:  []int{0, 1},
			master: 1,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			st, err := engine.NewKeyStore(engine.KeyStoreConfig{RowBits: 8})
			if err != nil {
				t.Fatal(err)
			}
			r, err := NewReceiver(st, ReceiverConfig{Version: psp.AESGCM128})
			if err != nil {
				t.Fatal(err)
			}
			cfg := PeerConfig{VNI: testVNI, MTU: testMTU, Lanes: 2, Sources: testRoutes.Sources("test")}
			if tc.trunk {
				cfg = PeerConfig{Trunk: true, MTU: testMTU, Lanes: 2}
			}
			if tc.oneLane {
				cfg.Lanes = 1
			}
			p, err := r.NewPeer(cfg)
			if err != nil {
				t.Fatal(err)
			}
			req, err := p.Offer(t0)
			if err != nil || req.Op != OpOffer || len(req.SAs) != cfg.Lanes {
				t.Fatalf("offer %+v, %v, want %d SAs", req, err, cfg.Lanes)
			}
			want := map[uint32]PeerSA{}
			cur := make([]SA, cfg.Lanes) // The current SA of each lane.
			for _, sa := range req.SAs {
				storeKey(t, st, sa)
				want[sa.SPI] = PeerSA{SPI: sa.SPI, Lane: sa.Lane, VNI: cfg.VNI, Expires: t0.Add(life), Current: true}
				cur[sa.Lane] = sa
			}
			checkSAs(t, p, want, "after the offer")
			if tc.quiet != nil {
				tick(t, r, tc.quiet(st, req.SAs), 0)
			}

			from, by, end := tc.due(t, r, p, st, req.SAs, want)
			var lanes []int
			var old []uint32 // The SPIs that the rekeys replaced.
			ticks(t, r, from, by, func(now time.Time, ups []Update) {
				for _, up := range ups {
					if up.Op != OpRekey || up.Peer != p {
						t.Fatalf("update %+v, want a rekey of the peer", up)
					}
					for _, sa := range up.SAs {
						if psp.MasterKeyIndex(sa.SPI) != tc.master {
							t.Fatalf("rekey SPI %#x, want master key %d", sa.SPI, tc.master)
						}
						storeKey(t, st, sa)
						prev := want[cur[sa.Lane].SPI]
						prev.Expires, prev.Current = end, false
						want[prev.SPI] = prev
						want[sa.SPI] = PeerSA{SPI: sa.SPI, Lane: sa.Lane, VNI: cfg.VNI, Expires: now.Add(life), Current: true}
						cur[sa.Lane] = sa
						lanes, old = append(lanes, sa.Lane), append(old, prev.SPI)
					}
				}
			})
			if slices.Sort(lanes); !slices.Equal(lanes, tc.lanes) {
				t.Fatalf("rekeys of lanes %v from %v to %v, want lanes %v", lanes, from.Sub(t0), by.Sub(t0), tc.lanes)
			}
			checkSAs(t, p, want, "after the rekey")

			// Peer.SAs gives only the SAs of its own peer, in a new slice.
			q, err := r.NewPeer(cfg)
			if err != nil {
				t.Fatal(err)
			}
			qreq, err := q.Offer(by)
			if err != nil {
				t.Fatal(err)
			}
			qwant := map[uint32]PeerSA{}
			for _, sa := range qreq.SAs {
				qwant[sa.SPI] = PeerSA{SPI: sa.SPI, Lane: sa.Lane, VNI: cfg.VNI, Expires: by.Add(life), Current: true}
			}
			checkSAs(t, q, qwant, "of a second peer")
			checkSAs(t, p, want, "after the offer of a second peer")
			first, second := q.SAs(), q.SAs()
			if first[0].SPI = 0; second[0].SPI == 0 {
				t.Fatal("two results of Peer.SAs share their entries")
			}

			// The store keeps the key of a replaced SA until the SA expires.
			tick(t, r, end.Add(-time.Nanosecond), 0)
			for _, sa := range req.SAs {
				if slices.Contains(old, sa.SPI) {
					storeKey(t, st, sa)
				}
			}
			tick(t, r, end, 0)
			for _, spi := range old {
				if _, ok := st.Key(spi); ok {
					t.Fatalf("the store keeps SA %#x after its end", spi)
				}
				delete(want, spi)
			}
			for _, sa := range cur {
				storeKey(t, st, sa)
			}
			checkSAs(t, p, want, "after the end of the old SAs")
		})
	}
}

// storeKey checks that st has the key of sa.
func storeKey(t *testing.T, st *engine.KeyStore, sa SA) {
	t.Helper()
	if key, ok := st.Key(sa.SPI); !ok || !bytes.Equal(key, sa.Key) {
		t.Fatalf("store key of SPI %#x: %x, %t, want %x", sa.SPI, key, ok, sa.Key)
	}
}

// checkSAs checks that p.SAs gives the SAs of want, in any order.
func checkSAs(t *testing.T, p *Peer, want map[uint32]PeerSA, when string) {
	t.Helper()
	sas := p.SAs()
	got := map[uint32]PeerSA{}
	for _, sa := range sas {
		got[sa.SPI] = sa
	}
	if len(sas) != len(want) || !maps.Equal(got, want) {
		t.Fatalf("SAs %s: %+v, want %+v", when, sas, want)
	}
}

// TestTxSAKey checks that a change of the request key after Apply, or of the
// bytes that Key returns, does not change the key of a transmit SA.
func TestTxSAKey(t *testing.T) {
	for _, v := range []psp.Version{psp.AESGCM128, psp.AESGCM256} {
		t.Run(fmt.Sprintf("%d-byte key", v.KeyLen()), func(t *testing.T) {
			key := bytes.Repeat([]byte{1}, v.KeyLen())
			req := Request{Op: OpOffer, SAs: []SA{{SPI: 0x1001, Key: slices.Clone(key), VNI: testVNI, ExpiresIn: life}}}
			tp := newSender(t).NewPeer()
			apply(t, tp, req, t0)
			req.SAs[0].Key[0] ^= 0xff
			got := tp.SA(0).Key()
			if !bytes.Equal(got, key) {
				t.Fatalf("key after a change of the request: %x, want %x", got, key)
			}
			got[0] ^= 0xff
			if got := tp.SA(0).Key(); !bytes.Equal(got, key) {
				t.Fatalf("key after a change of the bytes of Key: %x, want %x", got, key)
			}
		})
	}
}
