// SPDX-License-Identifier: AGPL-3.0-only

package engine

import (
	"bytes"
	"errors"
	"fmt"
	"testing"

	"github.com/apoxy-dev/softpsp/psp"
	"github.com/apoxy-dev/softpsp/replay"
)

// TestAdmit checks that Admit drops a bad header or a packet with no SA, and that it does not
// change the packet or the SA: Receive opens a packet that passed.
func TestAdmit(t *testing.T) {
	inner := ipPacket(src4, 60)
	cases := []struct {
		name string
		hdr  func(*psp.Header) // Changes the header before the seal.
		edit func(*RxTable, uint32, []byte)
		want error
	}{
		{name: "known SA"},
		{name: "bad header", edit: func(_ *RxTable, _ uint32, pkt []byte) { pkt[1] = 0 }, want: psp.ErrHeader},
		{name: "unknown SPI", hdr: func(h *psp.Header) { h.SPI ^= 1 << 20 }, want: ErrUnknownSA},
		{name: "other version", hdr: func(h *psp.Header) { h.Version = psp.AESGCM256 }, want: ErrUnknownSA},
		{name: "deleted SA", edit: func(tab *RxTable, spi uint32, _ []byte) { tab.Delete(spi) }, want: ErrUnknownSA},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tab := newQueues(t, 1)
			spi, s := add(t, tab, testSA())
			pkt := s.seal(t, 1, inner, tc.hdr)
			if tc.edit != nil {
				tc.edit(tab, spi, pkt)
			}
			q := tab.Queue(0)
			before := bytes.Clone(pkt)
			got, err := q.Admit(pkt)
			if !errors.Is(err, tc.want) {
				t.Fatalf("got %v, want %v", err, tc.want)
			}
			if !bytes.Equal(pkt, before) {
				t.Fatal("Admit changed the packet")
			}
			if tc.want != nil {
				if got != 0 || q.Stats() != (QueueStats{NoMatch: 1}) {
					t.Fatalf("got SPI %#x and stats %+v, want 0 and one packet with no match", got, q.Stats())
				}
				return
			}
			if got != spi {
				t.Fatalf("got SPI %#x, want %#x", got, spi)
			}
			if _, _, err := q.Receive(pkt); err != nil {
				t.Fatalf("Receive after Admit: %v", err)
			}
			if st, _ := tab.Stats(spi); st.Packets != 1 || q.Stats() != (QueueStats{}) {
				t.Fatalf("SA stats %+v and queue stats %+v, want one packet", st, q.Stats())
			}
		})
	}
}

// BenchmarkAdmit runs Admit alone, and the receive path of a packet with and without Admit.
func BenchmarkAdmit(b *testing.B) {
	for _, tc := range []struct {
		name   string
		delete bool
		want   error
	}{{"known SA", false, nil}, {"unknown SPI", true, ErrUnknownSA}} {
		b.Run(tc.name, func(b *testing.B) {
			tab := newTable(b, 4)
			spi, s := add(b, tab, testSA())
			pkt := s.seal(b, 1, ipPacket(src4, 64), nil)
			if tc.delete {
				tab.Delete(spi)
			}
			q := tab.Queue(0)
			b.ReportAllocs()
			for b.Loop() {
				if _, err := q.Admit(pkt); err != tc.want {
					b.Fatal(err)
				}
			}
		})
	}
	for _, n := range []int{64, 1280} {
		for _, admit := range []bool{false, true} {
			// The loop copies a sealed packet first, as BenchmarkReceive does.
			b.Run(fmt.Sprintf("open %d admit=%v", n, admit), func(b *testing.B) {
				tab := newTable(b, 4)
				spi, s := add(b, tab, testSA())
				row := tab.rows[spi&tab.rowMask].Load()
				pkts := make([][]byte, 1024)
				for i := range pkts {
					pkts[i] = s.seal(b, uint32(i), ipPacket(src4, n), nil)
				}
				q := tab.Queue(0)
				buf := make([]byte, len(pkts[0]))
				b.SetBytes(int64(n))
				b.ReportAllocs()
				i := 0
				for b.Loop() {
					copy(buf, pkts[i])
					if admit {
						if _, err := q.Admit(buf); err != nil {
							b.Fatal(err)
						}
					}
					if _, _, err := q.Receive(buf); err != nil {
						b.Fatal(err)
					}
					if i++; i == len(pkts) {
						i = 0
						row.window = replay.Window{}
					}
				}
			})
		}
	}
}
