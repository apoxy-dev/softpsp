// SPDX-License-Identifier: AGPL-3.0-only

package engine

import (
	"bytes"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/apoxy-dev/softpsp/psp"
)

// TestKeyStore checks the SPIs, the keys and the sequence numbers of a
// KeyStore. A row must give a new SPI after Delete, because the SA key comes
// from the master key and the SPI, so the same SPI gives the same key again.
func TestKeyStore(t *testing.T) {
	const rowBits = 2 // Rows 1 to 3.
	const rowMask = 1<<rowBits - 1
	st, err := NewKeyStore(KeyStoreConfig{RowBits: rowBits, Lifetime: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	if st.Queues() != 1 || st.Lifetime() != time.Minute {
		t.Fatalf("%d queues, lifetime %v", st.Queues(), st.Lifetime())
	}
	var spis []uint32
	versions := []psp.Version{psp.AESGCM128, psp.AESGCM256}
	for i, lane := range []int{0, AnyQueue, 0} {
		sa := testSA()
		sa.MasterIndex, sa.Lane, sa.Version = i%2, lane, versions[i%2]
		spi, key, err := st.Add(sa)
		if err != nil {
			t.Fatal(err)
		}
		want, _ := psp.DeriveSAKey(testMaster, spi, sa.Version)
		if !bytes.Equal(key, want) {
			t.Fatalf("SPI %#x: Add key %x, want %x", spi, key, want)
		}
		key[0] ^= 0xff // The store keeps its own copy.
		got, ok := st.Key(spi)
		if !ok || !bytes.Equal(got, want) || psp.MasterKeyIndex(spi) != sa.MasterIndex {
			t.Fatalf("SPI %#x: key %x, %t, want KDF(master, SPI) %x and master key %d", spi, got, ok, want, sa.MasterIndex)
		}
		got[0] ^= 0xff // Key returns a copy.
		if got, _ := st.Key(spi); !bytes.Equal(got, want) {
			t.Fatalf("SPI %#x: key %x after a change of the bytes of Key, want %x", spi, got, want)
		}
		spis = append(spis, spi)
	}
	if _, _, err := st.Add(testSA()); !errors.Is(err, ErrFull) {
		t.Fatalf("Add to a full store: got %v, want %v", err, ErrFull)
	}
	var rows []uint32
	for _, spi := range spis {
		rows = append(rows, spi&rowMask)
	}
	if slices.Sort(rows); !slices.Equal(rows, []uint32{1, 2, 3}) {
		t.Fatalf("rows %v, want 1 to 3", rows)
	}

	st.SetSeq(spis[1], 77)
	st.SetSeq(spis[1], 50)            // An older sample: no change.
	st.SetSeq(spis[1]^1<<rowBits, 99) // No SA: no change.
	if s, ok := st.Stats(spis[1]); !ok || s != (RxStats{Seq: 77}) {
		t.Fatalf("Stats: %+v, %t, want Seq 77", s, ok)
	}
	if st.Delete(spis[1]^1<<rowBits) || !st.Delete(spis[1]) || st.Delete(spis[1]) {
		t.Fatal("Delete must remove the SA of the SPI once")
	}
	if _, ok := st.Key(spis[1]); ok {
		t.Fatal("Key of a deleted SA")
	}
	sa := testSA()
	sa.MasterIndex = psp.MasterKeyIndex(spis[1])
	spi, key, err := st.Add(sa)
	if err != nil || spi&rowMask != spis[1]&rowMask || spi == spis[1] {
		t.Fatalf("Add after Delete: SPI %#x, %v, want a new SPI in row %d", spi, err, spis[1]&rowMask)
	}
	want, _ := psp.DeriveSAKey(testMaster, spi, sa.Version)
	if got, ok := st.Key(spi); !bytes.Equal(key, want) || !ok || !bytes.Equal(got, want) {
		t.Fatalf("Add after Delete: key %x, Key %x, %t, want %x", key, got, ok, want)
	}
	if _, ok := st.Key(spis[1]); ok {
		t.Fatal("Key of the deleted SPI after Add in its row")
	}
	st.SetSeq(spis[1], 5)
	if _, ok := st.Stats(spis[1]); ok {
		t.Fatal("Stats of a deleted SA")
	}
	if s, ok := st.Stats(spi); !ok || s.Seq != 0 {
		t.Fatalf("Stats of the new SA after SetSeq of the deleted SPI: %+v, %t, want Seq 0", s, ok)
	}
}

func TestKeyStoreErrors(t *testing.T) {
	cases := []struct {
		name string
		cfg  KeyStoreConfig
		edit func(*RxSA)
	}{
		{name: "RowBits 25", cfg: KeyStoreConfig{RowBits: 25}},
		{name: "negative lifetime", cfg: KeyStoreConfig{Lifetime: -time.Second}},
		{name: "lane 1", edit: func(sa *RxSA) { sa.Lane = 1 }},
		{name: "short master", edit: func(sa *RxSA) { sa.Master = sa.Master[:16] }},
		{name: "no source check", edit: func(sa *RxSA) { sa.Sources = nil }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			st, err := NewKeyStore(tc.cfg)
			if tc.edit == nil {
				if err == nil {
					t.Fatalf("NewKeyStore accepted %+v", tc.cfg)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			sa := testSA()
			tc.edit(&sa)
			if _, _, err := st.Add(sa); err == nil {
				t.Fatal("Add accepted the SA")
			}
		})
	}
}
