// SPDX-License-Identifier: AGPL-3.0-only

// Package engine is the SoftPSP packet engine.
//
// The receive side keeps one row for each receive SA. The SPI selects the row
// directly. After the packet decrypts, the row checks flag S, the VNI, the
// packet limit, the inner source and the replay window.
//
// Each row has one owner queue, and only that queue writes the replay window
// and the counters of the row. A packet that arrives on another queue goes to
// the owner queue through a hand-off with a limit for each SA.
//
// A queue can split Receive in two. Open decrypts and checks a packet, and
// many goroutines can run it at once. Accept then checks the replay window on
// one goroutine, in packet order.
//
// Admit drops a packet with a bad header or no SA before a copy or a decrypt.
//
// A trunk SA is the receive SA of the packets between two relays: no VNI and
// no source check. Receive and Open accept none of its packets.
package engine

import (
	"crypto/cipher"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/apoxy-dev/softpsp/psp"
	"github.com/apoxy-dev/softpsp/replay"
)

const (
	DefaultRowBits  = 16
	DefaultLifetime = 10 * time.Minute
	MaxQueues       = 16 // The largest number of receive queues.
	// AnyQueue as RxSA.Lane makes the queue of the first packet that passes
	// all checks the owner of the SA.
	AnyQueue   = -1
	maxRowBits = 24 // Keeps at least 7 random bits in each SPI.
)

var (
	ErrUnknownSA = errors.New("engine: no receive SA for the SPI")
	ErrNoSeq     = errors.New("engine: flag S is not set")
	ErrVNI       = errors.New("engine: VNI does not match the SA")
	ErrLimit     = errors.New("engine: sequence number is at or above the SA packet limit")
	ErrSource    = errors.New("engine: inner source is not allowed for the SA")
	ErrReplay    = errors.New("engine: sequence number is a replay or too old")
	ErrFull      = errors.New("engine: no free receive row")
	// ErrHandoff tells that the packet went to the owner queue of its SA.
	ErrHandoff = errors.New("engine: packet went to the owner queue of the SA")
	// ErrHandoffDrop tells that the packet dropped: too many packets wait for
	// the owner queue, or another queue became the owner of the SA first.
	ErrHandoffDrop = errors.New("engine: packet dropped at the hand-off to the owner queue")
)

// RxConfig configures an RxTable.
type RxConfig struct {
	// RowBits is log2 of the row count, 1 to 24. Row 0 is not used. Each SPI
	// has the master key index in bit 31, then 31-RowBits random bits, then
	// the row index.
	RowBits int
	// Lifetime is how long an SA stays after Add. Expire removes it after that.
	Lifetime time.Duration
	// Queues is the number of receive queues, 1 to MaxQueues. Default 1.
	Queues int
}

// RxSA is a receive SA for Add.
type RxSA struct {
	Master      []byte // The SA key is KDF(Master, SPI).
	MasterIndex int    // 0 or 1. Bit 31 of the SPI.
	Version     psp.Version
	VNI         uint32
	MTU         int // Inner MTU. It sets the packet limit.
	Lane        int // Owner queue, or AnyQueue.
	// Sources reports whether an inner source address is allowed, for example
	// Routes.Sources. It runs for each packet and must not lock or allocate.
	Sources func(netip.Addr) bool
	// Trunk makes a trunk SA. It has no VNI and no Sources, and Receive and
	// Open accept none of its packets.
	Trunk bool
}

// noSource is the source check of a trunk SA: it allows no address.
func noSource(netip.Addr) bool { return false }

// RxStats are the counters of one receive SA.
type RxStats struct {
	Packets     uint64 // Accepted packets.
	ICVFailures uint64 // Packets that did not authenticate.
	Replays     uint64 // Authenticated packets that the replay window dropped.
	Rejects     uint64 // Other authenticated packets that a check dropped.
	Seq         uint32 // Highest accepted sequence number, or 0.
}

// RxTable holds the receive rows and the receive queues.
type RxTable struct {
	rows     []atomic.Pointer[rxRow]
	lifetime time.Duration
	queues   []*RxQueue

	mu      sync.Mutex // Serializes Add, Delete and Expire, and guards the free rows.
	spiRows            // Gives a new SPI to each Add.
}

// spiRows gives a new SPI to each SA of a table. Bit 31 of the SPI is the
// master key index, and the low bits are the row, from 1. Each row counts up
// from a random value and never gives the same SPI twice, because the SA key
// comes from the master key and the SPI.
type spiRows struct {
	rowBits uint
	rowMask uint32
	next    []uint32 // For each row, the random SPI bits of the next SPI.
	left    []uint32 // For each row, how many new SPIs it can still give.
	// The free rows, oldest first. take uses the oldest one, so that all rows
	// use up their SPIs at the same rate.
	free  []uint32
	head  int
	nfree int
}

// checkRowBits returns the row bits of a config: 1 to 24, or DefaultRowBits
// for 0.
func checkRowBits(rowBits int) (int, error) {
	if rowBits == 0 {
		return DefaultRowBits, nil
	}
	if rowBits < 1 || rowBits > maxRowBits {
		return 0, fmt.Errorf("engine: RowBits must be 1 to %d, got %d", maxRowBits, rowBits)
	}
	return rowBits, nil
}

// newSPIRows returns the SPIs of 2^rowBits rows. Row 0 gives no SPI. rowBits
// must come from checkRowBits.
func newSPIRows(rowBits int) spiRows {
	n := 1 << rowBits
	s := spiRows{
		rowBits: uint(rowBits),
		rowMask: uint32(n - 1),
		next:    make([]uint32, n),
		left:    make([]uint32, n),
		free:    make([]uint32, n),
	}
	seed := make([]byte, 4*n)
	rand.Read(seed) // crypto/rand.Read never returns an error.
	for r := 1; r < n; r++ {
		s.next[r] = binary.LittleEndian.Uint32(seed[4*r:])
		s.left[r] = 1 << (31 - s.rowBits)
		s.release(uint32(r))
	}
	return s
}

// take gives sa a new SPI in a free row, and returns the SPI, the row and the SA
// key.
func (s *spiRows) take(sa *RxSA) (spi, row uint32, key []byte, err error) {
	if s.nfree == 0 {
		return 0, 0, nil, ErrFull
	}
	r := s.free[s.head]
	s.head = (s.head + 1) % len(s.free)
	s.nfree--
	hi := s.next[r] & (1<<(31-s.rowBits) - 1)
	s.next[r]++
	s.left[r]--
	spi = uint32(sa.MasterIndex)<<31 | hi<<s.rowBits | r
	if key, err = psp.DeriveSAKey(sa.Master, spi, sa.Version); err != nil {
		s.release(r)
		return 0, 0, nil, err
	}
	return spi, r, key, nil
}

// release adds row r after the other free rows, if it can still give a new
// SPI.
func (s *spiRows) release(r uint32) {
	if s.left[r] == 0 {
		return
	}
	s.free[(s.head+s.nfree)%len(s.free)] = r
	s.nfree++
}

type rxRow struct {
	spi     uint32
	version psp.Version
	vni     uint32
	limit   uint32
	maxLen  int   // Longest PSP packet that a hand-off copies.
	expires int64 // Unix nanoseconds.
	aead    cipher.AEAD
	sources func(netip.Addr) bool
	owner   atomic.Int32 // Owner queue. AnyQueue until the first packet passes.

	// Only Accept on the owner queue writes window, seq, packets and replays.
	// Open counts ICV failures and rejects, on more than one goroutine.
	window                                 replay.Window
	seq                                    atomic.Uint32 // window.Last() for Stats.
	packets, icvFailures, replays, rejects atomic.Uint64

	// The inbox lock of the owner queue guards these.
	handoffGen uint64
	handoffs   int
}

// NewRxTable returns an empty receive table.
func NewRxTable(cfg RxConfig) (*RxTable, error) {
	rowBits, err := checkRowBits(cfg.RowBits)
	if err != nil {
		return nil, err
	}
	if cfg.Lifetime == 0 {
		cfg.Lifetime = DefaultLifetime
	}
	if cfg.Queues == 0 {
		cfg.Queues = 1
	}
	if cfg.Lifetime < 0 {
		return nil, fmt.Errorf("engine: Lifetime must be positive, got %v", cfg.Lifetime)
	}
	if cfg.Queues < 1 || cfg.Queues > MaxQueues {
		return nil, fmt.Errorf("engine: Queues must be 1 to %d, got %d", MaxQueues, cfg.Queues)
	}
	ids := newSPIRows(rowBits)
	t := &RxTable{rows: make([]atomic.Pointer[rxRow], len(ids.next)), lifetime: cfg.Lifetime, spiRows: ids}
	for i := range cfg.Queues {
		t.queues = append(t.queues, newRxQueue(t, i))
	}
	return t, nil
}

// check returns the error of an SA for a table with the given number of
// queues, or nil.
func (sa *RxSA) check(queues int) error {
	switch {
	case len(sa.Master) != psp.MasterKeyLen:
		return fmt.Errorf("engine: master key must be %d bytes, got %d", psp.MasterKeyLen, len(sa.Master))
	case sa.MasterIndex < 0 || sa.MasterIndex >= psp.NumMasterKeys:
		return fmt.Errorf("engine: master key index must be 0 or 1, got %d", sa.MasterIndex)
	case !sa.Version.Valid():
		return psp.ErrVersion
	case sa.VNI > psp.MaxVNI:
		return psp.ErrVNI
	case sa.MTU <= 0:
		return fmt.Errorf("engine: MTU must be positive, got %d", sa.MTU)
	case sa.Lane != AnyQueue && (sa.Lane < 0 || sa.Lane >= queues):
		return fmt.Errorf("engine: lane must be AnyQueue or 0 to %d, got %d", queues-1, sa.Lane)
	case sa.Trunk && (sa.VNI != 0 || sa.Sources != nil):
		return errors.New("engine: a trunk SA has no VNI and no source check")
	case !sa.Trunk && sa.Sources == nil:
		return errors.New("engine: no source check")
	}
	return nil
}

// Add installs a receive SA in a free row. It returns the SPI and the SA key,
// which the receiver gives to the sender.
func (t *RxTable) Add(sa RxSA) (uint32, []byte, error) {
	if err := sa.check(len(t.queues)); err != nil {
		return 0, nil, err
	}
	if sa.Trunk {
		// An inner IP packet of the SA then fails the source check.
		sa.Sources = noSource
	}

	t.mu.Lock()
	defer t.mu.Unlock()
	spi, r, key, err := t.take(&sa)
	if err != nil {
		return 0, nil, err
	}
	aead, err := psp.NewAEAD(key)
	if err != nil {
		t.release(r)
		return 0, nil, err
	}
	row := &rxRow{
		spi:     spi,
		version: sa.Version,
		vni:     sa.VNI,
		limit:   psp.PacketLimit(sa.MTU),
		maxLen:  sa.MTU + psp.Overhead,
		expires: time.Now().Add(t.lifetime).UnixNano(),
		aead:    aead,
		sources: sa.Sources,
	}
	row.owner.Store(int32(sa.Lane))
	t.rows[r].Store(row)
	return spi, key, nil
}

// Delete removes the SA with the SPI and reports whether it was there. Its
// packets drop from then on.
func (t *RxTable) Delete(spi uint32) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	r := spi & t.rowMask
	if row := t.rows[r].Load(); row == nil || row.spi != spi {
		return false
	}
	t.remove(r)
	return true
}

// Expire removes the SAs whose lifetime ended at or before now, and returns
// how many it removed.
func (t *RxTable) Expire(now time.Time) int {
	t.mu.Lock()
	defer t.mu.Unlock()
	n, ns := 0, now.UnixNano()
	for r := range t.rows {
		if row := t.rows[r].Load(); row != nil && row.expires <= ns {
			t.remove(uint32(r))
			n++
		}
	}
	return n
}

// Stats returns the counters of the SA with the SPI.
func (t *RxTable) Stats(spi uint32) (RxStats, bool) {
	row := t.rows[spi&t.rowMask].Load()
	if row == nil || row.spi != spi {
		return RxStats{}, false
	}
	return RxStats{
		Packets:     row.packets.Load(),
		ICVFailures: row.icvFailures.Load(),
		Replays:     row.replays.Load(),
		Rejects:     row.rejects.Load(),
		Seq:         row.seq.Load(),
	}, true
}

// Lifetime returns how long an SA stays after Add.
func (t *RxTable) Lifetime() time.Duration { return t.lifetime }

// Queues returns the number of receive queues.
func (t *RxTable) Queues() int { return len(t.queues) }

// Queue returns receive queue i.
func (t *RxTable) Queue(i int) *RxQueue { return t.queues[i] }

// check runs the checks that do not change the row state.
func (row *rxRow) check(h *psp.Header, inner []byte) error {
	switch {
	case h.Flags&psp.FlagSeq == 0:
		return ErrNoSeq
	case h.VNI != row.vni:
		return ErrVNI
	case h.Seq >= row.limit:
		return ErrLimit
	}
	if src, ok := innerSource(inner); !ok || !row.sources(src) {
		return ErrSource
	}
	return nil
}

// innerSource returns the source address of an IPv4 or IPv6 packet. psp.Open
// already checked that inner is not empty.
func innerSource(inner []byte) (netip.Addr, bool) {
	switch {
	case inner[0]>>4 == 4 && len(inner) >= 20:
		return netip.AddrFrom4([4]byte(inner[12:16])), true
	case inner[0]>>4 == 6 && len(inner) >= 40:
		return netip.AddrFrom16([16]byte(inner[8:24])), true
	}
	return netip.Addr{}, false
}

// remove clears row r and frees it. t.mu must be held.
func (t *RxTable) remove(r uint32) {
	t.rows[r].Store(nil)
	t.release(r)
}
