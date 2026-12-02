// SPDX-License-Identifier: AGPL-3.0-only

package keys

import (
	"crypto/rand"
	"errors"
	"fmt"
	"math/bits"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/apoxy-dev/softpsp/engine"
	"github.com/apoxy-dev/softpsp/psp"
)

// Receiver creates the SAs of one RxTable. It keeps two master keys, and bit 31
// of each SPI selects one.
//
// An SA is rekeyed at 3/4 of its lifetime or packet limit (no packet count for a
// trunk SA). The SA that a rekey replaces stays for at most 1/4 of the lifetime.
//
// Tick changes the master key when it is MasterLifetime old. If the change is at
// time R, the SAs of the old master key end at R+V, with V = min(lifetime,
// MasterLifetime)/4. The lanes of open peers become due before R+V/2.
type Receiver struct {
	table      *engine.RxTable
	version    psp.Version
	lifetime   time.Duration
	masterLife time.Duration

	mu      sync.Mutex
	masters [psp.NumMasterKeys][]byte
	cur     int                    // Master key of new SAs.
	born    time.Time              // First use of the current master key, or zero.
	live    [psp.NumMasterKeys]int // Live SAs of each master key.
	peers   map[*Peer]struct{}     // Open peers, and closed peers with SAs.
	stats   ReceiverStats
}

// ReceiverConfig configures a Receiver.
type ReceiverConfig struct {
	Version psp.Version // Version of the SAs.
	// MasterLifetime is the age at which Tick changes the master key. Zero
	// means DefaultMasterLifetime.
	MasterLifetime time.Duration
}

// ReceiverStats counts the master key changes of a Receiver.
type ReceiverStats struct {
	Rotations uint64 // Master key changes.
	// Forced counts the SAs that a change deleted at once, because the other
	// slot still had SAs.
	Forced uint64
}

// PeerConfig is the receive policy for the SAs of one sender.
type PeerConfig struct {
	VNI uint32
	MTU int // Inner MTU. It sets the packet limit.
	// Lanes is the number of SAs, 1 to MaxLanes. Queue i modulo the queue
	// count of the table owns lane i. With one lane, the queue of the first
	// packet owns the SA.
	Lanes int
	// Sources is the source check of the SAs, for example Routes.Sources.
	Sources func(netip.Addr) bool
	// Trunk makes trunk SAs (engine.RxSA.Trunk), for the packets from another
	// relay. They have no VNI and no Sources.
	Trunk bool
}

// Peer is one sender of a Receiver.
type Peer struct {
	r      *Receiver
	cfg    PeerConfig
	lanes  []*rxSA // Current SA of each lane, or nil.
	old    []*rxSA // SAs that a rekey replaced.
	closed bool    // No rekeys.
}

type rxSA struct {
	spi      uint32
	lane     int
	rekeyAt  time.Time
	rekeySeq uint32
	expires  time.Time
}

// Update is a Request that Tick made for one peer.
type Update struct {
	Peer *Peer
	Request
	// Ends is the earliest end of the SAs that the Request replaces, or zero if
	// it replaces none. If the sender does not apply it, the packets of the SA
	// that ends first drop from the first Tick at or after Ends.
	Ends time.Time
}

// NewReceiver returns a Receiver with a new master key.
func NewReceiver(t *engine.RxTable, cfg ReceiverConfig) (*Receiver, error) {
	if !cfg.Version.Valid() {
		return nil, psp.ErrVersion
	}
	if cfg.MasterLifetime < 0 {
		return nil, fmt.Errorf("keys: master lifetime must not be negative, got %v", cfg.MasterLifetime)
	}
	if cfg.MasterLifetime == 0 {
		cfg.MasterLifetime = DefaultMasterLifetime
	}
	m, err := newMaster()
	if err != nil {
		return nil, err
	}
	r := &Receiver{
		table:      t,
		version:    cfg.Version,
		lifetime:   t.Lifetime(),
		masterLife: cfg.MasterLifetime,
		peers:      map[*Peer]struct{}{},
	}
	r.masters[0] = m
	return r, nil
}

// Rotate changes the master key now, as Tick does at MasterLifetime. The next
// Tick returns the rekeys that are due.
func (r *Receiver) Rotate(now time.Time) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.rotate(now)
}

// Stats returns the counters of the master key changes.
func (r *Receiver) Stats() ReceiverStats {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.stats
}

// NewPeer returns a peer with no SAs.
func (r *Receiver) NewPeer(cfg PeerConfig) (*Peer, error) {
	switch {
	case cfg.Lanes < 1 || cfg.Lanes > MaxLanes:
		return nil, fmt.Errorf("keys: lanes must be 1 to %d, got %d", MaxLanes, cfg.Lanes)
	case cfg.Trunk && (cfg.VNI != 0 || cfg.Sources != nil):
		return nil, errors.New("keys: a trunk peer has no VNI and no source check")
	case !cfg.Trunk && cfg.Sources == nil:
		return nil, errors.New("keys: no source check")
	}
	return &Peer{r: r, cfg: cfg, lanes: make([]*rxSA, cfg.Lanes)}, nil
}

// Tick deletes the SAs whose time ended, changes the master key when it is
// MasterLifetime old, and rekeys the SAs of open peers that are due. The caller
// sends each Update to its sender. Call it about once a second, and more often
// than V/2. It returns the Updates that it made and the first error, and the
// failed lanes are due again at the next Tick.
func (r *Receiver) Tick(now time.Time) ([]Update, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	var first error
	if r.aged(now) {
		first = r.rotate(now)
	}
	var ups []Update
	for p := range r.peers {
		p.expire(now)
		if p.closed {
			if p.empty() {
				delete(r.peers, p)
			}
			continue
		}
		var due []int
		for i, sa := range p.lanes {
			if sa == nil || !now.Before(sa.rekeyAt) || r.seq(sa) >= sa.rekeySeq {
				due = append(due, i)
			}
		}
		if len(due) == 0 {
			continue
		}
		sas, ends, err := p.replace(due, now)
		if err != nil {
			if first == nil {
				first = err
			}
			continue
		}
		ups = append(ups, Update{Peer: p, Request: Request{Op: OpRekey, SAs: sas}, Ends: ends})
	}
	return ups, first
}

// aged reports whether the current master key is MasterLifetime old, on the
// wall clock or on the monotonic clock. On some systems, the monotonic clock
// stops while the host sleeps. r.mu must be held.
func (r *Receiver) aged(now time.Time) bool {
	if r.born.IsZero() {
		r.born = now
		return false
	}
	return now.Sub(r.born) >= r.masterLife || now.Round(0).Sub(r.born.Round(0)) >= r.masterLife
}

// rotate puts a new master key in the other slot. The SAs of the old master key
// end at now+V, and the lanes of open peers become due before now+V/2, spread
// by SPI. r.mu must be held.
func (r *Receiver) rotate(now time.Time) error {
	m, err := newMaster()
	if err != nil {
		return err
	}
	old, next := r.cur, 1-r.cur
	v := min(r.lifetime, r.masterLife) / 4
	end := now.Add(v)
	for p := range r.peers {
		// The SAs that ended free the other slot. The SAs of the master key
		// before the old one that did not end are deleted to free it.
		p.expire(now)
		r.stats.Forced += uint64(p.remove(func(sa *rxSA) bool { return psp.MasterKeyIndex(sa.spi) == next }))
		if p.closed && p.empty() {
			delete(r.peers, p)
			continue
		}
		for _, sa := range p.old {
			if end.Before(sa.expires) {
				sa.expires = end
			}
		}
		for _, sa := range p.lanes {
			if sa == nil {
				continue
			}
			if end.Before(sa.expires) {
				sa.expires = end
			}
			// A lane that was due before stays due. An SA lives L/4 >= V after
			// its rekey time, so a later rekey time is safe.
			if !sa.rekeyAt.Before(now) {
				sa.rekeyAt = now.Add(spread(sa.spi, v/2))
			}
		}
	}
	// The rows keep their AEAD, so the old master key is not necessary again.
	clear(r.masters[old])
	r.masters[old], r.masters[next], r.cur = nil, m, next
	r.born = now
	r.stats.Rotations++
	return nil
}

// spread maps spi to [0, d). It spreads the rekeys after a master key change,
// so that the lanes of many peers are not due at the same time.
func spread(spi uint32, d time.Duration) time.Duration {
	hi, _ := bits.Mul64(uint64(spi)*0x9e3779b97f4a7c15, uint64(d))
	return time.Duration(hi)
}

// Offer creates a new SA for each lane and opens the peer for rekeys. SAs from
// an earlier offer stay for the overlap.
func (p *Peer) Offer(now time.Time) (Request, error) {
	p.r.mu.Lock()
	defer p.r.mu.Unlock()
	lanes := make([]int, len(p.lanes))
	for i := range lanes {
		lanes[i] = i
	}
	sas, _, err := p.replace(lanes, now)
	if err != nil {
		return Request{}, err
	}
	p.closed = false
	p.r.peers[p] = struct{}{}
	return Request{Op: OpOffer, SAs: sas}, nil
}

// Refused deletes the SAs that the sender refused and offers new SAs for their
// lanes. It ignores SPIs that are not current SAs of the peer.
func (p *Peer) Refused(spis []uint32, now time.Time) (Request, error) {
	p.r.mu.Lock()
	defer p.r.mu.Unlock()
	var lanes []int
	for i, sa := range p.lanes {
		if sa != nil && slices.Contains(spis, sa.spi) {
			p.r.delete(sa) // The sender did not use it, so no overlap.
			p.lanes[i] = nil
			lanes = append(lanes, i)
		}
	}
	sas, _, err := p.replace(lanes, now)
	if err != nil {
		return Request{}, err
	}
	return Request{Op: OpOffer, SAs: sas}, nil
}

// Revoke deletes all SAs of the peer and returns the request for the sender.
// A later Offer gives the peer new SAs.
func (p *Peer) Revoke() Request {
	p.r.mu.Lock()
	defer p.r.mu.Unlock()
	var spis []uint32
	for i, sa := range p.lanes {
		if sa != nil {
			spis = append(spis, sa.spi)
			p.r.delete(sa)
			p.lanes[i] = nil
		}
	}
	for _, sa := range p.old {
		spis = append(spis, sa.spi)
		p.r.delete(sa)
	}
	p.old = nil
	delete(p.r.peers, p)
	return Request{Op: OpRevoke, SPIs: spis}
}

// Close stops rekeys for the peer, for example when its session closes. Its
// SAs stay until they expire or until a master key change ends them.
func (p *Peer) Close() {
	p.r.mu.Lock()
	defer p.r.mu.Unlock()
	p.closed = true
}

// replace creates a new SA for each lane. The SAs that they replace stay for
// at most 1/4 of the lifetime, and ends is the earliest end of them. If one
// create fails, it deletes the new SAs and changes nothing. r.mu must be held.
func (p *Peer) replace(lanes []int, now time.Time) (_ []SA, ends time.Time, _ error) {
	r := p.r
	sas := make([]SA, 0, len(lanes))
	made := make([]*rxSA, 0, len(lanes))
	for _, lane := range lanes {
		owner := lane % r.table.Queues()
		if len(p.lanes) == 1 {
			owner = engine.AnyQueue
		}
		spi, key, err := r.table.Add(engine.RxSA{
			Master:      r.masters[r.cur],
			MasterIndex: r.cur,
			Version:     r.version,
			VNI:         p.cfg.VNI,
			Sources:     p.cfg.Sources,
			MTU:         p.cfg.MTU,
			Lane:        owner,
			Trunk:       p.cfg.Trunk,
		})
		if err != nil {
			for _, sa := range made {
				r.delete(sa)
			}
			return nil, time.Time{}, err
		}
		r.live[r.cur]++
		limit := psp.PacketLimit(p.cfg.MTU)
		made = append(made, &rxSA{
			spi:      spi,
			lane:     lane,
			rekeyAt:  now.Add(r.lifetime * 3 / 4),
			rekeySeq: limit - limit/4,
			expires:  now.Add(r.lifetime),
		})
		sas = append(sas, SA{SPI: spi, Key: key, VNI: p.cfg.VNI, ExpiresIn: r.lifetime, Lane: lane})
	}
	if r.born.IsZero() && len(made) > 0 {
		r.born = now
	}
	end := now.Add(r.lifetime / 4)
	for _, sa := range made {
		if prev := p.lanes[sa.lane]; prev != nil {
			if end.Before(prev.expires) {
				prev.expires = end
			}
			if ends.IsZero() || prev.expires.Before(ends) {
				ends = prev.expires
			}
			p.old = append(p.old, prev)
		}
		p.lanes[sa.lane] = sa
	}
	return sas, ends, nil
}

// expire deletes the SAs whose time ended. r.mu must be held.
func (p *Peer) expire(now time.Time) {
	ended := func(sa *rxSA) bool {
		if sa == nil || now.Before(sa.expires) {
			return false
		}
		p.r.delete(sa)
		return true
	}
	for i, sa := range p.lanes {
		if ended(sa) {
			p.lanes[i] = nil
		}
	}
	p.old = slices.DeleteFunc(p.old, ended)
}

// remove deletes the SAs for which f is true, and returns how many rows it
// deleted.
// r.mu must be held.
func (p *Peer) remove(f func(*rxSA) bool) int {
	n := 0
	del := func(sa *rxSA) bool {
		if sa == nil || !f(sa) {
			return false
		}
		if p.r.delete(sa) {
			n++
		}
		return true
	}
	for i, sa := range p.lanes {
		if del(sa) {
			p.lanes[i] = nil
		}
	}
	p.old = slices.DeleteFunc(p.old, del)
	return n
}

func (p *Peer) empty() bool {
	return len(p.old) == 0 && !slices.ContainsFunc(p.lanes, func(sa *rxSA) bool { return sa != nil })
}

// delete removes the receive row of sa, and reports whether the row was there.
// r.mu must be held.
func (r *Receiver) delete(sa *rxSA) bool {
	r.live[psp.MasterKeyIndex(sa.spi)]--
	return r.table.Delete(sa.spi)
}

// seq returns the highest sequence number that the SA accepted.
func (r *Receiver) seq(sa *rxSA) uint32 {
	st, _ := r.table.Stats(sa.spi)
	return st.Seq
}

func newMaster() ([]byte, error) {
	m := make([]byte, psp.MasterKeyLen)
	if _, err := rand.Read(m); err != nil {
		return nil, err
	}
	return m, nil
}
