// SPDX-License-Identifier: AGPL-3.0-only

package engine

import (
	"bytes"
	"fmt"
	"sync"
	"time"
)

// KeyStore keeps the SPI and the key of each receive SA for another data plane,
// for example the P4 data plane of a relay. It opens no packet.
type KeyStore struct {
	lifetime time.Duration

	mu      sync.Mutex
	spiRows // Gives a new SPI to each Add.
	sas     map[uint32]*storedSA
}

type storedSA struct {
	key []byte
	seq uint32 // The highest sequence number that the data plane accepted.
}

// KeyStoreConfig configures a KeyStore.
type KeyStoreConfig struct {
	RowBits  int           // As RxConfig.RowBits.
	Lifetime time.Duration // The SA lifetime. Zero means DefaultLifetime.
}

// NewKeyStore returns an empty KeyStore.
func NewKeyStore(cfg KeyStoreConfig) (*KeyStore, error) {
	rowBits, err := checkRowBits(cfg.RowBits)
	if err != nil {
		return nil, err
	}
	if cfg.Lifetime == 0 {
		cfg.Lifetime = DefaultLifetime
	}
	if cfg.Lifetime < 0 {
		return nil, fmt.Errorf("engine: Lifetime must be positive, got %v", cfg.Lifetime)
	}
	return &KeyStore{lifetime: cfg.Lifetime, spiRows: newSPIRows(rowBits), sas: map[uint32]*storedSA{}}, nil
}

// Add keeps a receive SA in a free row, and returns its SPI and a copy of its
// key. The store has one queue, so the lane of sa must be 0 or AnyQueue.
func (s *KeyStore) Add(sa RxSA) (uint32, []byte, error) {
	if err := sa.check(1); err != nil {
		return 0, nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	spi, _, key, err := s.take(&sa)
	if err != nil {
		return 0, nil, err
	}
	s.sas[spi] = &storedSA{key: key}
	return spi, bytes.Clone(key), nil
}

// Delete removes the SA with the SPI and reports whether it was there.
func (s *KeyStore) Delete(spi uint32) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.sas[spi] == nil {
		return false
	}
	delete(s.sas, spi)
	s.release(spi & s.rowMask)
	return true
}

// Key returns a copy of the key of the SA with the SPI.
func (s *KeyStore) Key(spi uint32) ([]byte, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if sa := s.sas[spi]; sa != nil {
		return bytes.Clone(sa.key), true
	}
	return nil, false
}

// SetSeq gives a sequence number that the data plane accepted for an SA. Stats
// returns the highest one, which the Receiver uses as the packet count of the
// SA. SetSeq ignores an SPI that the store does not have.
func (s *KeyStore) SetSeq(spi, seq uint32) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if sa := s.sas[spi]; sa != nil {
		sa.seq = max(sa.seq, seq)
	}
}

// Stats returns the highest sequence number that SetSeq gave for the SA with
// the SPI. All other counts are zero.
func (s *KeyStore) Stats(spi uint32) (RxStats, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if sa := s.sas[spi]; sa != nil {
		return RxStats{Seq: sa.seq}, true
	}
	return RxStats{}, false
}

// Lifetime returns the SA lifetime, which the Receiver uses for the expiry of
// each SA. The store does not delete an SA when it expires: the Receiver calls
// Delete at its next Tick.
func (s *KeyStore) Lifetime() time.Duration { return s.lifetime }

// Queues returns 1, because the store has no receive queues. So the
// Receiver sets the owner queue of each SA to 0, or to AnyQueue for a peer
// with one lane.
func (s *KeyStore) Queues() int { return 1 }
