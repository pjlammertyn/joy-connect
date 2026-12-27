// SPDX-License-Identifier: MPL-2.0

package rnd

import (
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"io"
	randv2 "math/rand/v2"
	"sync"
)

// Source abstracts random byte and number generation for injectable entropy.
type Source interface {
	io.Reader
	Bytes(n int) ([]byte, error)
	Uint64() (uint64, error)
	Float64() (float64, error)
}

type cryptoSource struct{}

// Crypto returns a Source backed by crypto/rand.Reader.
func Crypto() Source {
	return cryptoSource{}
}

func (cryptoSource) Read(p []byte) (int, error) {
	return io.ReadFull(rand.Reader, p)
}

func (c cryptoSource) Bytes(n int) ([]byte, error) {
	if n < 0 {
		return nil, fmt.Errorf("negative byte count %d", n)
	}
	b := make([]byte, n)
	if _, err := c.Read(b); err != nil {
		return nil, fmt.Errorf("crypto rand: %w", err)
	}
	return b, nil
}

func (c cryptoSource) Uint64() (uint64, error) {
	var buf [8]byte
	if _, err := c.Read(buf[:]); err != nil {
		return 0, fmt.Errorf("crypto rand: %w", err)
	}
	return binary.LittleEndian.Uint64(buf[:]), nil
}

func (c cryptoSource) Float64() (float64, error) {
	u, err := c.Uint64()
	if err != nil {
		return 0, err
	}
	// Uniform float64 in [0.0, 1.0) using 53 bits of precision.
	return float64(u>>11) / (1 << 53), nil
}

// Seeded is a deterministic, thread-safe Source for tests and simulation suites.
type Seeded struct {
	mu  sync.Mutex
	rng *randv2.Rand
}

// NewSeeded returns a deterministic Source seeded with seed.
func NewSeeded(seed int64) *Seeded {
	s := uint64(seed) // #nosec G115 -- bit-preserving seed conversion for deterministic PRNG
	return &Seeded{
		rng: randv2.New(randv2.NewPCG(s, s^0x9e3779b97f4a7c15)), // #nosec G404 -- Seeded is an explicitly non-cryptographic deterministic PRNG for tests/simulations
	}
}

func (s *Seeded) Read(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := 0; i < len(p); {
		v := s.rng.Uint64()
		for j := 0; j < 8 && i < len(p); j++ {
			p[i] = byte(v)
			v >>= 8
			i++
		}
	}
	return len(p), nil
}

func (s *Seeded) Bytes(n int) ([]byte, error) {
	if n < 0 {
		return nil, fmt.Errorf("negative byte count %d", n)
	}
	b := make([]byte, n)
	_, err := s.Read(b)
	return b, err
}

func (s *Seeded) Uint64() (uint64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.rng.Uint64(), nil
}

func (s *Seeded) Float64() (float64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.rng.Float64(), nil
}
