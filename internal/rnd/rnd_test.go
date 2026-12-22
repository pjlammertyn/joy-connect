// SPDX-License-Identifier: MPL-2.0

package rnd

import (
	"bytes"
	"sync"
	"testing"
)

func TestCryptoSource(t *testing.T) {
	s := Crypto()
	b1, err := s.Bytes(32)
	if err != nil {
		t.Fatalf("Bytes(32): %v", err)
	}
	b2, err := s.Bytes(32)
	if err != nil {
		t.Fatalf("Bytes(32) second: %v", err)
	}
	if len(b1) != 32 || len(b2) != 32 {
		t.Fatalf("unexpected lengths %d, %d", len(b1), len(b2))
	}
	if bytes.Equal(b1, b2) {
		t.Fatal("two 32-byte crypto reads produced identical output")
	}

	if _, err := s.Uint64(); err != nil {
		t.Fatalf("Uint64: %v", err)
	}
	f, err := s.Float64()
	if err != nil {
		t.Fatalf("Float64: %v", err)
	}
	if f < 0 || f >= 1 {
		t.Fatalf("Float64 out of [0,1): %v", f)
	}
}

func TestSeededDeterminismAndConcurrency(t *testing.T) {
	s1 := NewSeeded(42)
	s2 := NewSeeded(42)

	for i := 0; i < 16; i++ {
		u1, err := s1.Uint64()
		if err != nil {
			t.Fatalf("Uint64: %v", err)
		}
		u2, err := s2.Uint64()
		if err != nil {
			t.Fatalf("Uint64: %v", err)
		}
		if u1 != u2 {
			t.Fatalf("step %d: %d != %d", i, u1, u2)
		}
	}

	b1, err := s1.Bytes(19)
	if err != nil {
		t.Fatalf("Bytes(19): %v", err)
	}
	b2, err := s2.Bytes(19)
	if err != nil {
		t.Fatalf("Bytes(19): %v", err)
	}
	if !bytes.Equal(b1, b2) {
		t.Fatalf("Bytes mismatch: %x != %x", b1, b2)
	}

	f1, _ := s1.Float64()
	f2, _ := s2.Float64()
	if f1 != f2 || f1 < 0 || f1 >= 1 {
		t.Fatalf("Float64 mismatch or out of range: %v, %v", f1, f2)
	}

	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			buf := make([]byte, 16)
			for i := 0; i < 100; i++ {
				if _, err := s1.Read(buf); err != nil {
					t.Errorf("Read: %v", err)
				}
			}
		}()
	}
	wg.Wait()
}
