// SPDX-License-Identifier: MPL-2.0

package msglog

import (
	"encoding/binary"
	"math"
	"strconv"
	"strings"

	"github.com/pjlammertyn/joy-connect/internal/errs"
)

const (
	fnv1a64Offset uint64 = 0xcbf29ce484222325
	fnv1a64Prime  uint64 = 0x100000001b3
	bloomVersion  byte   = 1

	DefaultFieldFPR      = 0.01
	DefaultTrigramFPR    = 0.05
	DefaultMaxBloomBytes = 256 * 1024
	DefaultDistinctCap   = 2_000_000
)

// FNV1a64 computes the 64-bit FNV-1a digest specified in docs/spec/msglog.md §6.2.
func FNV1a64(b []byte) uint64 {
	h := fnv1a64Offset
	for _, c := range b {
		h ^= uint64(c)
		h *= fnv1a64Prime
	}
	return h
}

// SplitMix64 computes the secondary double-hash state specified in docs/spec/msglog.md §6.2.
func SplitMix64(x uint64) uint64 {
	x += 0x9e3779b97f4a7c15
	z := x
	z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9
	z = (z ^ (z >> 27)) * 0x94d049bb133111eb
	return z ^ (z >> 31)
}

// BloomPositions returns the k bit positions mod m using Kirsch-Mitzenmacher double hashing.
func BloomPositions(h1 uint64, m uint32, k uint8) []uint32 {
	if m == 0 || k == 0 {
		return nil
	}
	h2 := SplitMix64(h1) | 1
	pos := make([]uint32, k)
	mod := uint64(m)
	for i := uint64(0); i < uint64(k); i++ {
		val := h1 + i*h2
		pos[i] = uint32(val % mod) // #nosec G115 -- val%mod is strictly less than m (uint32)
	}
	return pos
}

// SizeBloom calculates bit count m (rounded up to a multiple of 64, >= 64) and hash count k [1..16].
// Returns ok=false if m/8 exceeds maxBytes.
func SizeBloom(n int, fpr float64, maxBytes int) (m uint32, k uint8, ok bool) {
	if n <= 0 {
		n = 1
	}
	if fpr <= 0 || fpr >= 1 {
		fpr = DefaultFieldFPR
	}
	if maxBytes <= 0 {
		maxBytes = DefaultMaxBloomBytes
	}
	ln2 := math.Ln2
	rawBits := math.Ceil(-float64(n) * math.Log(fpr) / (ln2 * ln2))
	if rawBits < 64 {
		rawBits = 64
	}
	bits := uint64(rawBits)
	bits = ((bits + 63) / 64) * 64
	if bits/8 > uint64(maxBytes) || bits > math.MaxUint32 {
		return 0, 0, false
	}
	kf := math.Round(float64(bits) / float64(n) * ln2)
	if kf < 1 {
		kf = 1
	} else if kf > 16 {
		kf = 16
	}
	return uint32(bits), uint8(kf), true
}

// Bloom is a spec-exact bitset Bloom filter for metadata equality and trigram pruning.
type Bloom struct {
	k    uint8
	m    uint32
	bits []byte
}

// NewBloom constructs an empty Bloom filter with m bits and k hashes.
func NewBloom(m uint32, k uint8) *Bloom {
	if m < 64 {
		m = 64
	}
	m = ((m + 63) / 64) * 64
	if k == 0 {
		k = 1
	}
	return &Bloom{
		k:    k,
		m:    m,
		bits: make([]byte, int(m/8)),
	}
}

// Bits returns the configured bit count m.
func (b *Bloom) Bits() uint32 { return b.m }

// K returns the configured hash count k.
func (b *Bloom) K() uint8 { return b.k }

// Add inserts norm into the Bloom filter.
func (b *Bloom) Add(norm []byte) {
	b.AddHash(FNV1a64(norm))
}

// AddHash inserts a precomputed FNV1a64 digest into the Bloom filter.
func (b *Bloom) AddHash(h1 uint64) {
	if b == nil || b.m == 0 {
		return
	}
	for _, p := range BloomPositions(h1, b.m, b.k) {
		b.bits[p/8] |= 1 << (p % 8)
	}
}

// MightContain reports whether norm may be in the filter (never returns false if added).
func (b *Bloom) MightContain(norm []byte) bool {
	return b.MightContainHash(FNV1a64(norm))
}

// MightContainHash tests a precomputed FNV1a64 digest against the Bloom filter.
func (b *Bloom) MightContainHash(h1 uint64) bool {
	if b == nil || b.m == 0 {
		return true
	}
	for _, p := range BloomPositions(h1, b.m, b.k) {
		if b.bits[p/8]&(1<<(p%8)) == 0 {
			return false
		}
	}
	return true
}

// MarshalBinary serializes version(1) || k(1) || m(uint32 LE) || bits.
func (b *Bloom) MarshalBinary() []byte {
	out := make([]byte, 6+len(b.bits))
	out[0] = bloomVersion
	out[1] = b.k
	binary.LittleEndian.PutUint32(out[2:6], b.m)
	copy(out[6:], b.bits)
	return out
}

// UnmarshalBloom decodes a serialized Bloom blob.
func UnmarshalBloom(raw []byte) (*Bloom, error) {
	if len(raw) < 6 {
		return nil, errs.New(errs.KindValidation, "invalid_bloom", "bloom blob too short")
	}
	if raw[0] != bloomVersion {
		return nil, errs.New(errs.KindValidation, "invalid_bloom_version", "unsupported bloom version")
	}
	k := raw[1]
	m := binary.LittleEndian.Uint32(raw[2:6])
	wantLen := 6 + int(m+7)/8
	if m == 0 || k == 0 || len(raw) != wantLen {
		return nil, errs.New(errs.KindValidation, "invalid_bloom_size", "bloom bit array length mismatch")
	}
	bits := make([]byte, len(raw)-6)
	copy(bits, raw[6:])
	return &Bloom{k: k, m: m, bits: bits}, nil
}

// NormalizeFieldValue encodes Value for Bloom indexing according to msglog.md §6.1.
func NormalizeFieldValue(v Value, caseInsens bool) ([]byte, bool) {
	if v.Null {
		return nil, false
	}
	switch v.Type {
	case FieldDouble:
		return nil, false // Doubles use min/max only.
	case FieldInt, FieldTimestamp:
		return []byte(strconv.FormatInt(v.I, 10)), true
	case FieldBool:
		if v.I != 0 {
			return []byte("1"), true
		}
		return []byte("0"), true
	case FieldString, "":
		if caseInsens {
			return []byte(strings.ToLower(v.S)), true
		}
		return []byte(v.S), true
	default:
		return nil, false
	}
}

// LowercaseASCII folds ASCII 'A'..'Z' to 'a'..'z' 1:1 without mutating input or altering non-ASCII bytes.
func LowercaseASCII(in []byte) []byte {
	out := make([]byte, len(in))
	for i, c := range in {
		if c >= 'A' && c <= 'Z' {
			out[i] = c + ('a' - 'A')
		} else {
			out[i] = c
		}
	}
	return out
}

// ExtractTrigramHashes extracts distinct FNV1a64 hashes of ASCII-lowercased 3-byte trigrams from payload.
func ExtractTrigramHashes(payload []byte, dst map[uint64]struct{}) {
	if len(payload) < 3 {
		return
	}
	low := LowercaseASCII(payload)
	for i := 0; i <= len(low)-3; i++ {
		dst[FNV1a64(low[i:i+3])] = struct{}{}
	}
}
