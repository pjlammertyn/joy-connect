// SPDX-License-Identifier: MPL-2.0

package secrets

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/subtle"
	"encoding/binary"
	"fmt"
	"sync"

	"github.com/pjlammertyn/joy-connect/internal/errs"
	"github.com/pjlammertyn/joy-connect/internal/rnd"
)

const (
	envelopeVersion byte = 0x01
	keySize              = 32
	nonceSize            = 12
)

// MasterKey identifies a 256-bit AES wrapping key and its monotonic numeric ID.
type MasterKey struct {
	ID  uint32
	Key [keySize]byte
}

// Zero overwrites the key material in memory.
func (m *MasterKey) Zero() {
	ZeroBytes(m.Key[:])
}

// ZeroBytes overwrites b with zeros.
func ZeroBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

// Equal performs constant-time comparison of two secret byte slices.
func Equal(a, b []byte) bool {
	return subtle.ConstantTimeCompare(a, b) == 1
}

// KeyRing manages the active MasterKey and previous MasterKeys retained for decryption during rotation.
type KeyRing struct {
	mu     sync.RWMutex
	active uint32
	keys   map[uint32]MasterKey
}

// NewKeyRing constructs a KeyRing with active as the encryption key and optional previous keys for decryption.
func NewKeyRing(active MasterKey, previous ...MasterKey) (*KeyRing, error) {
	if active.ID == 0 {
		return nil, errs.New(errs.KindValidation, "invalid_key_id", "active master key id must be > 0")
	}
	keys := make(map[uint32]MasterKey, 1+len(previous))
	keys[active.ID] = active
	for _, k := range previous {
		if k.ID == 0 {
			return nil, errs.New(errs.KindValidation, "invalid_key_id", "master key id must be > 0")
		}
		if _, dup := keys[k.ID]; dup && k.ID != active.ID {
			return nil, errs.New(errs.KindConflict, "duplicate_key_id", fmt.Sprintf("duplicate key id %d", k.ID))
		}
		if _, exists := keys[k.ID]; !exists {
			keys[k.ID] = k
		}
	}
	return &KeyRing{active: active.ID, keys: keys}, nil
}

// Active returns a copy of the current active MasterKey.
func (r *KeyRing) Active() MasterKey {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.keys[r.active]
}

// Get returns a copy of the MasterKey for id, if present.
func (r *KeyRing) Get(id uint32) (MasterKey, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	k, ok := r.keys[id]
	return k, ok
}

// SetActive adds newActive to the ring (preserving old keys) and sets it as the active wrapping key.
func (r *KeyRing) SetActive(newActive MasterKey) error {
	if newActive.ID == 0 {
		return errs.New(errs.KindValidation, "invalid_key_id", "master key id must be > 0")
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.keys[newActive.ID] = newActive
	r.active = newActive.ID
	return nil
}

// Zero wipes all key material held in the ring.
func (r *KeyRing) Zero() {
	r.mu.Lock()
	defer r.mu.Unlock()
	for id, k := range r.keys {
		k.Zero()
		delete(r.keys, id)
	}
	r.active = 0
}

// Envelope holds a DEK wrapped by MasterKey KeyID and the DEK-encrypted secret ciphertext.
type Envelope struct {
	KeyID      uint32
	WrappedDEK []byte
	Ciphertext []byte
}

// Encrypt seals plaintext under a fresh random 256-bit DEK wrapped by active.
func Encrypt(name string, plaintext []byte, active MasterKey, src rnd.Source) (Envelope, error) {
	if err := ValidateName(name); err != nil {
		return Envelope{}, err
	}
	if active.ID == 0 {
		return Envelope{}, errs.New(errs.KindInternal, "missing_master_key", "active master key id is 0")
	}
	if src == nil {
		src = rnd.Crypto()
	}

	dek, err := src.Bytes(keySize)
	if err != nil {
		return Envelope{}, errs.Wrap(errs.KindInternal, "secret_rng_failed", "generate data encryption key", err)
	}
	defer ZeroBytes(dek)

	wrappedDEK, err := sealGCM(active.Key[:], dek, dekAAD(active.ID, name), src)
	if err != nil {
		return Envelope{}, errs.Wrap(errs.KindInternal, "secret_wrap_failed", "wrap data encryption key", err)
	}

	ciphertext, err := sealGCM(dek, plaintext, valueAAD(name), src)
	if err != nil {
		return Envelope{}, errs.Wrap(errs.KindInternal, "secret_encrypt_failed", "encrypt secret value", err)
	}

	return Envelope{
		KeyID:      active.ID,
		WrappedDEK: wrappedDEK,
		Ciphertext: ciphertext,
	}, nil
}

// Decrypt unwraps the DEK using ring and decrypts env.Ciphertext.
func Decrypt(name string, env Envelope, ring *KeyRing) ([]byte, error) {
	if err := ValidateName(name); err != nil {
		return nil, err
	}
	if ring == nil {
		return nil, errs.New(errs.KindInternal, "missing_keyring", "keyring must not be nil")
	}
	mk, ok := ring.Get(env.KeyID)
	if !ok {
		return nil, errs.New(errs.KindInternal, "unknown_key_id", fmt.Sprintf("master key id %d not found in keyring", env.KeyID))
	}
	defer mk.Zero()

	dek, err := openGCM(mk.Key[:], env.WrappedDEK, dekAAD(env.KeyID, name))
	if err != nil {
		return nil, errs.Wrap(errs.KindInternal, "secret_unwrap_failed", "decrypt wrapped data key", err)
	}
	defer ZeroBytes(dek)
	if len(dek) != keySize {
		return nil, errs.New(errs.KindInternal, "invalid_dek_size", "unwrapped DEK has unexpected length")
	}

	plain, err := openGCM(dek, env.Ciphertext, valueAAD(name))
	if err != nil {
		return nil, errs.Wrap(errs.KindInternal, "secret_decrypt_failed", "decrypt secret value", err)
	}
	return plain, nil
}

// Rewrap unwraps env's DEK using ring and re-wraps it under target without decrypting the payload.
func Rewrap(name string, env Envelope, ring *KeyRing, target MasterKey, src rnd.Source) (Envelope, error) {
	if err := ValidateName(name); err != nil {
		return Envelope{}, err
	}
	if ring == nil {
		return Envelope{}, errs.New(errs.KindInternal, "missing_keyring", "keyring must not be nil")
	}
	if target.ID == 0 {
		return Envelope{}, errs.New(errs.KindValidation, "invalid_key_id", "target master key id must be > 0")
	}
	if src == nil {
		src = rnd.Crypto()
	}

	oldMK, ok := ring.Get(env.KeyID)
	if !ok {
		return Envelope{}, errs.New(errs.KindInternal, "unknown_key_id", fmt.Sprintf("master key id %d not found in keyring", env.KeyID))
	}
	defer oldMK.Zero()

	dek, err := openGCM(oldMK.Key[:], env.WrappedDEK, dekAAD(env.KeyID, name))
	if err != nil {
		return Envelope{}, errs.Wrap(errs.KindInternal, "secret_unwrap_failed", "decrypt wrapped data key", err)
	}
	defer ZeroBytes(dek)

	newWrapped, err := sealGCM(target.Key[:], dek, dekAAD(target.ID, name), src)
	if err != nil {
		return Envelope{}, errs.Wrap(errs.KindInternal, "secret_wrap_failed", "rewrap data encryption key", err)
	}

	cpCipher := make([]byte, len(env.Ciphertext))
	copy(cpCipher, env.Ciphertext)
	return Envelope{
		KeyID:      target.ID,
		WrappedDEK: newWrapped,
		Ciphertext: cpCipher,
	}, nil
}

func sealGCM(key, plaintext, aad []byte, src rnd.Source) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce, err := src.Bytes(nonceSize)
	if err != nil {
		return nil, err
	}
	out := make([]byte, 1+nonceSize, 1+nonceSize+len(plaintext)+aead.Overhead())
	out[0] = envelopeVersion
	copy(out[1:], nonce)
	return aead.Seal(out, nonce, plaintext, aad), nil
}

func openGCM(key, payload, aad []byte) ([]byte, error) {
	if len(payload) < 1+nonceSize+16 {
		return nil, fmt.Errorf("ciphertext too short")
	}
	if payload[0] != envelopeVersion {
		return nil, fmt.Errorf("unsupported envelope version %d", payload[0])
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := payload[1 : 1+nonceSize]
	ct := payload[1+nonceSize:]
	return aead.Open(nil, nonce, ct, aad)
}

func dekAAD(keyID uint32, name string) []byte {
	aad := make([]byte, 4+len("dek:")+len(name))
	copy(aad, "dek:")
	binary.LittleEndian.PutUint32(aad[4:], keyID)
	copy(aad[8:], name)
	return aad
}

func valueAAD(name string) []byte {
	return []byte("val:" + name)
}
