// SPDX-License-Identifier: MPL-2.0

package msglog

import (
	"bytes"
	"compress/flate"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"

	"github.com/pjlammertyn/joy-connect/internal/errs"
	"github.com/pjlammertyn/joy-connect/internal/rnd"
	"github.com/pjlammertyn/joy-connect/internal/secrets"
)

// ErrKeyUnavailable indicates the required master key ID for decryption is not loaded in KeyRing.
var ErrKeyUnavailable = errs.New(errs.KindForbidden, "key_unavailable", "encryption key id unavailable")

const (
	encEnvelopeVersion byte = 0x01
	encNonceLen             = 12
)

func buildPayloadAAD(flowID, fileID, col string, msgID int64, nodeID string) []byte {
	var b bytes.Buffer
	b.WriteString(flowID)
	b.WriteByte('|')
	b.WriteString(fileID)
	b.WriteByte('|')
	b.WriteString(col)
	b.WriteByte('|')
	b.WriteString(fmt.Sprintf("%d", msgID))
	b.WriteByte('|')
	b.WriteString(nodeID)
	return b.Bytes()
}

// EncryptPayload compresses plaintext and seals it with AES-256-GCM bound to row/column AAD.
func EncryptPayload(kr *secrets.KeyRing, flowID, fileID, col string, msgID int64, nodeID string, plaintext []byte) ([]byte, uint32, error) {
	if kr == nil {
		return nil, 0, ErrKeyUnavailable
	}
	active := kr.Active()
	var comp bytes.Buffer
	zw, err := flate.NewWriter(&comp, flate.DefaultCompression)
	if err != nil {
		return nil, 0, err
	}
	if _, err := zw.Write(plaintext); err != nil {
		_ = zw.Close()
		return nil, 0, err
	}
	if err := zw.Close(); err != nil {
		return nil, 0, err
	}

	blk, err := aes.NewCipher(active.Key[:])
	if err != nil {
		return nil, 0, err
	}
	gcm, err := cipher.NewGCM(blk)
	if err != nil {
		return nil, 0, err
	}
	nonce, err := rnd.Crypto().Bytes(encNonceLen)
	if err != nil {
		return nil, 0, err
	}
	aad := buildPayloadAAD(flowID, fileID, col, msgID, nodeID)
	sealed := gcm.Seal(nil, nonce, comp.Bytes(), aad)

	out := make([]byte, 1+4+encNonceLen+len(sealed))
	out[0] = encEnvelopeVersion
	binary.LittleEndian.PutUint32(out[1:5], active.ID)
	copy(out[5:5+encNonceLen], nonce)
	copy(out[5+encNonceLen:], sealed)
	return out, active.ID, nil
}

// DecryptPayload unseals and inflates a payload encrypted by EncryptPayload.
func DecryptPayload(kr *secrets.KeyRing, flowID, fileID, col string, msgID int64, nodeID string, blob []byte) ([]byte, error) {
	if kr == nil {
		return nil, ErrKeyUnavailable
	}
	if len(blob) < 1+4+encNonceLen+16 || blob[0] != encEnvelopeVersion {
		return nil, errs.New(errs.KindValidation, "invalid_encrypted_payload", "corrupt encrypted payload envelope")
	}
	keyID := binary.LittleEndian.Uint32(blob[1:5])
	mk, ok := kr.Get(keyID)
	if !ok {
		return nil, fmt.Errorf("%w: key_id=%d", ErrKeyUnavailable, keyID)
	}
	blk, err := aes.NewCipher(mk.Key[:])
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(blk)
	if err != nil {
		return nil, err
	}
	nonce := blob[5 : 5+encNonceLen]
	ct := blob[5+encNonceLen:]
	aad := buildPayloadAAD(flowID, fileID, col, msgID, nodeID)
	comp, err := gcm.Open(nil, nonce, ct, aad)
	if err != nil {
		return nil, errors.Join(ErrKeyUnavailable, err)
	}
	zr := flate.NewReader(bytes.NewReader(comp))
	defer zr.Close()
	return io.ReadAll(zr)
}

// HMACMetadata produces a deterministic equality-only HMAC token for sensitive metadata fields.
func HMACMetadata(kr *secrets.KeyRing, flowID, field string, norm []byte) (string, uint32, error) {
	if kr == nil {
		return "", 0, ErrKeyUnavailable
	}
	active := kr.Active()
	mac := hmac.New(sha256.New, active.Key[:])
	mac.Write([]byte(flowID))
	mac.Write([]byte{0})
	mac.Write([]byte(field))
	mac.Write([]byte{0})
	mac.Write(norm)
	sum := mac.Sum(nil)

	buf := make([]byte, 1+4+len(sum))
	buf[0] = encEnvelopeVersion
	binary.LittleEndian.PutUint32(buf[1:5], active.ID)
	copy(buf[5:], sum)
	return hex.EncodeToString(buf), active.ID, nil
}
