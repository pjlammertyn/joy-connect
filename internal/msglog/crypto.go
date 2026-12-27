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
	encEnvelopeVersionV1 byte = 0x01
	encEnvelopeVersionV2 byte = 0x02
	encNonceLen               = 12
	maxPayloadBytes           = 64 << 20 // 64 MiB decompression bound

	payloadHKDFDomain  = "joy-connect/msglog/payload/v2"
	metaHMACHKDFDomain = "joy-connect/msglog/meta-hmac/v2"
)

func buildPayloadAADv1(flowID, fileID, col string, msgID int64, nodeID string) []byte {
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

func buildPayloadAADv2(flowID, fileID, col string, msgID int64, nodeID string) []byte {
	mid := fmt.Sprintf("%d", msgID)
	var b bytes.Buffer
	for _, part := range []string{flowID, fileID, col, mid, nodeID} {
		fmt.Fprintf(&b, "%d:%s|", len(part), part)
	}
	return b.Bytes()
}

// EncryptPayload compresses plaintext and seals it with AES-256-GCM bound to row/column AAD
// using a domain-separated HKDF subkey (v2 envelope format).
func EncryptPayload(kr *secrets.KeyRing, flowID, fileID, col string, msgID int64, nodeID string, plaintext []byte) ([]byte, uint32, error) {
	if kr == nil {
		return nil, 0, ErrKeyUnavailable
	}
	active := kr.Active()
	if active.ID == 0 {
		return nil, 0, ErrKeyUnavailable
	}
	defer active.Zero()

	sub, err := secrets.DeriveSubkey(active, payloadHKDFDomain)
	if err != nil {
		return nil, 0, err
	}
	defer secrets.ZeroBytes(sub[:])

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

	blk, err := aes.NewCipher(sub[:])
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
	aad := buildPayloadAADv2(flowID, fileID, col, msgID, nodeID)
	sealed := gcm.Seal(nil, nonce, comp.Bytes(), aad)

	out := make([]byte, 1+4+encNonceLen+len(sealed))
	out[0] = encEnvelopeVersionV2
	binary.LittleEndian.PutUint32(out[1:5], active.ID)
	copy(out[5:5+encNonceLen], nonce)
	copy(out[5+encNonceLen:], sealed)
	return out, active.ID, nil
}

// DecryptPayload unseals and inflates a payload encrypted by EncryptPayload (supports v1 legacy and v2).
func DecryptPayload(kr *secrets.KeyRing, flowID, fileID, col string, msgID int64, nodeID string, blob []byte) ([]byte, error) {
	if kr == nil {
		return nil, ErrKeyUnavailable
	}
	if len(blob) < 1+4+encNonceLen+16 {
		return nil, errs.New(errs.KindValidation, "invalid_encrypted_payload", "corrupt encrypted payload envelope")
	}
	ver := blob[0]
	if ver != encEnvelopeVersionV1 && ver != encEnvelopeVersionV2 {
		return nil, errs.New(errs.KindValidation, "invalid_encrypted_payload", "corrupt encrypted payload envelope")
	}
	keyID := binary.LittleEndian.Uint32(blob[1:5])
	mk, ok := kr.Get(keyID)
	if !ok {
		return nil, fmt.Errorf("%w: key_id=%d", ErrKeyUnavailable, keyID)
	}
	defer mk.Zero()

	var keyBytes [32]byte
	var aad []byte
	if ver == encEnvelopeVersionV2 {
		sub, err := secrets.DeriveSubkey(mk, payloadHKDFDomain)
		if err != nil {
			return nil, err
		}
		keyBytes = sub
		aad = buildPayloadAADv2(flowID, fileID, col, msgID, nodeID)
	} else {
		keyBytes = mk.Key
		aad = buildPayloadAADv1(flowID, fileID, col, msgID, nodeID)
	}
	defer secrets.ZeroBytes(keyBytes[:])

	blk, err := aes.NewCipher(keyBytes[:])
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(blk)
	if err != nil {
		return nil, err
	}
	nonce := blob[5 : 5+encNonceLen]
	ct := blob[5+encNonceLen:]
	comp, err := gcm.Open(nil, nonce, ct, aad)
	if err != nil {
		return nil, errors.Join(ErrKeyUnavailable, err)
	}
	zr := flate.NewReader(bytes.NewReader(comp))
	defer zr.Close()
	out, err := io.ReadAll(io.LimitReader(zr, maxPayloadBytes+1))
	if err != nil {
		return nil, err
	}
	if len(out) > maxPayloadBytes {
		return nil, errs.New(errs.KindValidation, "payload_too_large", fmt.Sprintf("decompressed payload exceeds %d bytes", maxPayloadBytes))
	}
	return out, nil
}

// HMACMetadata produces a deterministic equality-only HMAC token for sensitive metadata fields
// using a domain-separated HKDF subkey (v2 format).
func HMACMetadata(kr *secrets.KeyRing, flowID, field string, norm []byte) (string, uint32, error) {
	if kr == nil {
		return "", 0, ErrKeyUnavailable
	}
	active := kr.Active()
	if active.ID == 0 {
		return "", 0, ErrKeyUnavailable
	}
	defer active.Zero()

	sub, err := secrets.DeriveSubkey(active, metaHMACHKDFDomain)
	if err != nil {
		return "", 0, err
	}
	defer secrets.ZeroBytes(sub[:])

	mac := hmac.New(sha256.New, sub[:])
	mac.Write([]byte(flowID))
	mac.Write([]byte{0})
	mac.Write([]byte(field))
	mac.Write([]byte{0})
	mac.Write(norm)
	sum := mac.Sum(nil)

	buf := make([]byte, 1+4+len(sum))
	buf[0] = encEnvelopeVersionV2
	binary.LittleEndian.PutUint32(buf[1:5], active.ID)
	copy(buf[5:], sum)
	return hex.EncodeToString(buf), active.ID, nil
}
