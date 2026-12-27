// SPDX-License-Identifier: MPL-2.0

package vfs

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"testing"
)

func buildNetBIOSFrame(payload []byte) []byte {
	out := make([]byte, 4+len(payload))
	out[1] = byte(len(payload) >> 16) // #nosec G115 -- test frame fits in 24-bit NetBIOS length
	out[2] = byte(len(payload) >> 8)  // #nosec G115 -- test frame fits in 24-bit NetBIOS length
	out[3] = byte(len(payload))       // #nosec G115 -- test frame fits in 24-bit NetBIOS length
	copy(out[4:], payload)
	return out
}

func buildSMB2Response(cmd uint16, status, flags uint32, body []byte) []byte {
	pkt := make([]byte, 64+len(body))
	copy(pkt[0:4], []byte{0xFE, 'S', 'M', 'B'})
	binary.LittleEndian.PutUint32(pkt[8:12], status)
	binary.LittleEndian.PutUint16(pkt[12:14], cmd)
	binary.LittleEndian.PutUint32(pkt[16:20], flags)
	copy(pkt[64:], body)
	return buildNetBIOSFrame(pkt)
}

func buildSMB3TransformFrame(payload []byte) []byte {
	pkt := make([]byte, 52+len(payload))
	copy(pkt[0:4], []byte{0xFD, 'S', 'M', 'B'})
	copy(pkt[52:], payload)
	return buildNetBIOSFrame(pkt)
}

func TestSMBEncryptConnSessionAndShareEnforcement(t *testing.T) {
	// 1. ValidateSMBConfig matrix for RequireEncryption.
	for _, tc := range []struct {
		dialect string
		wantErr error
	}{
		{"", nil},
		{"3.0", nil},
		{"3.0.2", nil},
		{"3.1.1", nil},
		{"2.1", ErrProtocol},
	} {
		if _, _, err := ValidateSMBConfig(Config{
			Host:              "srv",
			Share:             "share",
			Username:          "user",
			MinDialect:        tc.dialect,
			RequireEncryption: true,
		}); tc.wantErr == nil && err != nil {
			t.Fatalf("dialect %q: unexpected err = %v", tc.dialect, err)
		} else if tc.wantErr != nil && !errors.Is(err, tc.wantErr) {
			t.Fatalf("dialect %q: err = %v, want %v", tc.dialect, err, tc.wantErr)
		}
	}

	// 2. Session-level encryption handshake + enforced encrypted R/W (chunked 1-byte reads/writes) + plaintext rejection.
	clientRaw, serverRaw := net.Pipe()
	enc := newSMBEncryptConn(clientRaw)
	defer func() { _ = enc.Close(); _ = serverRaw.Close() }()

	if enc.IsEncrypted() || enc.SessionEncrypted() {
		t.Fatal("fresh smbEncryptConn must not report encrypted")
	}

	// Handshake frame: SESSION_SETUP response with SessionFlags=0x0004 (ENCRYPT_DATA).
	sessBody := make([]byte, 8)
	binary.LittleEndian.PutUint16(sessBody[2:4], smb2SessionFlagEncryptData)
	sessFrame := buildSMB2Response(smb2CmdSessionSetup, 0, smb2FlagResponse, sessBody)
	handshakeReq := buildSMB2Response(smb2CmdSessionSetup, 0, 0, []byte{1, 2})
	go func() {
		buf := make([]byte, len(handshakeReq))
		_, _ = io.ReadFull(serverRaw, buf) // passive handshake write
		for _, b := range sessFrame {
			_, _ = serverRaw.Write([]byte{b})
		}
	}()
	// Write a passive handshake frame before enforcing.
	if _, err := enc.Write(handshakeReq[:5]); err != nil {
		t.Fatalf("passive partial write: %v", err)
	}
	if _, err := enc.Write(handshakeReq[5:]); err != nil {
		t.Fatalf("passive remainder write: %v", err)
	}
	got := make([]byte, len(sessFrame))
	if _, err := io.ReadFull(enc, got); err != nil {
		t.Fatalf("read session setup resp: %v", err)
	}
	if !enc.IsEncrypted() || !enc.SessionEncrypted() {
		t.Fatal("expected IsEncrypted and SessionEncrypted after SESSION_SETUP flag 0x0004")
	}

	enc.EnforceEncryption()

	// Encrypted SMB3 transform write in 1-byte chunks succeeds and matches on server side.
	encOut := buildSMB3TransformFrame([]byte("secret-payload"))
	errCh := make(chan error, 1)
	go func() {
		srvGot := make([]byte, len(encOut))
		_, err := io.ReadFull(serverRaw, srvGot)
		if err == nil && !bytes.Equal(srvGot, encOut) {
			err = errors.New("server received mismatched encrypted frame")
		}
		errCh <- err
	}()
	for _, b := range encOut {
		if _, err := enc.Write([]byte{b}); err != nil {
			t.Fatalf("enforced encrypted 1-byte write: %v", err)
		}
	}
	if err := <-errCh; err != nil {
		t.Fatalf("server encrypted read: %v", err)
	}

	// Encrypted SMB3 transform inbound frame passes.
	encIn := buildSMB3TransformFrame([]byte("reply"))
	go func() { _, _ = serverRaw.Write(encIn) }()
	gotIn := make([]byte, len(encIn))
	if _, err := io.ReadFull(enc, gotIn); err != nil {
		t.Fatalf("enforced encrypted read: %v", err)
	}

	// Plaintext outbound frame MUST fail closed without emitting bytes.
	plainOut := buildSMB2Response(smb2CmdTreeConnect, 0, 0, []byte("plain"))
	if _, err := enc.Write(plainOut); !errors.Is(err, ErrProtocol) {
		t.Fatalf("plaintext enforced write err = %v, want ErrProtocol", err)
	}

	// 3. Plaintext inbound frame under enforcement MUST fail closed.
	c2, s2 := net.Pipe()
	enc2 := newSMBEncryptConn(c2)
	defer func() { _ = enc2.Close(); _ = s2.Close() }()
	enc2.EnforceEncryption()
	plainIn := buildSMB2Response(smb2CmdTreeConnect, 0, smb2FlagResponse, make([]byte, 8))
	go func() { _, _ = s2.Write(plainIn) }()
	if _, err := io.ReadFull(enc2, make([]byte, len(plainIn))); !errors.Is(err, ErrProtocol) {
		t.Fatalf("plaintext enforced read err = %v, want ErrProtocol", err)
	}

	// 4. Share-level encryption handshake (TREE_CONNECT ShareFlags=0x0800) + AllowTeardown().
	c3, s3 := net.Pipe()
	enc3 := newSMBEncryptConn(c3)
	defer func() { _ = enc3.Close(); _ = s3.Close() }()
	tcBody := make([]byte, 16)
	binary.LittleEndian.PutUint32(tcBody[4:8], smb2ShareFlagEncryptData)
	tcFrame := buildSMB2Response(smb2CmdTreeConnect, 0, smb2FlagResponse, tcBody)
	go func() { _, _ = s3.Write(tcFrame) }()
	if _, err := io.ReadFull(enc3, make([]byte, len(tcFrame))); err != nil {
		t.Fatalf("read tree connect resp: %v", err)
	}
	if !enc3.IsEncrypted() || enc3.SessionEncrypted() {
		t.Fatalf("expected share-only encryption, got IsEncrypted=%v SessionEncrypted=%v", enc3.IsEncrypted(), enc3.SessionEncrypted())
	}
	enc3.EnforceEncryption()
	enc3.AllowTeardown()
	go func() { _, _ = io.Copy(io.Discard, s3) }()
	if _, err := enc3.Write(plainOut); err != nil {
		t.Fatalf("AllowTeardown should permit post-umount logoff write, got %v", err)
	}

	// 5. Unencrypted handshake must report IsEncrypted() == false.
	c4, s4 := net.Pipe()
	enc4 := newSMBEncryptConn(c4)
	defer func() { _ = enc4.Close(); _ = s4.Close() }()
	unencFrame := buildSMB2Response(smb2CmdTreeConnect, 0, smb2FlagResponse, make([]byte, 16))
	go func() { _, _ = s4.Write(unencFrame) }()
	if _, err := io.ReadFull(enc4, make([]byte, len(unencFrame))); err != nil {
		t.Fatalf("read unenc tree connect resp: %v", err)
	}
	if enc4.IsEncrypted() {
		t.Fatal("unencrypted TREE_CONNECT must not report IsEncrypted")
	}

	// 6. Truncated outbound frame under enforcement fails closed with ErrProtocol.
	c5, s5 := net.Pipe()
	enc5 := newSMBEncryptConn(c5)
	defer func() { _ = enc5.Close(); _ = s5.Close() }()
	enc5.EnforceEncryption()
	if _, err := enc5.Write(buildNetBIOSFrame([]byte{0xFE, 'S'})); !errors.Is(err, ErrProtocol) {
		t.Fatalf("truncated enforced write err = %v, want ErrProtocol", err)
	}
}
