// SPDX-License-Identifier: MPL-2.0

// Package mllp implements Minimal Lower Layer Protocol (MLLP) framing,
// TLS/mTLS/pinning transport with hot-reloading, a concurrent listener, and
// a strictly sequential sender conforming to docs/spec/mllp.md.
package mllp

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"time"
)

// Default MLLP protocol constants (docs/spec/mllp.md §2, §3.1, §4.5).
const (
	DefaultStartByte = byte(0x0B) // <VT>
	DefaultEnd1Byte  = byte(0x1C) // <FS>
	DefaultEnd2Byte  = byte(0x0D) // <CR>

	DefaultMaxFrameSize      = 16 << 20 // 16 MiB
	DefaultMaxGarbageBytes   = 4 << 10  // 4 KiB inter-frame garbage cap
	DefaultReadBufSize       = 64 << 10 // 64 KiB
	DefaultConsecutiveErrors = 5
)

// UnexpectedStartPolicy controls behavior when Start byte appears mid-frame.
type UnexpectedStartPolicy int

const (
	UnexpectedStartResync UnexpectedStartPolicy = iota
	UnexpectedStartError
)

// Framing configures wire delimiter bytes and framing tolerance.
type Framing struct {
	Start             byte
	End1              byte
	End2              byte
	LenientEnd        bool
	OnUnexpectedStart UnexpectedStartPolicy
}

// DefaultFraming returns standard HL7 MLLP framing (`0x0B ... 0x1C 0x0D`).
func DefaultFraming() Framing {
	return Framing{
		Start:             DefaultStartByte,
		End1:              DefaultEnd1Byte,
		End2:              DefaultEnd2Byte,
		LenientEnd:        true,
		OnUnexpectedStart: UnexpectedStartResync,
	}
}

func (f Framing) withDefaults() Framing {
	if f.Start == 0 && f.End1 == 0 && f.End2 == 0 {
		return DefaultFraming()
	}
	if f.Start == 0 {
		f.Start = DefaultStartByte
	}
	if f.End1 == 0 {
		f.End1 = DefaultEnd1Byte
	}
	if f.End2 == 0 {
		f.End2 = DefaultEnd2Byte
	}
	return f
}

// Typed errors returned by MLLP framing and transport operations.
var (
	ErrFrameTooLarge            = errors.New("mllp: frame exceeds max_message_size")
	ErrIncompleteFrame          = errors.New("mllp: unexpected EOF inside frame")
	ErrProtocol                 = errors.New("mllp: framing protocol violation")
	ErrIdleTimeout              = errors.New("mllp: idle timeout")
	ErrReceiveTimeout           = errors.New("mllp: receive timeout")
	ErrWriteTimeout             = errors.New("mllp: write timeout")
	ErrPayloadContainsFrameByte = errors.New("mllp: payload contains MLLP framing byte")
)

// FrameEventKind classifies non-fatal framing recovery events.
type FrameEventKind uint8

const (
	FrameEventGarbage FrameEventKind = iota + 1
	FrameEventResync
	FrameEventLenientEnd
)

// FrameEvent describes a non-fatal framing anomaly emitted during FrameReader.Next.
type FrameEvent struct {
	Kind      FrameEventKind
	Bytes     int
	SampleHex string // at most 16 bytes hex-encoded when garbage is observed
}

// ReaderOptions configures FrameReader limits, timeouts, and event callbacks.
type ReaderOptions struct {
	Framing        Framing
	MaxFrameSize   int
	IdleTimeout    time.Duration
	ReceiveTimeout time.Duration
	OnEvent        func(FrameEvent)
}

type readerState uint8

const (
	stateIdle readerState = iota
	stateInFrame
	stateAfterEnd1
)

// FrameReader reads discrete MLLP frames from a Conn / io.Reader without dropping
// partially buffered bytes between frames and without unbounded allocation.
type FrameReader struct {
	r    io.Reader
	conn net.Conn // optional for deadlines

	framing        Framing
	maxFrameSize   int
	idleTimeout    time.Duration
	receiveTimeout time.Duration
	onEvent        func(FrameEvent)

	buf     []byte // circular or compacted read buffer
	off     int
	n       int
	state   readerState
	payload []byte

	pendingFrame  []byte
	hasPending    bool
	pendingStart  bool
	garbageBytes  int
	garbageSample []byte
	frameDeadline time.Time
}

// NewFrameReader constructs a FrameReader over r (if r implements net.Conn, deadlines are applied).
func NewFrameReader(r io.Reader, opts ReaderOptions) *FrameReader {
	f := opts.Framing.withDefaults()
	maxSz := opts.MaxFrameSize
	if maxSz <= 0 {
		maxSz = DefaultMaxFrameSize
	}
	var conn net.Conn
	if c, ok := r.(net.Conn); ok {
		conn = c
	}
	return &FrameReader{
		r:              r,
		conn:           conn,
		framing:        f,
		maxFrameSize:   maxSz,
		idleTimeout:    opts.IdleTimeout,
		receiveTimeout: opts.ReceiveTimeout,
		onEvent:        opts.OnEvent,
		buf:            make([]byte, DefaultReadBufSize),
	}
}

func (fr *FrameReader) emit(ev FrameEvent) {
	if fr.onEvent != nil {
		fr.onEvent(ev)
	}
}

func (fr *FrameReader) flushGarbage() {
	if fr.garbageBytes == 0 {
		return
	}
	fr.emit(FrameEvent{
		Kind:      FrameEventGarbage,
		Bytes:     fr.garbageBytes,
		SampleHex: fmt.Sprintf("%x", fr.garbageSample),
	})
	fr.garbageBytes = 0
	fr.garbageSample = nil
}

func (fr *FrameReader) recordGarbage(b byte) {
	// CR/LF between frames is tolerated silently per docs/spec/mllp.md §11.1 vector F5.
	if b == '\r' || b == '\n' {
		return
	}
	fr.garbageBytes++
	if len(fr.garbageSample) < 16 {
		fr.garbageSample = append(fr.garbageSample, b)
	}
}

func (fr *FrameReader) setDeadline() {
	if fr.conn == nil {
		return
	}
	if fr.state == stateIdle {
		if fr.idleTimeout > 0 {
			_ = fr.conn.SetReadDeadline(time.Now().Add(fr.idleTimeout))
		} else {
			_ = fr.conn.SetReadDeadline(time.Time{})
		}
		return
	}
	if fr.receiveTimeout > 0 {
		if fr.frameDeadline.IsZero() {
			fr.frameDeadline = time.Now().Add(fr.receiveTimeout)
		}
		_ = fr.conn.SetReadDeadline(fr.frameDeadline)
	} else {
		_ = fr.conn.SetReadDeadline(time.Time{})
	}
}

func (fr *FrameReader) clearDeadline() {
	if fr.conn != nil && (fr.idleTimeout > 0 || fr.receiveTimeout > 0) {
		_ = fr.conn.SetReadDeadline(time.Time{})
	}
}

// Next reads and returns the next complete MLLP frame payload (freshly allocated copy).
// Between frames returns io.EOF cleanly; inside an incomplete frame returns ErrIncompleteFrame.
func (fr *FrameReader) Next() ([]byte, error) {
	if fr.hasPending {
		out := make([]byte, len(fr.pendingFrame))
		copy(out, fr.pendingFrame)
		fr.pendingFrame = nil
		fr.hasPending = false
		return out, nil
	}

	defer fr.clearDeadline()
	fr.payload = fr.payload[:0]
	fr.frameDeadline = time.Time{}
	if fr.pendingStart {
		fr.state = stateInFrame
		fr.pendingStart = false
		if fr.receiveTimeout > 0 {
			fr.frameDeadline = time.Now().Add(fr.receiveTimeout)
		}
	} else {
		fr.state = stateIdle
	}
	fr.garbageBytes = 0
	fr.garbageSample = nil

	for {
		for fr.off < fr.n {
			b := fr.buf[fr.off]
			fr.off++

			switch fr.state {
			case stateIdle:
				if b == fr.framing.Start {
					fr.flushGarbage()
					fr.state = stateInFrame
					fr.frameDeadline = time.Time{}
					fr.setDeadline()
					continue
				}
				fr.recordGarbage(b)
				if fr.garbageBytes > DefaultMaxGarbageBytes {
					fr.flushGarbage()
					return nil, fmt.Errorf("%w: exceeded %d inter-frame garbage bytes", ErrProtocol, DefaultMaxGarbageBytes)
				}

			case stateInFrame:
				if b == fr.framing.End1 {
					fr.state = stateAfterEnd1
					continue
				}
				if b == fr.framing.Start {
					if fr.framing.OnUnexpectedStart == UnexpectedStartError {
						return nil, fmt.Errorf("%w: unexpected start byte inside frame", ErrProtocol)
					}
					fr.emit(FrameEvent{Kind: FrameEventResync, Bytes: len(fr.payload)})
					fr.payload = fr.payload[:0]
					continue
				}
				if len(fr.payload)+1 > fr.maxFrameSize {
					return nil, fmt.Errorf("%w: exceeded %d bytes", ErrFrameTooLarge, fr.maxFrameSize)
				}
				fr.payload = append(fr.payload, b)

			case stateAfterEnd1:
				if b == fr.framing.End2 {
					out := make([]byte, len(fr.payload))
					copy(out, fr.payload)
					fr.state = stateIdle
					return out, nil
				}
				if fr.framing.LenientEnd {
					fr.emit(FrameEvent{Kind: FrameEventLenientEnd, Bytes: 1})
					if b == fr.framing.Start {
						// Deliver current frame now and begin next frame immediately on next Next() call
						out := make([]byte, len(fr.payload))
						copy(out, fr.payload)
						fr.pendingStart = true
						fr.state = stateIdle
						return out, nil
					}
					// Deliver current frame and start garbage accounting if needed; simple EOF or Wait:
					// Put byte back into buffer to handle on next Next() call
					fr.off--
					out := make([]byte, len(fr.payload))
					copy(out, fr.payload)
					fr.state = stateIdle
					return out, nil
				}
				return nil, fmt.Errorf("%w: expected end2 %#x after end1, got %#x", ErrProtocol, fr.framing.End2, b)
			}
		}

		// Refill buffer
		fr.off = 0
		fr.n = 0
		fr.setDeadline()
		nr, err := fr.r.Read(fr.buf)
		if nr > 0 {
			fr.n = nr
			continue
		}
		if err != nil {
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				if fr.state == stateIdle {
					return nil, ErrIdleTimeout
				}
				return nil, ErrReceiveTimeout
			}
			if errors.Is(err, io.EOF) {
				if fr.state == stateIdle {
					if fr.garbageBytes > 0 {
						fr.flushGarbage()
						return nil, fmt.Errorf("%w: trailing garbage before EOF", ErrProtocol)
					}
					return nil, io.EOF
				}
				if fr.state == stateAfterEnd1 && fr.framing.LenientEnd {
					fr.emit(FrameEvent{Kind: FrameEventLenientEnd, Bytes: 1})
					out := make([]byte, len(fr.payload))
					copy(out, fr.payload)
					fr.state = stateIdle
					return out, nil
				}
				return nil, ErrIncompleteFrame
			}
			return nil, err
		}
	}
}

var writeBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, 0, 4096)
		return &b
	},
}

// WriteFrame writes `<Start><payload><End1><End2>` in a single Write call.
// If payload contains Start or End1, returns ErrPayloadContainsFrameByte and writes nothing.
func WriteFrame(w io.Writer, framing Framing, payload []byte, writeTimeout time.Duration) error {
	f := framing.withDefaults()
	if bytes.IndexByte(payload, f.Start) >= 0 {
		return fmt.Errorf("%w: contains start byte %#x", ErrPayloadContainsFrameByte, f.Start)
	}
	if bytes.IndexByte(payload, f.End1) >= 0 {
		return fmt.Errorf("%w: contains end1 byte %#x", ErrPayloadContainsFrameByte, f.End1)
	}

	bp := writeBufPool.Get().(*[]byte)
	buf := (*bp)[:0]
	needed := len(payload) + 3
	if cap(buf) < needed {
		buf = make([]byte, 0, needed)
	}
	buf = append(buf, f.Start)
	buf = append(buf, payload...)
	buf = append(buf, f.End1, f.End2)
	*bp = buf
	defer func() {
		if cap(buf) <= 256<<10 {
			writeBufPool.Put(bp)
		}
	}()

	if c, ok := w.(net.Conn); ok && writeTimeout > 0 {
		_ = c.SetWriteDeadline(time.Now().Add(writeTimeout))
		defer func() { _ = c.SetWriteDeadline(time.Time{}) }()
	}

	written := 0
	for written < len(buf) {
		n, err := w.Write(buf[written:])
		written += n
		if err != nil {
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				return fmt.Errorf("%w: %v", ErrWriteTimeout, err)
			}
			return err
		}
		if n == 0 {
			return io.ErrShortWrite
		}
	}
	return nil
}
