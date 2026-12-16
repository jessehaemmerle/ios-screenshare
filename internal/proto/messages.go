// Package proto defines the ScreenBridge wire format shared by the iOS
// sender and the viewer. See docs/PROTOCOL.md. Every parser here treats its
// input as hostile: lengths are checked before use and limits are enforced.
package proto

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
)

// Outer envelope kinds (first byte of every relay binary message).
const (
	KindSessionHS1 byte = 0x01
	KindSessionHS2 byte = 0x02
	KindPairHS1    byte = 0x11
	KindPairHS2    byte = 0x12
	KindTransport  byte = 0x20
)

// Noise modes bound into the prologue.
const (
	ModeSession byte = 0x01
	ModePairing byte = 0x02
)

const (
	// MaxNoiseMessage is the Noise protocol's hard message limit.
	MaxNoiseMessage = 65535
	// MaxChunkPlaintext is the largest plaintext per transport message
	// (Noise limit minus the 16-byte AEAD tag).
	MaxChunkPlaintext = MaxNoiseMessage - 16
	// MaxChunkPayload is the record bytes per chunk (minus the flag byte).
	MaxChunkPayload = MaxChunkPlaintext - 1
	// MaxRecord bounds a reassembled record (a keyframe is typically < 1 MiB).
	MaxRecord = 8 << 20
	// MaxControl bounds a control record's JSON body.
	MaxControl = 16 << 10
)

// RecordType is the first byte of a reassembled record.
type RecordType byte

const (
	RecVideoConfig RecordType = 0x01
	RecVideoFrame  RecordType = 0x02
	RecControl     RecordType = 0x03
)

// CodecH264 identifies H.264 with an avcC decoder configuration record.
const CodecH264 uint8 = 1

var (
	errShort    = errors.New("proto: record too short")
	errType     = errors.New("proto: unexpected record type")
	errReserved = errors.New("proto: reserved bits set")
)

// VideoConfig carries the decoder configuration (avcC) for the stream.
type VideoConfig struct {
	Codec  uint8
	Width  uint16
	Height uint16
	AVCC   []byte
}

// Marshal encodes: type | codec | width u16 | height u16 | avcC.
func (c VideoConfig) Marshal() []byte {
	b := make([]byte, 6, 6+len(c.AVCC))
	b[0] = byte(RecVideoConfig)
	b[1] = c.Codec
	binary.BigEndian.PutUint16(b[2:], c.Width)
	binary.BigEndian.PutUint16(b[4:], c.Height)
	return append(b, c.AVCC...)
}

// ParseVideoConfig decodes a VideoConfig record.
func ParseVideoConfig(b []byte) (VideoConfig, error) {
	var c VideoConfig
	if len(b) < 7 {
		return c, errShort
	}
	if RecordType(b[0]) != RecVideoConfig {
		return c, errType
	}
	c.Codec = b[1]
	c.Width = binary.BigEndian.Uint16(b[2:])
	c.Height = binary.BigEndian.Uint16(b[4:])
	if c.Codec != CodecH264 {
		return c, fmt.Errorf("proto: unsupported codec %d", c.Codec)
	}
	if c.Width == 0 || c.Height == 0 {
		return c, errors.New("proto: zero video size")
	}
	c.AVCC = b[6:]
	return c, nil
}

// VideoFrame is one encoded access unit in AVCC (length-prefixed) format.
type VideoFrame struct {
	Key         bool
	Orientation uint8 // CGImagePropertyOrientation, 1...8
	TimestampUS uint64
	Data        []byte
}

const frameHeader = 11

// Marshal encodes: type | flags | orientation | timestamp u64 | data.
func (f VideoFrame) Marshal() []byte {
	b := make([]byte, frameHeader, frameHeader+len(f.Data))
	b[0] = byte(RecVideoFrame)
	if f.Key {
		b[1] = 1
	}
	b[2] = f.Orientation
	binary.BigEndian.PutUint64(b[3:], f.TimestampUS)
	return append(b, f.Data...)
}

// ParseVideoFrame decodes a VideoFrame record.
func ParseVideoFrame(b []byte) (VideoFrame, error) {
	var f VideoFrame
	if len(b) < frameHeader+1 {
		return f, errShort
	}
	if RecordType(b[0]) != RecVideoFrame {
		return f, errType
	}
	if b[1]&^1 != 0 {
		return f, errReserved
	}
	f.Key = b[1]&1 == 1
	f.Orientation = b[2]
	if f.Orientation < 1 || f.Orientation > 8 {
		return f, fmt.Errorf("proto: bad orientation %d", f.Orientation)
	}
	f.TimestampUS = binary.BigEndian.Uint64(b[3:])
	f.Data = b[frameHeader:]
	return f, nil
}

// Control is a small JSON command or status message.
//
//	viewer → phone: keyframe, quality{maxDim,fps,kbps}, ping{id}
//	phone → viewer: pong{id}, info{name,model,os}, bye{reason}
type Control struct {
	T      string `json:"t"`
	ID     uint64 `json:"id,omitempty"`
	MaxDim int    `json:"maxDim,omitempty"`
	FPS    int    `json:"fps,omitempty"`
	Kbps   int    `json:"kbps,omitempty"`
	Name   string `json:"name,omitempty"`
	Model  string `json:"model,omitempty"`
	OS     string `json:"os,omitempty"`
	Reason string `json:"reason,omitempty"`
}

// MarshalControl encodes a control record.
func MarshalControl(c Control) ([]byte, error) {
	j, err := json.Marshal(c)
	if err != nil {
		return nil, err
	}
	if len(j) > MaxControl {
		return nil, errors.New("proto: control too large")
	}
	return append([]byte{byte(RecControl)}, j...), nil
}

// ParseControl decodes a control record.
func ParseControl(b []byte) (Control, error) {
	var c Control
	if len(b) < 2 {
		return c, errShort
	}
	if RecordType(b[0]) != RecControl {
		return c, errType
	}
	if len(b)-1 > MaxControl {
		return c, errors.New("proto: control too large")
	}
	if err := json.Unmarshal(b[1:], &c); err != nil {
		return c, fmt.Errorf("proto: bad control: %w", err)
	}
	if c.T == "" {
		return c, errors.New("proto: control without type")
	}
	return c, nil
}
