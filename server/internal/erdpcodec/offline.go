// Package erdpcodec parses a proposed ERDP/1.0 structural envelope offline.
// It does not provide authentication, E2E decryption, authorization, anti-replay,
// or network framing. No production server handler imports this package.
package erdpcodec

import (
	"encoding/binary"
	"errors"
)

const (
	HeaderLen        = 36
	MaxOpaquePayload = 64 * 1024
	MaxRecordBytes   = HeaderLen + MaxOpaquePayload
	MajorVersion     = 1
	MinorVersion     = 0
)

type Kind uint16

const (
	SessionControl Kind = 1
	Input          Kind = 2 // A valid type does NOT grant input authorization.
	Video          Kind = 3
	Cursor         Kind = 4
)

var (
	ErrHeaderLength  = errors.New("HeaderLength")
	ErrMagic         = errors.New("Magic")
	ErrVersion       = errors.New("Version")
	ErrUnknownKind   = errors.New("UnknownKind")
	ErrFlags         = errors.New("Flags")
	ErrSessionTag    = errors.New("SessionTag")
	ErrStreamID      = errors.New("StreamId")
	ErrSequence      = errors.New("Sequence")
	ErrPayloadLength = errors.New("PayloadLength")
	ErrRecordLength  = errors.New("RecordLength")
)

type Header struct {
	Kind       Kind
	SessionTag uint64 // Not an identity or a secret.
	StreamID   uint32
	Sequence   uint64 // Anti-replay must be enforced elsewhere after authentication.
	PayloadLen uint32
}

type Record struct {
	Header        Header
	OpaquePayload []byte // Borrowed slice; content is not verified ciphertext.
}

// ParseHeader accepts exactly 36 bytes; it does not allocate or process payload.
func ParseHeader(data []byte) (Header, error) {
	if len(data) != HeaderLen {
		return Header{}, ErrHeaderLength
	}
	if data[0] != 'E' || data[1] != 'L' || data[2] != 'R' || data[3] != 'M' {
		return Header{}, ErrMagic
	}
	if data[4] != MajorVersion || data[5] != MinorVersion {
		return Header{}, ErrVersion
	}
	kind := Kind(binary.BigEndian.Uint16(data[6:8]))
	if kind < SessionControl || kind > Cursor {
		return Header{}, ErrUnknownKind
	}
	if binary.BigEndian.Uint16(data[8:10]) != 0 {
		return Header{}, ErrFlags
	}
	if binary.BigEndian.Uint16(data[10:12]) != HeaderLen {
		return Header{}, ErrHeaderLength
	}
	tag := binary.BigEndian.Uint64(data[12:20])
	if tag == 0 {
		return Header{}, ErrSessionTag
	}
	stream := binary.BigEndian.Uint32(data[20:24])
	if stream == 0 {
		return Header{}, ErrStreamID
	}
	sequence := binary.BigEndian.Uint64(data[24:32])
	if sequence == 0 {
		return Header{}, ErrSequence
	}
	length := binary.BigEndian.Uint32(data[32:36])
	if length == 0 || length > MaxOpaquePayload {
		return Header{}, ErrPayloadLength
	}
	return Header{Kind: kind, SessionTag: tag, StreamID: stream, Sequence: sequence, PayloadLen: length}, nil
}

// ParseRecord accepts exactly one proposed record with no trailing bytes.
// It borrows a slice of the supplied bytes; the caller retains ownership.
// No live socket, peer-identity, consent or media pipeline may infer access
// permission from a successful parse.
func ParseRecord(data []byte) (Record, error) {
	if len(data) < HeaderLen {
		return Record{}, ErrHeaderLength
	}
	h, err := ParseHeader(data[:HeaderLen])
	if err != nil {
		return Record{}, err
	}
	if len(data) != HeaderLen+int(h.PayloadLen) {
		return Record{}, ErrRecordLength
	}
	return Record{Header: h, OpaquePayload: data[HeaderLen:]}, nil
}
