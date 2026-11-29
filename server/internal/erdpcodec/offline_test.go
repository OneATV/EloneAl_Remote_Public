package erdpcodec

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"os"
	"strings"
	"testing"
)

func sample(kind Kind, length int) []byte {
	b := make([]byte, HeaderLen+length)
	copy(b, []byte("ELRM"))
	b[4] = MajorVersion
	b[5] = MinorVersion
	binary.BigEndian.PutUint16(b[6:8], uint16(kind))
	binary.BigEndian.PutUint16(b[10:12], HeaderLen)
	binary.BigEndian.PutUint64(b[12:20], 0x1122334455667788)
	binary.BigEndian.PutUint32(b[20:24], 3)
	binary.BigEndian.PutUint64(b[24:32], 1)
	binary.BigEndian.PutUint32(b[32:36], uint32(length))
	for i := 0; i < length; i++ {
		b[HeaderLen+i] = byte(i % 251)
	}
	return b
}

func TestCanonicalBorrowed(t *testing.T) {
	b := sample(Video, 17)
	r, err := ParseRecord(b)
	if err != nil {
		t.Fatal(err)
	}
	if r.Header.Kind != Video || r.Header.SessionTag != 0x1122334455667788 || r.Header.StreamID != 3 || r.Header.Sequence != 1 || r.Header.PayloadLen != 17 {
		t.Fatalf("unexpected header: %+v", r.Header)
	}
	if &r.OpaquePayload[0] != &b[HeaderLen] {
		t.Fatal("unexpected payload copy")
	}
	if _, err := ParseHeader(b); !errors.Is(err, ErrHeaderLength) {
		t.Fatal(err)
	}
}

func TestStructuralBounds(t *testing.T) {
	max := sample(Video, MaxOpaquePayload)
	if len(max) != MaxRecordBytes {
		t.Fatal(len(max))
	}
	if r, err := ParseRecord(max); err != nil || len(r.OpaquePayload) != MaxOpaquePayload {
		t.Fatalf("max size rejected: %v", err)
	}
	for i := 0; i < HeaderLen; i++ {
		if _, err := ParseRecord(max[:i]); !errors.Is(err, ErrHeaderLength) {
			t.Fatalf("short header length %d: %v", i, err)
		}
	}
	for _, delta := range []int{-1, 1} {
		b := sample(Video, 9)
		if delta == -1 {
			b = b[:len(b)-1]
		} else {
			b = append(b, 5)
		}
		if _, err := ParseRecord(b); !errors.Is(err, ErrRecordLength) {
			t.Fatalf("length deviation %d: %v", delta, err)
		}
	}
	b := sample(Video, 1)
	binary.BigEndian.PutUint32(b[32:36], ^uint32(0))
	if _, err := ParseRecord(b); !errors.Is(err, ErrPayloadLength) {
		t.Fatal(err)
	}
}

func TestSharedCorpusMatchesRustErrors(t *testing.T) {
	content, err := os.ReadFile("../../../protocol/testdata/erdp1_structural_v1.tsv")
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for n, line := range strings.Split(strings.TrimSpace(string(content)), "\n") {
		if strings.HasPrefix(line, "#") || strings.TrimSpace(line) == "" {
			continue
		}
		fields := strings.Split(strings.TrimSuffix(line, "\r"), "\t")
		if len(fields) != 3 {
			t.Fatalf("fixture line %d: incorrect number of columns", n+1)
		}
		if seen[fields[0]] {
			t.Fatalf("fixture line %d: duplicate ID", n+1)
		}
		seen[fields[0]] = true
		data, err := hex.DecodeString(fields[2])
		if err != nil {
			t.Fatalf("fixture %s: %v", fields[0], err)
		}
		r, err := ParseRecord(data)
		if fields[1] == "OK" {
			if err != nil || len(r.OpaquePayload) == 0 {
				t.Fatalf("fixture %s: expected OK, got %v", fields[0], err)
			}
		} else if err == nil || err.Error() != fields[1] {
			t.Fatalf("fixture %s: expected %s, got %v", fields[0], fields[1], err)
		}
	}
	if len(seen) < 20 {
		t.Fatalf("corpus too small: %d", len(seen))
	}
}

func TestStructuralInputIsNotPermission(t *testing.T) {
	// Parsing an Input type succeeds structurally; the parser deliberately
	// cannot and does not authorize its application in view-only mode.
	r, err := ParseRecord(sample(Input, 1))
	if err != nil || r.Header.Kind != Input {
		t.Fatalf("unparseable structural input: %v", err)
	}
}

func TestDeterministicMutationCorpusNeverPanics(t *testing.T) {
	seed := sample(Video, 31)
	for offset := 0; offset < len(seed); offset++ {
		for _, mask := range []byte{1, 0x80, 0xff} {
			b := bytes.Clone(seed)
			b[offset] ^= mask
			_, _ = ParseRecord(b)
		}
	}
}

func FuzzParseRecord(f *testing.F) {
	f.Add(sample(Video, 17))
	f.Add(sample(Input, 1))
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, input []byte) {
		// Fuzzer checks totality only; not a security/authorization proof.
		_, _ = ParseRecord(input)
	})
}
