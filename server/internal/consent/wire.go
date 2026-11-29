package consent

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"sort"
	"strconv"
	"time"
	"unicode/utf8"

	"elonealremote/server/internal/deviceid"
)

const (
	Protocol      = "eloneal-consent-v1"
	MaxFrameBytes = 2048
	TerminalPage  = 4
)

var ErrFrame = errors.New("invalid consent frame")

type Command struct {
	Type      string
	Seq       uint64
	TargetID  string
	RequestID string
	Decision  State
	After     string
}

func validRequestID(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := range len(s) {
		if (s[i] < '0' || s[i] > '9') && (s[i] < 'a' || s[i] > 'f') {
			return false
		}
	}
	return true
}

// readFields rejects duplicate names, non-object frames and trailing values.
// Unlike ordinary struct decoding, key names are case sensitive.
func readFields(frame []byte) (map[string]json.RawMessage, error) {
	if len(frame) == 0 || len(frame) > MaxFrameBytes || !utf8.Valid(frame) {
		return nil, ErrFrame
	}
	dec := json.NewDecoder(bytes.NewReader(frame))
	tok, err := dec.Token()
	if err != nil || tok != json.Delim('{') {
		return nil, ErrFrame
	}
	fields := make(map[string]json.RawMessage)
	for dec.More() {
		tok, err := dec.Token()
		key, ok := tok.(string)
		if err != nil || !ok {
			return nil, ErrFrame
		}
		if _, duplicate := fields[key]; duplicate {
			return nil, ErrFrame
		}
		var raw json.RawMessage
		if err := dec.Decode(&raw); err != nil {
			return nil, ErrFrame
		}
		fields[key] = raw
	}
	if tok, err := dec.Token(); err != nil || tok != json.Delim('}') {
		return nil, ErrFrame
	}
	var extra json.RawMessage
	if err := dec.Decode(&extra); err != io.EOF {
		return nil, ErrFrame
	}
	return fields, nil
}

func stringField(fields map[string]json.RawMessage, key string) (string, bool) {
	raw := fields[key]
	if len(raw) == 0 || raw[0] != '"' {
		return "", false
	}
	var value string
	if json.Unmarshal(raw, &value) != nil {
		return "", false
	}
	return value, true
}

// DecodeProof checks the exact proof object shape before cryptographic verification.
func DecodeProof(frame []byte) (string, string, error) {
	f, err := readFields(frame)
	if err != nil || len(f) != 3 {
		return "", "", ErrFrame
	}
	kind, typeOK := stringField(f, "type")
	key, keyOK := stringField(f, "public_key")
	sig, sigOK := stringField(f, "signature")
	if !typeOK || kind != "proof" || !keyOK || len(key) != 43 || !sigOK || len(sig) != 86 {
		return "", "", ErrFrame
	}
	return key, sig, nil
}

// DecodeCommand validates a single authenticated post-proof tick.
// The socket owner must supply its exact next sequence and consume it before
// dispatching the command, including when a business operation is rejected.
func DecodeCommand(frame []byte, expected uint64) (Command, error) {
	f, err := readFields(frame)
	if err != nil || expected == 0 {
		return Command{}, ErrFrame
	}
	kind, ok := stringField(f, "type")
	seq, seqErr := strconv.ParseUint(string(f["seq"]), 10, 64)
	if !ok || seqErr != nil || seq != expected {
		return Command{}, ErrFrame
	}
	c := Command{Type: kind, Seq: seq}
	switch kind {
	case "poll":
		after, ok := stringField(f, "after")
		if len(f) != 3 || !ok || (after != "" && !validRequestID(after)) {
			return Command{}, ErrFrame
		}
		c.After = after
	case "create":
		target, ok := stringField(f, "target_id")
		if len(f) != 3 || !ok || !deviceid.Valid(target) {
			return Command{}, ErrFrame
		}
		c.TargetID = target
	case "decide":
		id, idOK := stringField(f, "request_id")
		decision, decisionOK := stringField(f, "decision")
		if len(f) != 4 || !idOK || !validRequestID(id) || !decisionOK || (State(decision) != Accepted && State(decision) != Declined) {
			return Command{}, ErrFrame
		}
		c.RequestID = id
		c.Decision = State(decision)
	case "cancel", "end":
		id, ok := stringField(f, "request_id")
		if len(f) != 3 || !ok || !validRequestID(id) {
			return Command{}, ErrFrame
		}
		c.RequestID = id
	default:
		return Command{}, ErrFrame
	}
	return c, nil
}

type Result string

const (
	OK          Result = "ok"
	Unavailable Result = "unavailable"
	Busy        Result = "busy"
	RateLimited Result = "rate_limited"
	Rejected    Result = "rejected"
	Capacity    Result = "capacity"
)

type Event struct {
	RequestID   string `json:"request_id"`
	RequesterID string `json:"requester_id"`
	TargetID    string `json:"target_id"`
	State       State  `json:"state"`
	RemainingMS int64  `json:"remaining_ms"`
}

type ack struct {
	Type      string  `json:"type"`
	Seq       uint64  `json:"seq"`
	Result    Result  `json:"result"`
	RequestID string  `json:"request_id"`
	Pending   *Event  `json:"pending"`
	Terminal  []Event `json:"terminal"`
	NextAfter string  `json:"next_after"`
}

// EncodeAck encodes detached, already participant-authorized snapshots.
// It does not perform database validation or grant a remote session.
// Pending is independent of the terminal cursor, so a prompt cannot be
// hidden behind a backlog. A nearly expired prompt is omitted.
func EncodeAck(c Command, localID string, result Result, resultID string, snapshots []Request, now time.Time) ([]byte, error) {
	if c.Seq == 0 || !deviceid.Valid(localID) || len(snapshots) > maxRequests {
		return nil, ErrFrame
	}
	switch result {
	case OK, Unavailable, Busy, RateLimited, Rejected, Capacity:
	default:
		return nil, ErrFrame
	}
	switch c.Type {
	case "poll":
		if result != OK || resultID != "" || (c.After != "" && !validRequestID(c.After)) {
			return nil, ErrFrame
		}
	case "create", "decide", "cancel", "end":
		if c.After != "" {
			return nil, ErrFrame
		}
		if result == OK {
			if !validRequestID(resultID) || (c.Type != "create" && resultID != c.RequestID) {
				return nil, ErrFrame
			}
		} else if resultID != "" {
			return nil, ErrFrame
		}
	default:
		return nil, ErrFrame
	}
	a := ack{
		Type:      "ack",
		Seq:       c.Seq,
		Result:    result,
		RequestID: resultID,
		Terminal:  make([]Event, 0, TerminalPage),
	}
	seen := make(map[string]struct{}, len(snapshots))
	terminal := make([]Event, 0, len(snapshots))
	for _, r := range snapshots {
		if !validRequestID(r.ID) || !deviceid.Valid(r.RequesterID) || !deviceid.Valid(r.TargetID) || r.RequesterID == r.TargetID || (localID != r.RequesterID && localID != r.TargetID) {
			return nil, ErrFrame
		}
		if _, exists := seen[r.ID]; exists {
			return nil, ErrFrame
		}
		seen[r.ID] = struct{}{}
		event := Event{
			RequestID:   r.ID,
			RequesterID: r.RequesterID,
			TargetID:    r.TargetID,
			State:       r.State,
		}
		switch r.State {
		case Pending:
			remaining := r.ExpiresAt.Sub(now)
			if remaining > TTL {
				return nil, ErrFrame
			}
			event.RemainingMS = remaining.Milliseconds()
			if event.RemainingMS <= 0 {
				continue
			}
			if a.Pending != nil {
				return nil, ErrFrame
			}
			a.Pending = &event
		case Accepted, Ended, Declined, Cancelled, Expired:
			if r.ID > c.After {
				terminal = append(terminal, event)
			}
		default:
			return nil, ErrFrame
		}
	}
	sort.Slice(terminal, func(i, j int) bool { return terminal[i].RequestID < terminal[j].RequestID })
	if len(terminal) > TerminalPage {
		a.NextAfter = terminal[TerminalPage-1].RequestID
		terminal = terminal[:TerminalPage]
	}
	a.Terminal = append(a.Terminal, terminal...)
	body, err := json.Marshal(a)
	if err != nil || len(body) > MaxFrameBytes {
		return nil, ErrFrame
	}
	return body, nil
}
