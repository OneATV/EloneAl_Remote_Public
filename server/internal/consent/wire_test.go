package consent

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestDecodeCommandValid(t *testing.T) {
	id := strings.Repeat("a", 64)
	for _, tc := range []struct {
		frame string
		want  Command
	}{
		{`{"type":"poll","seq":1,"after":""}`, Command{Type: "poll", Seq: 1}},
		{fmt.Sprintf(`{"type":"poll","seq":2,"after":%q}`, id), Command{Type: "poll", Seq: 2, After: id}},
		{`{"type":"create","seq":3,"target_id":"123456789"}`, Command{Type: "create", Seq: 3, TargetID: "123456789"}},
		{fmt.Sprintf(`{"type":"decide","seq":4,"request_id":%q,"decision":"accepted"}`, id), Command{Type: "decide", Seq: 4, RequestID: id, Decision: Accepted}},
		{fmt.Sprintf(`{"type":"decide","seq":5,"request_id":%q,"decision":"declined"}`, id), Command{Type: "decide", Seq: 5, RequestID: id, Decision: Declined}},
		{fmt.Sprintf(`{"type":"cancel","seq":6,"request_id":%q}`, id), Command{Type: "cancel", Seq: 6, RequestID: id}},
		{fmt.Sprintf(`{"type":"end","seq":7,"request_id":%q}`, id), Command{Type: "end", Seq: 7, RequestID: id}},
	} {
		got, err := DecodeCommand([]byte(tc.frame), tc.want.Seq)
		if err != nil || got != tc.want {
			t.Fatalf("decode %s: %+v %v", tc.frame, got, err)
		}
	}
}

func TestDecodeCommandRejectsMalformed(t *testing.T) {
	id := strings.Repeat("a", 64)
	for _, frame := range []string{
		`null`,
		`[]`,
		`{"type":"heartbeat","seq":1}`,
		`{"type":"poll","seq":1}`,
		`{"type":"poll","seq":1,"after":null}`,
		`{"type":"poll","seq":1,"after":""}{}`,
		`{"type":"poll","seq":1,"seq":1,"after":""}`,
		`{"type":"poll","seq":1,"\u0073eq":1,"after":""}`,
		`{"Type":"poll","seq":1,"after":""}`,
		`{"type":"poll","seq":1,"after":"","extra":false}`,
		`{"type":"poll","seq":"1","after":""}`,
		`{"type":"poll","seq":1.0,"after":""}`,
		`{"type":"poll","seq":1e0,"after":""}`,
		`{"type":"poll","seq":-1,"after":""}`,
		`{"type":"poll","seq":18446744073709551616,"after":""}`,
		`{"type":"create","seq":1,"target_id":"012345678"}`,
		`{"type":"create","seq":1,"target_id":123456789}`,
		`{"type":"create","seq":1,"target_id":"123456789","requester_id":"987654321"}`,
		`{"type":"cancel","seq":1,"request_id":"abc"}`,
		`{"type":"end","seq":1,"request_id":"abc"}`,
		`{"type":"end","seq":1,"request_id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","actor":"123456789"}`,
		fmt.Sprintf(`{"type":"cancel","seq":1,"request_id":%q}`, strings.ToUpper(id)),
		fmt.Sprintf(`{"type":"decide","seq":1,"request_id":%q,"decision":"pending"}`, id),
		fmt.Sprintf(`{"type":"decide","seq":1,"request_id":%q,"decision":"accepted","responder_id":"987654321"}`, id),
		`{"type":"poll","seq":1,"after":""}` + strings.Repeat(" ", MaxFrameBytes),
		`{"type":"poll","seq":1,"after":"` + string([]byte{0xff}) + `"}`,
	} {
		if _, err := DecodeCommand([]byte(frame), 1); err == nil {
			t.Fatalf("accepted malformed frame %q", frame)
		}
	}
}

func TestDecodeCommandSequence(t *testing.T) {
	frame := []byte(`{"type":"poll","seq":1,"after":""}`)
	for _, expected := range []uint64{0, 2, 3} {
		if _, err := DecodeCommand(frame, expected); err == nil {
			t.Fatalf("accepted invalid sequence, expected %d", expected)
		}
	}
	if _, err := DecodeCommand([]byte(`{"type":"poll","seq":18446744073709551615,"after":""}`), ^uint64(0)); err != nil {
		t.Fatal(err)
	}
}

func TestEncodeAckPagesAndPending(t *testing.T) {
	now := time.Now()
	const local = "100000001"
	const peer = "100000002"
	var snapshots []Request
	for i := 6; i >= 1; i-- {
		snapshots = append(snapshots, Request{ID: fmt.Sprintf("%064x", i), RequesterID: local, TargetID: peer, State: Accepted})
	}
	pending := Request{ID: strings.Repeat("f", 64), RequesterID: peer, TargetID: local, State: Pending, ExpiresAt: now.Add(TTL)}
	snapshots = append(snapshots, pending)
	poll := Command{Type: "poll", Seq: 1}
	decode := func() ack {
		t.Helper()
		body, err := EncodeAck(poll, local, OK, "", snapshots, now)
		if err != nil || len(body) > MaxFrameBytes {
			t.Fatalf("encode: %s %v", body, err)
		}
		var a ack
		if err := json.Unmarshal(body, &a); err != nil {
			t.Fatal(err)
		}
		if a.Type != "ack" || a.Seq != poll.Seq || a.Result != OK || a.Pending == nil || a.Pending.RequestID != pending.ID || a.Pending.RemainingMS != 60000 {
			t.Fatalf("unexpected ack: %s", body)
		}
		return a
	}
	a := decode()
	if len(a.Terminal) != TerminalPage || a.NextAfter != fmt.Sprintf("%064x", 4) || a.Terminal[0].RequestID != fmt.Sprintf("%064x", 1) {
		t.Fatalf("first page: %+v", a)
	}
	poll.After = a.NextAfter
	poll.Seq++
	a = decode()
	if len(a.Terminal) != 2 || a.NextAfter != "" || a.Terminal[0].RequestID != fmt.Sprintf("%064x", 5) {
		t.Fatalf("second page: %+v", a)
	}
}

func TestEncodeAckRejectsLeakAndBadResults(t *testing.T) {
	now := time.Now()
	local := "100000001"
	id := strings.Repeat("a", 64)
	poll := Command{Type: "poll", Seq: 1}
	foreign := Request{ID: id, RequesterID: "100000002", TargetID: "100000003", State: Pending, ExpiresAt: now.Add(TTL)}
	if _, err := EncodeAck(poll, local, OK, "", []Request{foreign}, now); err == nil {
		t.Fatal("unrelated snapshot accepted")
	}
	if _, err := EncodeAck(poll, local, OK, id, nil, now); err == nil {
		t.Fatal("poll returned a result ID")
	}
	cancel := Command{Type: "cancel", Seq: 1, RequestID: id}
	if _, err := EncodeAck(cancel, local, OK, strings.Repeat("b", 64), nil, now); err == nil {
		t.Fatal("result ID did not match command")
	}
	if _, err := EncodeAck(cancel, local, Rejected, id, nil, now); err == nil {
		t.Fatal("error disclosed request ID")
	}
	if _, err := EncodeAck(cancel, local, OK, id, nil, now); err != nil {
		t.Fatal(err)
	}
	end := Command{Type: "end", Seq: 1, RequestID: id}
	ended := Request{ID: id, RequesterID: local, TargetID: "100000002", State: Ended}
	if _, err := EncodeAck(end, local, OK, id, []Request{ended}, now); err != nil {
		t.Fatalf("ended event not encoded: %v", err)
	}
	if _, err := EncodeAck(end, local, OK, strings.Repeat("b", 64), []Request{ended}, now); err == nil {
		t.Fatal("end result was not bound to the request ID")
	}
	expired := foreign
	expired.TargetID = local
	expired.ExpiresAt = now
	body, err := EncodeAck(poll, local, OK, "", []Request{expired}, now)
	if err != nil || !strings.Contains(string(body), `"pending":null`) || !strings.Contains(string(body), `"terminal":[]`) {
		t.Fatalf("expired prompt or null terminal array: %s %v", body, err)
	}
}

func TestDecodeProofStrict(t *testing.T) {
	key := strings.Repeat("a", 43)
	sig := strings.Repeat("b", 86)
	frame := fmt.Sprintf(`{"type":"proof","public_key":%q,"signature":%q}`, key, sig)
	gotKey, gotSig, err := DecodeProof([]byte(frame))
	if err != nil || gotKey != key || gotSig != sig {
		t.Fatal("valid proof structure rejected")
	}
	for _, bad := range []string{
		strings.Replace(frame, `"type":"proof"`, `"type":"proof","type":"proof"`, 1),
		strings.Replace(frame, `"public_key"`, `"Public_Key"`, 1),
		strings.Replace(frame, `"signature"`, `"extra"`, 1),
		strings.Replace(frame, key, "short", 1),
		frame + "{}",
	} {
		if _, _, err := DecodeProof([]byte(bad)); err == nil {
			t.Fatalf("accepted invalid proof: %s", bad)
		}
	}
}
