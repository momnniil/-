package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"satrev/wire"
)

const wl = "spiffe://example.org/nestedA/agent1/workload"

var leafHex = strings.Repeat("ab", 32)

type keys struct {
	gpub  ed25519.PublicKey
	gpriv ed25519.PrivateKey
	lpub  ed25519.PublicKey
	lpriv ed25519.PrivateKey
}

func newKeys() keys {
	var k keys
	k.gpub, k.gpriv, _ = ed25519.GenerateKey(rand.Reader)
	k.lpub, k.lpriv, _ = ed25519.GenerateKey(rand.Reader)
	return k
}

func mustStation(t *testing.T, k keys, path string) *station {
	s, err := newStation(k.gpriv, k.lpub, path, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func leaderReceipt(k keys, seq uint64, result string) wire.GroundReceipt {
	r := wire.GroundReceipt{Seq: seq, Result: result, RootSeq: 10 + seq, Time: time.Now().UnixMilli()}
	r.Sign(k.lpriv)
	return r
}

func TestEnqueueValidatesAndSigns(t *testing.T) {
	k := newKeys()
	s := mustStation(t, k, "")
	for _, bad := range []queueRequest{
		{Action: "revoke"},
		{Action: "revoke", SpiffeID: wl, Leaf: leafHex},
		{Action: "revoke", Leaf: "abc"},
		{Action: "revoke", Leaf: strings.ToUpper(leafHex)},
		{Action: "revoke", SpiffeID: "agent1"},
		{Action: "unrevoke", Leaf: leafHex},
		{Action: "ban", SpiffeID: wl},
		{Action: "revoke", SpiffeID: wl, TTL: -1},
	} {
		if _, err := s.enqueue(bad); err == nil {
			t.Errorf("accepted %+v", bad)
		}
	}
	e1, err := s.enqueue(queueRequest{Action: "revoke", SpiffeID: wl, Note: "compromised"})
	if err != nil {
		t.Fatal(err)
	}
	e2, err := s.enqueue(queueRequest{Action: "revoke", Leaf: leafHex, TTL: 60})
	if err != nil {
		t.Fatal(err)
	}
	if e1.Cmd.Seq != 1 || e2.Cmd.Seq != 2 {
		t.Fatalf("seqs %d %d", e1.Cmd.Seq, e2.Cmd.Seq)
	}
	if !e1.Cmd.Verify(k.gpub) || !e2.Cmd.Verify(k.gpub) {
		t.Fatal("queued commands are not signed with the ground key")
	}
	if d := time.Duration(e2.Cmd.Expires-e2.Cmd.Issued) * time.Millisecond; d != time.Minute {
		t.Fatalf("ttl 60s gave %s", d)
	}
	if d := time.Duration(e1.Cmd.Expires-e1.Cmd.Issued) * time.Millisecond; d != time.Hour {
		t.Fatalf("default ttl gave %s", d)
	}
}

func TestUplinkAckFlow(t *testing.T) {
	k := newKeys()
	s := mustStation(t, k, "")
	srv := httptest.NewServer(s.uplinkMux())
	defer srv.Close()
	s.enqueue(queueRequest{Action: "revoke", SpiffeID: wl})
	s.enqueue(queueRequest{Action: "unrevoke", SpiffeID: wl})
	if st := s.status(); st.Entries[0].StateWord != "waiting" || st.LeaderContact != nil {
		t.Fatalf("before any poll: %+v", st.Entries[0])
	}

	poll := func(after string) wire.UplinkResponse {
		resp, err := http.Get(srv.URL + "/v1/uplink?after=" + after)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var up wire.UplinkResponse
		json.NewDecoder(resp.Body).Decode(&up)
		return up
	}
	ack := func(rs ...wire.GroundReceipt) int {
		b, _ := json.Marshal(wire.AckRequest{Receipts: rs})
		resp, err := http.Post(srv.URL+"/v1/ack", "application/json", bytes.NewReader(b))
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}

	up := poll("0")
	if len(up.Commands) != 2 || up.AckedThrough != 0 || up.Proof != nil {
		t.Fatalf("first poll: %+v", up)
	}
	if st := s.status(); st.Entries[0].StateWord != "sent" || st.LeaderContact == nil {
		t.Fatalf("after the poll: %+v", st.Entries[0])
	}

	// forged receipt (ground key instead of the Leader's) and unknown seq are refused
	forged := wire.GroundReceipt{Seq: 1, Result: wire.ReceiptApplied}
	forged.Sign(k.gpriv)
	if c := ack(forged); c != http.StatusBadRequest {
		t.Fatalf("forged receipt: HTTP %d", c)
	}
	if c := ack(leaderReceipt(k, 9, wire.ReceiptApplied)); c != http.StatusBadRequest {
		t.Fatalf("unknown seq: HTTP %d", c)
	}
	if st := s.status(); st.Entries[0].Receipt != nil {
		t.Fatal("refused receipt stored")
	}

	r1 := leaderReceipt(k, 1, wire.ReceiptApplied)
	if c := ack(r1); c != http.StatusNoContent {
		t.Fatalf("ack: HTTP %d", c)
	}
	up = poll("1")
	if len(up.Commands) != 1 || up.Commands[0].Seq != 2 || up.AckedThrough != 1 || up.Proof == nil || up.Proof.Seq != 1 {
		t.Fatalf("poll after ack: %+v", up)
	}
	if !up.Proof.Verify(k.lpub) {
		t.Fatal("proof is not the Leader's receipt")
	}
	if c := ack(r1, leaderReceipt(k, 2, wire.ReceiptNoop)); c != http.StatusNoContent {
		t.Fatalf("re-sent + new receipt: HTTP %d", c)
	}
	st := s.status()
	if st.Entries[0].StateWord != wire.ReceiptApplied || st.Entries[1].StateWord != wire.ReceiptNoop || st.LeaderSeq != 1 {
		t.Fatalf("final status %+v %+v", st.Entries[0], st.Entries[1])
	}
}

// A queue reset while the Leader kept its state: new commands are renumbered
// after the Leader's seq instead of being ignored forever.
func TestRenumberAfterQueueReset(t *testing.T) {
	k := newKeys()
	s := mustStation(t, k, "")
	s.enqueue(queueRequest{Action: "revoke", SpiffeID: wl})
	up, _ := s.uplink(5)
	if len(up.Commands) != 1 || up.Commands[0].Seq != 6 || !up.Commands[0].Verify(k.gpub) {
		t.Fatalf("renumbered: %+v", up.Commands)
	}
	e, _ := s.enqueue(queueRequest{Action: "unrevoke", SpiffeID: wl})
	if e.Cmd.Seq != 7 {
		t.Fatalf("next seq %d, want 7", e.Cmd.Seq)
	}
}

func TestQueuePersists(t *testing.T) {
	k := newKeys()
	path := filepath.Join(t.TempDir(), "queue.json")
	s := mustStation(t, k, path)
	s.enqueue(queueRequest{Action: "revoke", SpiffeID: wl})
	s.uplink(0)
	s.ack([]wire.GroundReceipt{leaderReceipt(k, 1, wire.ReceiptApplied)})
	s.enqueue(queueRequest{Action: "revoke", Leaf: leafHex})
	if fi, _ := os.Stat(path); fi.Mode().Perm() != 0600 {
		t.Fatalf("queue file mode %v", fi.Mode().Perm())
	}

	s2 := mustStation(t, k, path)
	st := s2.status()
	if st.LastSeq != 2 || len(st.Entries) != 2 || st.Entries[0].Receipt == nil || st.Entries[1].StateWord != "waiting" {
		t.Fatalf("reloaded: %+v", st)
	}

	// a new deployment (new Leader key): the old queue is set aside
	k2 := newKeys()
	k2.gpriv, k2.gpub = k.gpriv, k.gpub
	s3 := mustStation(t, k2, path)
	if st := s3.status(); len(st.Entries) != 0 || st.LastSeq != 0 {
		t.Fatalf("queue of another Leader kept: %+v", st)
	}
	if _, err := os.Stat(path + ".other-leader"); err != nil {
		t.Fatal("old queue not kept aside:", err)
	}
}

// The admin socket is owner-only, and the client queues, lists and waits
// through it.
func TestAdminSocketClient(t *testing.T) {
	dir, err := os.MkdirTemp("", "gc") // short path: unix socket names are limited
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	sock := filepath.Join(dir, "admin", "admin.sock")
	ln, err := listenAdmin(sock)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	if fi, _ := os.Stat(sock); fi.Mode().Perm() != 0600 {
		t.Fatalf("socket mode %v", fi.Mode().Perm())
	}
	k := newKeys()
	s := mustStation(t, k, "")
	go http.Serve(ln, s.adminMux())

	run := func(args ...string) (int, string) {
		var out, errb bytes.Buffer
		rc := runClient(append([]string{"-socket", sock}, args...), &out, &errb)
		return rc, out.String() + errb.String()
	}
	if rc, out := run("revoke", "-spiffe-id", wl, "-note", "key leaked"); rc != 0 || !strings.Contains(out, "queued #1") {
		t.Fatalf("revoke: rc %d %s", rc, out)
	}
	if rc, out := run("revoke", "-spiffe-id", wl, "-leaf", leafHex); rc == 0 {
		t.Fatalf("revoke with two targets accepted: %s", out)
	}
	if rc, out := run("status"); rc != 0 || !strings.Contains(out, "waiting") || !strings.Contains(out, "no contact yet") {
		t.Fatalf("status: rc %d %s", rc, out)
	}
	if rc, _ := run("wait", "-seq", "1", "-timeout", "1ms"); rc == 0 {
		t.Fatal("wait succeeded without a receipt")
	}
	go func() {
		time.Sleep(200 * time.Millisecond)
		s.uplink(0)
		s.ack([]wire.GroundReceipt{leaderReceipt(k, 1, wire.ReceiptApplied)})
	}()
	if rc, out := run("wait", "-seq", "1", "-timeout", "10s"); rc != 0 || !strings.Contains(out, "applied") {
		t.Fatalf("wait: rc %d %s", rc, out)
	}
	if rc, out := run("status", "-json"); rc != 0 || !strings.Contains(out, `"state": "applied"`) {
		t.Fatalf("status -json: rc %d %s", rc, out)
	}
}
