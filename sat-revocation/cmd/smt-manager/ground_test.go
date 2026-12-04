package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"sync"
	"testing"
	"time"

	"satrev/wire"
)

// fakeGround is a minimal ground-ctl uplink: it serves the commands it is
// given, stores the receipts it gets, and can play "out of view".
type fakeGround struct {
	t     *testing.T
	key   ed25519.PrivateKey
	pub   ed25519.PublicKey
	srv   *httptest.Server
	mu    sync.Mutex
	cmds  []wire.GroundCommand
	got   map[uint64]wire.GroundReceipt
	down  bool // the Leader is below the horizon: every request fails
	noAck bool // receipts are refused (link drops during the ack)
	polls []uint64
}

func newFakeGround(t *testing.T) *fakeGround {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	g := &fakeGround{t: t, key: priv, pub: pub, got: map[uint64]wire.GroundReceipt{}}
	g.srv = httptest.NewServer(http.HandlerFunc(g.serve))
	t.Cleanup(g.srv.Close)
	return g
}

func (g *fakeGround) serve(w http.ResponseWriter, r *http.Request) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.down {
		hj, _ := w.(http.Hijacker)
		c, _, _ := hj.Hijack()
		c.Close() // like a dropped link: no answer at all
		return
	}
	switch r.URL.Path {
	case "/v1/uplink":
		after, _ := strconv.ParseUint(r.URL.Query().Get("after"), 10, 64)
		g.polls = append(g.polls, after)
		resp := wire.UplinkResponse{Commands: []wire.GroundCommand{}}
		for _, c := range g.cmds {
			if c.Seq > after {
				resp.Commands = append(resp.Commands, c)
			}
		}
		for s := uint64(1); ; s++ {
			rc, ok := g.got[s]
			if !ok {
				break
			}
			resp.AckedThrough, resp.Proof = s, &rc
		}
		json.NewEncoder(w).Encode(resp)
	case "/v1/ack":
		if g.noAck {
			http.Error(w, "link dropped", http.StatusServiceUnavailable)
			return
		}
		var req wire.AckRequest
		json.NewDecoder(r.Body).Decode(&req)
		for _, rc := range req.Receipts {
			g.got[rc.Seq] = rc
		}
		w.WriteHeader(http.StatusNoContent)
	default:
		http.NotFound(w, r)
	}
}

// queue adds a signed command with the next seq.
func (g *fakeGround) queue(action, id, leaf string, expires time.Time) wire.GroundCommand {
	g.mu.Lock()
	defer g.mu.Unlock()
	c := wire.GroundCommand{Seq: uint64(len(g.cmds) + 1), Action: action, SpiffeID: id, Leaf: leaf,
		Issued: time.Now().UnixMilli(), Expires: expires.UnixMilli()}
	c.Sign(g.key)
	g.cmds = append(g.cmds, c)
	return c
}

func (g *fakeGround) receipt(seq uint64) (wire.GroundReceipt, bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	r, ok := g.got[seq]
	return r, ok
}

func (g *fakeGround) set(down, noAck bool) {
	g.mu.Lock()
	g.down, g.noAck = down, noAck
	g.mu.Unlock()
}

func withGround(m *manager, g *fakeGround) *manager {
	m.ground = newGroundLink(g.srv.URL, g.pub, 2*time.Second)
	return m
}

func soon() time.Time { return time.Now().Add(time.Hour) }

func groundSeq(m *manager) uint64 {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.ground.seq
}

// A revocation queued while the Leader is out of view is applied at the
// first poll that gets through, and its signed receipt reaches the ground.
func TestGroundRevocationWaitsForPass(t *testing.T) {
	g := newFakeGround(t)
	m := withGround(testManager(), g)
	leaf := addTestLeaf(m, "w1", wlA)
	other := addTestLeaf(m, "w2", wlB)

	g.set(true, false)
	g.queue(wire.GroundRevoke, wlA, "", soon())
	g.queue(wire.GroundRevoke, "", other, soon())
	m.groundPoll()
	m.mu.Lock()
	stillThere := m.tree.Has(leaf) && m.tree.Has(other)
	errSeen := m.ground.lastErr != ""
	m.mu.Unlock()
	if !stillThere || !errSeen || groundSeq(m) != 0 {
		t.Fatalf("out of view: applied=%v error recorded=%v seq=%d", !stillThere, errSeen, groundSeq(m))
	}

	g.set(false, false) // pass
	m.groundPoll()
	m.mu.Lock()
	_, idRevoked := m.revokedIDs[wlA]
	gone := !m.tree.Has(leaf) && !m.tree.Has(other)
	why := m.revokedLeaves[other].RevokedWhy
	st := m.groundStatusLocked()
	rootSeq := m.seq
	m.mu.Unlock()
	if !idRevoked || !gone {
		t.Fatalf("after the pass: identity revoked=%v leaves gone=%v", idRevoked, gone)
	}
	if why != "certificate revoked by ground command #2" {
		t.Fatalf("revoked_why %q", why)
	}
	if st.LastSeq != 2 || st.Unacked != 0 || st.LastError != "" || st.LastContact == 0 {
		t.Fatalf("ground status %+v", st)
	}
	for seq := uint64(1); seq <= 2; seq++ {
		r, ok := g.receipt(seq)
		if !ok || r.Result != wire.ReceiptApplied || !r.Verify(m.key.Public().(ed25519.PublicKey)) {
			t.Fatalf("receipt #%d: %+v (present %v)", seq, r, ok)
		}
	}
	if r, _ := g.receipt(2); r.RootSeq != rootSeq {
		t.Fatalf("receipt root seq %d, Leader at %d", r.RootSeq, rootSeq)
	}

	// next poll asks only for what comes after
	m.groundPoll()
	if p := g.polls[len(g.polls)-1]; p != 2 {
		t.Fatalf("polled after=%d, want 2", p)
	}
}

// Commands are applied strictly in order: a bad signature or a missing
// command holds back everything after it, so a later "unrevoke" can never
// overtake the "revoke" before it.
func TestGroundOrderAndSignature(t *testing.T) {
	g := newFakeGround(t)
	m := withGround(testManager(), g)
	addTestLeaf(m, "w1", wlA)

	c1 := g.queue(wire.GroundRevoke, wlA, "", soon())
	g.queue(wire.GroundUnrevoke, wlA, "", soon())
	// #1 corrupted on the way: neither #1 nor #2 may be applied
	g.mu.Lock()
	g.cmds[0].SpiffeID = wlB
	g.mu.Unlock()
	m.groundPoll()
	m.mu.Lock()
	n := len(m.revokedIDs)
	errMsg := m.ground.lastErr
	m.mu.Unlock()
	if n != 0 || groundSeq(m) != 0 || errMsg == "" {
		t.Fatalf("tampered #1: revoked=%d seq=%d err=%q", n, groundSeq(m), errMsg)
	}

	// only #2 arrives (e.g. #1 held back): still nothing
	g.mu.Lock()
	g.cmds = g.cmds[1:]
	g.mu.Unlock()
	m.groundPoll()
	if groundSeq(m) != 0 {
		t.Fatalf("applied #2 before #1: seq %d", groundSeq(m))
	}

	// #1 intact again: both, in order, ending unrevoked
	g.mu.Lock()
	g.cmds = append([]wire.GroundCommand{c1}, g.cmds...)
	g.mu.Unlock()
	m.groundPoll()
	m.mu.Lock()
	_, revoked := m.revokedIDs[wlA]
	m.mu.Unlock()
	if groundSeq(m) != 2 || revoked {
		t.Fatalf("after #1 arrived: seq=%d still revoked=%v", groundSeq(m), revoked)
	}
	if r, _ := g.receipt(2); r.Result != wire.ReceiptApplied {
		t.Fatalf("unrevoke receipt %+v", r)
	}
}

// Expired, malformed or foreign commands are answered but never applied.
func TestGroundRefusals(t *testing.T) {
	g := newFakeGround(t)
	m := withGround(testManager(), g)
	leaf := addTestLeaf(m, "w1", wlA)

	g.queue(wire.GroundRevoke, wlA, "", time.Now().Add(-time.Second))                      // #1 expired
	g.queue(wire.GroundRevoke, "spiffe://example.org/nestedB/agent1/workload", "", soon()) // #2 other group
	g.queue(wire.GroundRevoke, wlA, leaf, soon())                                          // #3 both targets
	g.queue(wire.GroundUnrevoke, wlB, "", soon())                                          // #4 nothing to lift
	g.queue(wire.GroundRevoke, "", "ab", soon())                                           // #5 not a leaf hash
	g.queue("ban", wlA, "", soon())                                                        // #6 unknown action
	g.queue(wire.GroundRevoke, "", leaf, soon())                                           // #7 ok
	g.queue(wire.GroundRevoke, "", leaf, soon())                                           // #8 already gone
	m.groundPoll()

	want := map[uint64]string{1: wire.ReceiptExpired, 2: wire.ReceiptRejected, 3: wire.ReceiptRejected,
		4: wire.ReceiptNoop, 5: wire.ReceiptRejected, 6: wire.ReceiptRejected, 7: wire.ReceiptApplied, 8: wire.ReceiptNoop}
	for seq, res := range want {
		if r, ok := g.receipt(seq); !ok || r.Result != res {
			t.Errorf("#%d: receipt %+v, want %s", seq, r, res)
		}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.revokedIDs) != 0 || m.tree.Has(leaf) {
		t.Fatalf("refused commands changed the state: revoked IDs %v, leaf still in tree %v", m.revokedIDs, m.tree.Has(leaf))
	}
}

// The handled seq and unconfirmed receipts survive a restart: a command is
// not applied twice and its receipt still goes down at the next pass.
func TestGroundStateSurvivesRestart(t *testing.T) {
	g := newFakeGround(t)
	m := withGround(testManager(), g)
	m.statePath = filepath.Join(t.TempDir(), "state.json")
	addTestLeaf(m, "w1", wlA)

	g.set(false, true) // the link drops before the receipt gets down
	g.queue(wire.GroundRevoke, wlA, "", soon())
	m.groundPoll()
	if _, ok := g.receipt(1); ok || groundSeq(m) != 1 {
		t.Fatalf("setup: receipt delivered=%v seq=%d", ok, groundSeq(m))
	}

	// restart, then the operator lifts the revocation on the Leader itself
	m2 := withGround(newManager(m.key, "other", nil, m.prefix, m.agentPrefix), g)
	if _, err := m2.loadState(m.statePath); err != nil {
		t.Fatal(err)
	}
	m2.statePath = m.statePath
	if err := m2.unrevoke(wlA, "at the Leader"); err != nil {
		t.Fatal(err)
	}
	g.set(false, false)
	m2.groundPoll()
	m2.mu.Lock()
	_, reapplied := m2.revokedIDs[wlA]
	unacked := len(m2.ground.unacked)
	m2.mu.Unlock()
	if reapplied {
		t.Fatal("ground command #1 applied a second time after the restart")
	}
	if r, ok := g.receipt(1); !ok || r.Result != wire.ReceiptApplied || unacked != 0 {
		t.Fatalf("receipt after restart: %+v present=%v unacked=%d", r, ok, unacked)
	}
}

// A Leader that lost its state does not re-apply commands the ground holds
// its own receipts for; a receipt signed by another key does not count.
func TestGroundCatchUpFromProof(t *testing.T) {
	g := newFakeGround(t)
	m := withGround(testManager(), g)
	addTestLeaf(m, "w1", wlA)
	g.queue(wire.GroundRevoke, wlA, "", soon())
	g.queue(wire.GroundUnrevoke, wlA, "", soon())
	m.groundPoll()
	if groundSeq(m) != 2 {
		t.Fatalf("setup: seq %d", groundSeq(m))
	}

	// same Leader key, state lost
	fresh := withGround(newManager(m.key, "e2", nil, m.prefix, m.agentPrefix), g)
	fresh.groundPoll()
	fresh.mu.Lock()
	n := len(fresh.revokedIDs)
	fresh.mu.Unlock()
	if groundSeq(fresh) != 2 || n != 0 {
		t.Fatalf("after state loss: seq=%d revoked IDs=%d (old commands re-applied?)", groundSeq(fresh), n)
	}

	// another Leader key: the proof is not ours, nothing is skipped
	other := withGround(testManager(), g)
	other.groundPoll()
	if groundSeq(other) != 2 {
		// it applies #1 and #2 itself (they are valid ground commands)
		t.Fatalf("other key: seq %d", groundSeq(other))
	}
	if g.polls[len(g.polls)-1] != 0 {
		t.Fatal("other key did not start from 0")
	}
}
