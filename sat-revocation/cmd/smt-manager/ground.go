package main

// Ground-issued revocations (ground-ctl, see wire/ground.go).
//
// With -ground-url and -ground-pub, smt-manager polls the ground station's
// ground-ctl uplink every -ground-poll. While the Leader is out of view the
// fetch simply fails (the ground link drops everything) and is retried; the
// first fetch that gets through during a pass brings every command queued
// since the last one. Commands are checked against the ground public key and
// applied strictly in seq order through the same code as the Leader's admin
// API (revoke / unrevoke), so members see an ordinary revocation update.
//
// The Leader polls, the ground never connects to the Leader: no new listener
// on the Leader, nothing a member on the ISL could reach.
//
// The last handled seq and the receipts the ground has not confirmed yet are
// saved in the -state file before a receipt is sent, so a restart neither
// applies a command twice nor loses a receipt.

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"strings"
	"time"

	"satrev/wire"
)

const maxUplinkBody = 4 << 20

type groundLink struct {
	url    string
	pub    ed25519.PublicKey
	client *http.Client

	// under manager.mu
	seq         uint64               // highest command seq handled (persisted)
	unacked     []wire.GroundReceipt // receipts the ground has not confirmed (persisted)
	last        *wire.GroundReceipt
	lastContact time.Time
	lastErr     string
}

func newGroundLink(url string, pub ed25519.PublicKey, timeout time.Duration) *groundLink {
	return &groundLink{url: strings.TrimRight(url, "/"), pub: pub, client: &http.Client{Timeout: timeout}}
}

func (m *manager) groundStatusLocked() *wire.GroundStatus {
	g := m.ground
	if g == nil {
		return nil
	}
	s := &wire.GroundStatus{URL: g.url, LastError: g.lastErr, LastSeq: g.seq, Unacked: len(g.unacked), Last: g.last}
	if !g.lastContact.IsZero() {
		s.LastContact = g.lastContact.UnixMilli()
	}
	return s
}

func (m *manager) groundLoop(every time.Duration) {
	for {
		m.groundPoll()
		time.Sleep(every)
	}
}

// groundPoll is one uplink round: fetch, apply in order, send receipts.
func (m *manager) groundPoll() {
	g := m.ground
	m.mu.Lock()
	after := g.seq
	m.mu.Unlock()

	up, err := g.fetch(after)
	if err != nil {
		m.groundError(err)
		return
	}
	m.mu.Lock()
	g.lastContact = time.Now()
	g.lastErr = ""
	m.mu.Unlock()

	m.groundCatchUp(up)
	if err := m.groundApply(up.Commands); err != nil {
		m.groundError(err)
		// receipts for what was applied before the bad command still go out
	}

	m.mu.Lock()
	g.dropAckedLocked(up.AckedThrough)
	pending := append([]wire.GroundReceipt(nil), g.unacked...)
	m.mu.Unlock()
	if len(pending) == 0 {
		return
	}
	if err := g.ack(pending); err != nil {
		m.groundError(fmt.Errorf("sending %d receipt(s): %v", len(pending), err))
		return
	}
	m.mu.Lock()
	g.dropAckedLocked(pending[len(pending)-1].Seq)
	m.saveStateLocked()
	m.writeTelemetryLocked()
	m.mu.Unlock()
}

func (m *manager) groundError(err error) {
	m.mu.Lock()
	changed := m.ground.lastErr != err.Error()
	m.ground.lastErr = err.Error()
	if changed {
		m.writeTelemetryLocked()
	}
	m.mu.Unlock()
	if changed {
		log.Printf("ground uplink: %v", err)
	}
}

func (g *groundLink) fetch(after uint64) (*wire.UplinkResponse, error) {
	resp, err := g.client.Get(fmt.Sprintf("%s/v1/uplink?after=%d", g.url, after))
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxUplinkBody))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("uplink: HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	var up wire.UplinkResponse
	if err := json.Unmarshal(body, &up); err != nil {
		return nil, fmt.Errorf("uplink: %v", err)
	}
	return &up, nil
}

func (g *groundLink) ack(rs []wire.GroundReceipt) error {
	body, _ := json.Marshal(wire.AckRequest{Receipts: rs})
	resp, err := g.client.Post(g.url+"/v1/ack", "application/json", bytes.NewReader(body))
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return fmt.Errorf("HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(msg)))
	}
	return nil
}

func (g *groundLink) dropAckedLocked(through uint64) {
	keep := g.unacked[:0]
	for _, r := range g.unacked {
		if r.Seq > through {
			keep = append(keep, r)
		}
	}
	g.unacked = keep
}

// groundCatchUp skips ahead when the ground holds this Leader's own signed
// receipt for a seq beyond the one it remembers (its state file was lost):
// those commands were handled already and must not be applied again.
func (m *manager) groundCatchUp(up *wire.UplinkResponse) {
	p := up.Proof
	if p == nil || p.Seq != up.AckedThrough || !p.Verify(m.key.Public().(ed25519.PublicKey)) {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if p.Seq <= m.ground.seq {
		return
	}
	log.Printf("ground uplink: the ground holds our receipt for #%d but we remember only #%d: continuing after #%d",
		p.Seq, m.ground.seq, p.Seq)
	m.ground.seq = p.Seq
	m.saveStateLocked()
}

// groundApply handles fetched commands in seq order. It stops at the first
// command with a bad signature or a gap in the numbering: the commands after
// it wait until that one arrives intact.
func (m *manager) groundApply(cmds []wire.GroundCommand) error {
	g := m.ground
	for _, c := range cmds {
		m.mu.Lock()
		next := g.seq + 1
		m.mu.Unlock()
		if !c.Verify(g.pub) {
			return fmt.Errorf("ground command #%d: bad ground signature (not applied; later commands wait)", c.Seq)
		}
		if c.Seq < next {
			// already handled (the ground re-sent it, e.g. it lost track of our seq)
			continue
		}
		if c.Seq > next {
			return fmt.Errorf("ground command #%d arrived before #%d: waiting for #%d", c.Seq, next, next)
		}
		r := m.groundExecute(c)
		r.Sign(m.key)
		m.mu.Lock()
		g.seq = c.Seq
		g.unacked = append(g.unacked, r)
		g.last = &r
		m.saveStateLocked() // seq + receipt on disk before the ground hears of it
		m.writeTelemetryLocked()
		m.mu.Unlock()
		log.Printf("ground command #%d %s %s%s: %s %s", c.Seq, c.Action, c.SpiffeID, c.Leaf, r.Result, r.Detail)
	}
	return nil
}

// groundExecute applies one verified, in-order command and returns its
// (unsigned) receipt.
func (m *manager) groundExecute(c wire.GroundCommand) wire.GroundReceipt {
	by := fmt.Sprintf("by ground command #%d", c.Seq)
	r := wire.GroundReceipt{Seq: c.Seq}
	finish := func(result, detail string) wire.GroundReceipt {
		r.Result, r.Detail = result, detail
		m.mu.Lock()
		r.RootSeq = m.seq
		m.mu.Unlock()
		r.Time = time.Now().UnixMilli()
		return r
	}
	if c.Expires != 0 && time.Now().UnixMilli() > c.Expires {
		return finish(wire.ReceiptExpired, fmt.Sprintf("expired at %s, not applied",
			time.UnixMilli(c.Expires).UTC().Format(time.RFC3339)))
	}
	if why := m.checkGroundCommand(c); why != "" {
		return finish(wire.ReceiptRejected, why)
	}
	switch c.Action {
	case wire.GroundRevoke:
		_, notFound, spireErr := m.revoke(c.Request(), by)
		if notFound != "" {
			return finish(wire.ReceiptNoop, notFound)
		}
		if spireErr != nil {
			return finish(wire.ReceiptApplied, "revoked in the tree; SPIRE failed: "+spireErr.Error())
		}
		return finish(wire.ReceiptApplied, "")
	default: // wire.GroundUnrevoke
		m.mu.Lock()
		_, was := m.revokedIDs[c.SpiffeID]
		m.mu.Unlock()
		if !was {
			return finish(wire.ReceiptNoop, "identity was not revoked")
		}
		if err := m.unrevoke(c.SpiffeID, by); err != nil {
			return finish(wire.ReceiptApplied, "unrevoked in the tree; SPIRE failed: "+err.Error())
		}
		return finish(wire.ReceiptApplied, "")
	}
}

// checkGroundCommand rejects commands the Leader must not act on. Unlike the
// admin API (an operator on the Leader, who sees its state), a ground order is
// checked against the Leader's group: only its own workload and agent IDs.
func (m *manager) checkGroundCommand(c wire.GroundCommand) string {
	ours := func(id string) bool {
		return strings.HasPrefix(id, m.prefix) || strings.HasPrefix(id, m.agentPrefix)
	}
	switch c.Action {
	case wire.GroundRevoke:
		if (c.SpiffeID == "") == (c.Leaf == "") {
			return "revoke needs exactly one of spiffe_id and leaf"
		}
		if c.SpiffeID != "" && !ours(c.SpiffeID) {
			return "SPIFFE ID outside this Leader's group: " + c.SpiffeID
		}
		if c.Leaf != "" && !isLeafHash(c.Leaf) {
			return "leaf is not a 64-digit hex H(SVID)"
		}
	case wire.GroundUnrevoke:
		if c.SpiffeID == "" || c.Leaf != "" {
			return "unrevoke takes a spiffe_id only"
		}
		if !ours(c.SpiffeID) {
			return "SPIFFE ID outside this Leader's group: " + c.SpiffeID
		}
	default:
		return fmt.Sprintf("unknown action %q", c.Action)
	}
	return ""
}

func isLeafHash(s string) bool {
	if len(s) != 64 {
		return false
	}
	for _, c := range s {
		if !strings.ContainsRune("0123456789abcdef", c) {
			return false
		}
	}
	return true
}
