package main

// Persistence of the Leader's revocation state (-state <file>).
//
// The file is rewritten atomically before an update is broadcast and whenever
// the revocation lists change. After a restart smt-manager continues with the
// same epoch, seq and root, so:
//   - members keep their PoIs and simply reconnect (the update history is not
//     kept: a member that is behind gets a full-PoI resync)
//   - certificate-level revocations (revokedLeaves) and identity revocations
//     (revokedIDs) stay in force
//   - SPIRE entries removed by an identity revocation can still be recreated
//     on unrevoke (spire_removed)
//   - ground commands already handled are not applied again, and receipts the
//     ground has not confirmed are still sent (ground_seq, ground_unacked)
//
// A state file written with another Leader key (set-env.sh generates a new
// key and CA each run) is ignored. If the rebuilt tree does not reproduce the
// stored root, the revocation lists are kept but the tree starts empty under
// a new epoch (members re-register).

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"time"

	"satrev/vcer"
	"satrev/wire"
)

const stateVersion = 1

type persisted struct {
	Version       int                      `json:"version"`
	LeaderPub     string                   `json:"leader_pub"`
	Saved         time.Time                `json:"saved"`
	Epoch         string                   `json:"epoch"`
	Seq           uint64                   `json:"seq"`
	LastRevoke    uint64                   `json:"last_revoke"`
	Root          string                   `json:"root"`
	Live          []*wire.LeafInfo         `json:"live"`
	Current       map[string]string        `json:"current"`
	Newest        map[string]time.Time     `json:"newest"`
	RevokedIDs    map[string]time.Time     `json:"revoked_ids"`
	RevokedLeaves []*wire.LeafInfo         `json:"revoked_leaves"`
	Registered    map[string]time.Time     `json:"registered"`
	SpireRemoved  map[string][]*spireEntry `json:"spire_removed,omitempty"`
	// ground-ctl uplink (ground.go): last command handled, receipts not yet confirmed
	GroundSeq     uint64               `json:"ground_seq,omitempty"`
	GroundUnacked []wire.GroundReceipt `json:"ground_unacked,omitempty"`
}

func (m *manager) pubHex() string {
	return hex.EncodeToString(m.key.Public().(ed25519.PublicKey))
}

// saveStateLocked writes the state file (manager.mu held; takes spireSync.mu).
func (m *manager) saveStateLocked() {
	if m.statePath == "" {
		return
	}
	p := persisted{Version: stateVersion, LeaderPub: m.pubHex(), Saved: time.Now().UTC(),
		Epoch: m.epoch, Seq: m.seq, LastRevoke: m.lastRevoke, Root: m.tree.Root(),
		Current: m.current, Newest: m.newest, RevokedIDs: m.revokedIDs, Registered: m.registered}
	for _, i := range m.live {
		p.Live = append(p.Live, i)
	}
	for _, i := range m.revokedLeaves {
		p.RevokedLeaves = append(p.RevokedLeaves, i)
	}
	if m.spire != nil {
		m.spire.mu.Lock()
		if len(m.spire.removed) > 0 {
			p.SpireRemoved = map[string][]*spireEntry{}
			for id, es := range m.spire.removed {
				p.SpireRemoved[id] = append([]*spireEntry(nil), es...)
			}
		}
		m.spire.mu.Unlock()
	}
	if m.ground != nil {
		p.GroundSeq, p.GroundUnacked = m.ground.seq, m.ground.unacked
	}
	b, err := json.Marshal(p)
	if err == nil {
		err = wire.WriteJSONFile(m.statePath, b)
	}
	if err != nil {
		m.stateErr = err.Error()
		log.Printf("STATE NOT SAVED (%s): %v", m.statePath, err)
		return
	}
	m.stateErr = ""
}

// loadState restores a saved state into a fresh manager (before it serves).
// It returns a short description of what was restored ("" = nothing).
func (m *manager) loadState(path string) (string, error) {
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	var p persisted
	if err := json.Unmarshal(raw, &p); err != nil {
		return "", fmt.Errorf("%s: %v", path, err)
	}
	if p.Version != stateVersion {
		return "", fmt.Errorf("%s: unsupported version %d", path, p.Version)
	}
	if p.LeaderPub != m.pubHex() {
		log.Printf("state %s belongs to another Leader key: ignored (starting empty)", path)
		return "", nil
	}
	// revocation lists first: they hold even if the tree cannot be restored
	now := time.Now()
	for id, t := range p.RevokedIDs {
		m.revokedIDs[id] = t
	}
	for _, i := range p.RevokedLeaves {
		if now.Before(i.NotAfter) {
			m.revokedLeaves[i.Leaf] = i
		}
	}
	for id, t := range p.Newest {
		m.newest[id] = t
	}
	for s, t := range p.Registered {
		m.registered[s] = t
	}
	if m.ground != nil {
		// a ground command is applied at most once, even if the tree is not restored
		m.ground.seq = p.GroundSeq
		m.ground.unacked = append([]wire.GroundReceipt(nil), p.GroundUnacked...)
	}
	if m.spire != nil && len(p.SpireRemoved) > 0 {
		m.spire.mu.Lock()
		for id, es := range p.SpireRemoved {
			m.spire.removed[id] = es
		}
		m.spire.mu.Unlock()
	}

	tree := vcer.NewTree()
	for _, i := range p.Live {
		tree.Apply(vcer.Op{Leaf: i.Leaf})
	}
	if tree.Root() != p.Root {
		log.Printf("state %s: rebuilt root %s.. != saved %s..: revocation lists restored, tree starts empty (new epoch)",
			path, short(tree.Root()), short(p.Root))
		return fmt.Sprintf("revocation lists only (%d revoked IDs, %d revoked certificates)", len(m.revokedIDs), len(m.revokedLeaves)), nil
	}
	m.tree, m.epoch, m.seq, m.lastRevoke = tree, p.Epoch, p.Seq, p.LastRevoke
	m.trimmed = p.Seq // no update history: members that are behind resync
	for _, i := range p.Live {
		m.live[i.Leaf] = i
	}
	for id, l := range p.Current {
		if _, ok := m.live[l]; ok {
			m.current[id] = l
		}
	}
	m.root = m.sign()
	return fmt.Sprintf("epoch %s at update #%d (%d leaves, %d revoked IDs, %d revoked certificates, saved %s)",
		m.epoch, m.seq, len(m.live), len(m.revokedIDs), len(m.revokedLeaves), p.Saved.Format(time.RFC3339)), nil
}
