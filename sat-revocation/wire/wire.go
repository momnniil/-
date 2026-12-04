// Package wire defines the messages exchanged between the Leader's
// smt-manager and the member satellites (TANET §3.3), plus the Leader's
// signature on every SMT root.
package wire

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"satrev/vcer"
)

// SignedRoot is an SMT root signed by the Leader. Epoch changes whenever the
// smt-manager restarts with an empty tree, so members know to re-register.
//
// LastRevoke is the seq of the newest update at or before Seq that removed a
// still-valid certificate ("revoke" or "rotate-out"). It is signed together
// with the root, so a member that jumps over updates (resync, registration
// response, heartbeat) still learns that such a removal happened and stops
// accepting roots older than it.
type SignedRoot struct {
	Epoch      string `json:"epoch"`
	Seq        uint64 `json:"seq"`
	Root       string `json:"root"`
	LastRevoke uint64 `json:"last_revoke"`
	Time       int64  `json:"time_ms"`
	Sig        []byte `json:"sig"`
}

func (r SignedRoot) message() []byte {
	return []byte(fmt.Sprintf("smt-root|%s|%d|%s|%d|%d", r.Epoch, r.Seq, r.Root, r.LastRevoke, r.Time))
}

// Sign signs the root with the Leader key.
func (r *SignedRoot) Sign(k ed25519.PrivateKey) { r.Sig = ed25519.Sign(k, r.message()) }

// Verify checks the Leader signature.
func (r SignedRoot) Verify(pub ed25519.PublicKey) bool {
	return len(r.Sig) == ed25519.SignatureSize && ed25519.Verify(pub, r.message(), r.Sig)
}

// Update is one single-change update package: the new signed root plus the
// changed leaf and its post-change PoI.
type Update struct {
	Root     SignedRoot  `json:"root"`
	Change   vcer.Change `json:"change"`
	SpiffeID string      `json:"spiffe_id"`
	Serial   string      `json:"serial"`
	Reason   string      `json:"reason"`           // register | rotate-out | revoke | expire
	Detail   string      `json:"detail,omitempty"` // why, e.g. "SPIRE: agent banned"
}

// StreamMsg is one line of the update stream (newline-delimited JSON).
type StreamMsg struct {
	Update    *Update     `json:"update,omitempty"`
	Heartbeat *SignedRoot `json:"heartbeat,omitempty"` // current root, sent periodically
	Resync    bool        `json:"resync,omitempty"`    // requested history no longer available
}

// RegisterRequest registers a freshly issued SVID. Sig is made with the
// SVID's own private key over RegisterDigest, proving possession.
type RegisterRequest struct {
	Chain  [][]byte `json:"chain"` // DER: leaf first, then intermediates
	TimeMs int64    `json:"time_ms"`
	Sig    []byte   `json:"sig"`
}

// RegisterDigest is the SHA-256 digest signed for a registration.
func RegisterDigest(leaf string, timeMs int64) [32]byte {
	return sha256.Sum256([]byte(fmt.Sprintf("smt-register|%s|%d", leaf, timeMs)))
}

// ProofResponse returns a leaf's current PoI against a signed root.
type ProofResponse struct {
	Leaf  string     `json:"leaf"`
	Proof vcer.PoI   `json:"proof"`
	Root  SignedRoot `json:"root"`
	Live  bool       `json:"live"`
}

// RevokeRequest revokes one certificate (Leaf) or a whole identity
// (SpiffeID: its current certificate plus every future one).
type RevokeRequest struct {
	Leaf     string `json:"leaf,omitempty"`
	SpiffeID string `json:"spiffe_id,omitempty"`
}

// LeafInfo describes one certificate in the tree.
type LeafInfo struct {
	Leaf       string    `json:"leaf"`
	Kind       string    `json:"kind"` // "agent" or "workload"
	SpiffeID   string    `json:"spiffe_id"`
	Serial     string    `json:"serial"`
	NotBefore  time.Time `json:"not_before"`
	NotAfter   time.Time `json:"not_after"`
	Registered time.Time `json:"registered"`
	// where SPIRE issued it (workload SVIDs, from the server's issuance log)
	EntryID  string `json:"entry_id,omitempty"`
	AgentID  string `json:"agent_id,omitempty"` // agent that requested the workload SVID
	Revision int64  `json:"entry_revision,omitempty"`
	// why it left the tree (revoked leaves only)
	RevokedWhy string `json:"revoked_why,omitempty"`
}

// State is the Leader's view, served at /v1/state and written to telemetry.
type State struct {
	Root          SignedRoot    `json:"root"`
	Leaves        []LeafInfo    `json:"leaves"`
	RevokedIDs    []string      `json:"revoked_ids"`
	RevokedLeaves []LeafInfo    `json:"revoked_leaves"`
	Updates       int           `json:"updates"`
	Spire         *SpireStatus  `json:"spire,omitempty"`
	Ground        *GroundStatus `json:"ground,omitempty"`      // ground-ctl uplink (nil: not configured)
	StateFile     string        `json:"state_file,omitempty"`  // where the Leader persists this state ("" = memory only)
	StateError    string        `json:"state_error,omitempty"` // last failure writing it
}

// SpireStatus is smt-manager's view of the nestedA SPIRE server it mirrors.
type SpireStatus struct {
	LastSync     time.Time `json:"last_sync"`  // last full snapshot (agent list + entry show)
	Agents       int       `json:"agents"`     // attested agents
	Banned       []string  `json:"banned"`     // banned agents
	Entries      int       `json:"entries"`    // registration entries
	Events       int       `json:"events"`     // SPIRE changes seen in the server log
	LastEvent    string    `json:"last_event"` // e.g. "BanAgent spiffe://..."
	LastError    string    `json:"last_error,omitempty"`
	Suspended    []string  `json:"suspended"`    // workload IDs whose entries smt-manager removed (identity revoked)
	Unregistered []Issued  `json:"unregistered"` // issued by SPIRE but not (yet) in the tree
}

// Issued is an SVID SPIRE issued that has not been registered in the tree.
type Issued struct {
	Kind     string    `json:"kind"`
	SpiffeID string    `json:"spiffe_id"`
	Serial   string    `json:"serial"`
	EntryID  string    `json:"entry_id,omitempty"`
	AgentID  string    `json:"agent_id,omitempty"`
	Issued   time.Time `json:"issued"`
	NotAfter time.Time `json:"not_after"`
}

// GenerateKeys writes leader.key (private seed) and leader.pub into dir.
func GenerateKeys(dir string) error { return GenerateKeyPair(dir, "leader") }

// GenerateKeyPair writes <name>.key (private seed, 0600) and <name>.pub into dir.
func GenerateKeyPair(dir, name string) error {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dir, name+".key"), []byte(hex.EncodeToString(priv.Seed())+"\n"), 0600); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, name+".pub"), []byte(hex.EncodeToString(pub)+"\n"), 0644)
}

// LoadPrivateKey reads leader.key.
func LoadPrivateKey(path string) (ed25519.PrivateKey, error) {
	b, err := readHex(path, ed25519.SeedSize)
	if err != nil {
		return nil, err
	}
	return ed25519.NewKeyFromSeed(b), nil
}

// LoadPublicKey reads leader.pub.
func LoadPublicKey(path string) (ed25519.PublicKey, error) {
	b, err := readHex(path, ed25519.PublicKeySize)
	return ed25519.PublicKey(b), err
}

func readHex(path string, n int) ([]byte, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	b, err := hex.DecodeString(strings.TrimSpace(string(raw)))
	if err != nil || len(b) != n {
		return nil, fmt.Errorf("%s: expected %d hex-encoded bytes", path, n)
	}
	return b, nil
}

// WriteJSONFile writes data atomically (write + rename) so readers never see
// a partial file.
func WriteJSONFile(path string, data []byte) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0644); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
