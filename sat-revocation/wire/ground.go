package wire

// Ground-issued revocation (ground-ctl).
//
// The ground station cannot reach the Leader whenever the Leader satellite is
// below the horizon. A revocation decided on the ground is therefore queued
// at the ground station as a GroundCommand signed with the ground key, and
// the Leader's smt-manager fetches the queue itself whenever the ground link
// is up (during a pass). It checks the ground signature, applies the
// commands strictly in sequence order, and answers each with a GroundReceipt
// signed with the Leader key, so the ground knows what was applied, when, and
// at which root seq.
//
//	ground operator --(admin socket)--> ground-ctl queue (signed, numbered)
//	smt-manager --GET /v1/uplink?after=N--> ground-ctl       (during a pass)
//	smt-manager --POST /v1/ack {receipts}--> ground-ctl      (same or a later pass)
//
// Seq numbers start at 1 and have no gaps. The Leader applies seq N+1 only
// after N, so a command lost or held back on the link (or by someone on it)
// blocks the ones after it instead of being skipped: an "unrevoke" can never
// overtake the "revoke" queued before it.

import (
	"crypto/ed25519"
	"encoding/json"
)

// Ground command actions.
const (
	GroundRevoke   = "revoke"   // Leaf: one certificate; SpiffeID: an identity (like admin revoke)
	GroundUnrevoke = "unrevoke" // SpiffeID only (like admin unrevoke)
)

// Ground receipt results.
const (
	ReceiptApplied  = "applied"  // the Leader made the change
	ReceiptNoop     = "no-op"    // nothing to change (e.g. certificate already gone from the tree)
	ReceiptRejected = "rejected" // malformed or outside the Leader's group; never applied
	ReceiptExpired  = "expired"  // reached the Leader after its Expires time; not applied
)

// GroundCommand is one revocation order signed by the ground station.
type GroundCommand struct {
	Seq      uint64 `json:"seq"`
	Action   string `json:"action"`
	SpiffeID string `json:"spiffe_id,omitempty"`
	Leaf     string `json:"leaf,omitempty"`
	Note     string `json:"note,omitempty"`
	Issued   int64  `json:"issued_ms"`
	Expires  int64  `json:"expires_ms"` // the Leader does not apply it after this time (0 = never)
	Sig      []byte `json:"sig,omitempty"`
}

func (c GroundCommand) message() []byte {
	c.Sig = nil
	b, _ := json.Marshal(c) // field order is fixed: deterministic
	return append([]byte("ground-cmd|"), b...)
}

// Sign signs the command with the ground key.
func (c *GroundCommand) Sign(k ed25519.PrivateKey) { c.Sig = ed25519.Sign(k, c.message()) }

// Verify checks the ground signature.
func (c GroundCommand) Verify(pub ed25519.PublicKey) bool {
	return len(c.Sig) == ed25519.SignatureSize && ed25519.Verify(pub, c.message(), c.Sig)
}

// Request is the Leader admin request equivalent to the command.
func (c GroundCommand) Request() RevokeRequest {
	return RevokeRequest{Leaf: c.Leaf, SpiffeID: c.SpiffeID}
}

// GroundReceipt is the Leader's signed answer to one GroundCommand.
type GroundReceipt struct {
	Seq     uint64 `json:"seq"`
	Result  string `json:"result"`
	Detail  string `json:"detail,omitempty"`
	RootSeq uint64 `json:"root_seq"` // the Leader's SMT seq after handling it
	Time    int64  `json:"time_ms"`  // when the Leader handled it
	Sig     []byte `json:"sig,omitempty"`
}

func (r GroundReceipt) message() []byte {
	r.Sig = nil
	b, _ := json.Marshal(r)
	return append([]byte("ground-ack|"), b...)
}

// Sign signs the receipt with the Leader key.
func (r *GroundReceipt) Sign(k ed25519.PrivateKey) { r.Sig = ed25519.Sign(k, r.message()) }

// Verify checks the Leader signature.
func (r GroundReceipt) Verify(pub ed25519.PublicKey) bool {
	return len(r.Sig) == ed25519.SignatureSize && ed25519.Verify(pub, r.message(), r.Sig)
}

// UplinkResponse answers GET /v1/uplink?after=N: the queued commands with
// seq > N in order, and the highest seq up to which the ground holds a
// receipt for every command (the Leader drops receipts at or below it).
//
// Proof is the Leader's own receipt for AckedThrough. A Leader that lost its
// saved state (so it asks for after=0 again) checks it with its own key and
// continues after that seq instead of applying old commands a second time.
type UplinkResponse struct {
	Commands     []GroundCommand `json:"commands"`
	AckedThrough uint64          `json:"acked_through"`
	Proof        *GroundReceipt  `json:"proof,omitempty"`
}

// AckRequest is POST /v1/ack.
type AckRequest struct {
	Receipts []GroundReceipt `json:"receipts"`
}

// GroundStatus is the Leader's view of the ground uplink (State.Ground).
type GroundStatus struct {
	URL         string         `json:"url"`
	LastContact int64          `json:"last_contact_ms,omitempty"` // last successful uplink fetch
	LastError   string         `json:"last_error,omitempty"`
	LastSeq     uint64         `json:"last_seq"` // highest ground command seq handled
	Unacked     int            `json:"unacked"`  // receipts not yet confirmed by the ground
	Last        *GroundReceipt `json:"last,omitempty"`
}
