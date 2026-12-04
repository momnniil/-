package wire

import (
	"crypto/ed25519"
	"crypto/rand"
	"testing"
)

func TestSignedRootTamper(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	r := SignedRoot{Epoch: "e1", Seq: 15, Root: "abc", LastRevoke: 12, Time: 1}
	r.Sign(priv)
	if !r.Verify(pub) {
		t.Fatal("valid signature rejected")
	}
	for name, mod := range map[string]func(*SignedRoot){
		"seq":   func(x *SignedRoot) { x.Seq = 14 }, // replaying an older sequence number
		"root":  func(x *SignedRoot) { x.Root = "abd" },
		"epoch": func(x *SignedRoot) { x.Epoch = "e2" },
		// hiding a revocation from a member that jumps over updates
		"last_revoke": func(x *SignedRoot) { x.LastRevoke = 11 },
		"time":        func(x *SignedRoot) { x.Time = 2 },
		"sig":         func(x *SignedRoot) { x.Sig = append([]byte{}, x.Sig[:63]...) },
	} {
		c := r
		c.Sig = append([]byte{}, r.Sig...)
		mod(&c)
		if c.Verify(pub) {
			t.Errorf("tampered %s accepted", name)
		}
	}
	other, _, _ := ed25519.GenerateKey(rand.Reader)
	if r.Verify(other) {
		t.Error("signature accepted under another Leader key")
	}
}

func TestRegisterDigestBindsLeafAndTime(t *testing.T) {
	a := RegisterDigest("leaf", 1)
	if a == RegisterDigest("leaf", 2) || a == RegisterDigest("leaf2", 1) {
		t.Fatal("digest must change with leaf and timestamp")
	}
}

func TestGroundCommandAndReceiptTamper(t *testing.T) {
	gpub, gpriv, _ := ed25519.GenerateKey(rand.Reader)
	lpub, lpriv, _ := ed25519.GenerateKey(rand.Reader)
	c := GroundCommand{Seq: 3, Action: GroundRevoke, SpiffeID: "spiffe://example.org/nestedA/agent1/workload", Issued: 1, Expires: 2}
	c.Sign(gpriv)
	if !c.Verify(gpub) || c.Verify(lpub) {
		t.Fatal("ground command signature: valid one rejected or wrong key accepted")
	}
	for name, mod := range map[string]func(*GroundCommand){
		"seq":     func(x *GroundCommand) { x.Seq = 4 },
		"action":  func(x *GroundCommand) { x.Action = GroundUnrevoke },
		"id":      func(x *GroundCommand) { x.SpiffeID = "spiffe://example.org/nestedA/agent2/workload" },
		"leaf":    func(x *GroundCommand) { x.Leaf = "00" },
		"expires": func(x *GroundCommand) { x.Expires = 0 },
		"note":    func(x *GroundCommand) { x.Note = "x" },
	} {
		x := c
		mod(&x)
		if x.Verify(gpub) {
			t.Errorf("tampered command (%s) accepted", name)
		}
	}
	r := GroundReceipt{Seq: 3, Result: ReceiptApplied, RootSeq: 9, Time: 5}
	r.Sign(lpriv)
	if !r.Verify(lpub) || r.Verify(gpub) {
		t.Fatal("receipt signature: valid one rejected or wrong key accepted")
	}
	x := r
	x.Result = ReceiptRejected
	if x.Verify(lpub) {
		t.Error("tampered receipt accepted")
	}
	// a command signature is not a receipt signature (domain separation)
	if (GroundReceipt{Seq: 3, Sig: c.Sig}).Verify(gpub) {
		t.Error("command signature accepted as a receipt")
	}
}
