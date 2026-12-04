package main

// probe role: attack a peer workload with this satellite's real Workload SVID
// and crafted PoIs, to check that the peer's local revocation check accepts
// only a valid, current proof. Run inside a satnode container as uid 1001:
//
//	docker exec -u 1001 nested-spire-satnode3-1 /opt/sat/bin/satnode -role probe \
//	  -name agent3 -socket unix:///sockets/agent3/workload_api.sock \
//	  -manager https://nestedA-server:9090 -leader-pub /opt/sat/conf/leader.pub -peer agent1
//
// A member satellite cannot revoke anything: the probe first checks that the
// Leader's member API refuses /v1/revoke and /v1/unrevoke, then prints
// "READY|<leaf>" and waits until the Leader (its operator, via the admin
// socket) revokes this certificate, and finally replays the old PoI.
//
// Output: one line per check, "PROBE|<name>|<expect>|<got>|PASS/FAIL|<reason>",
// "READY|<leaf>" when it waits for the Leader, and
// "REVOKED|<unix ms>|<update seq>" once it sees its certificate revoked.

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/spiffe/go-spiffe/v2/workloadapi"

	"satrev/vcer"
	"satrev/wire"
)

func runProbe() int {
	pub, err := wire.LoadPublicKey(*pubPath)
	if err != nil {
		fmt.Println("ERROR|", err)
		return 2
	}
	xc, err := freshX509Context()
	if err != nil {
		fmt.Println("ERROR|Workload API:", err)
		return 2
	}
	s := xc.DefaultSVID()
	n := &node{pub: pub, logp: "probe ",
		bundles: xc.Bundles, cred: &credential{certs: s.Certificates, key: s.PrivateKey}, revoked: map[string]string{}}
	n.mine.Store(n.cred)
	n.http, _ = n.leaderClients(*manager, *managerID)
	leaf := vcer.LeafHash(s.Certificates[0].Raw)
	fmt.Printf("INFO|probe %s serial %032X leaf %s.. -> peer %s\n", s.ID, s.Certificates[0].SerialNumber, leaf[:16], *probePeer)

	own, err := n.fetchProof(leaf)
	if err != nil || !own.Live {
		fmt.Println("ERROR|own certificate is not live in the tree:", err)
		return 2
	}
	cur := poiMsg{Epoch: own.Root.Epoch, Seq: own.Root.Seq, Proof: own.Proof}
	fails := 0
	check := func(name string, msg poiMsg, wantAccept bool, peer ...string) {
		target := *probePeer
		if len(peer) > 0 {
			target = peer[0]
		}
		v := n.probe(target, msg)
		ok := v.Accept == wantAccept
		if !ok {
			fails++
		}
		fmt.Printf("PROBE|%s|%s|%s|%s|%s\n", name, map[bool]string{true: "accept", false: "reject"}[wantAccept],
			map[bool]string{true: "accept", false: "reject"}[v.Accept], map[bool]string{true: "PASS", false: "FAIL"}[ok], v.Reason)
	}

	// 1. valid certificate + its current PoI
	check("valid certificate with current PoI", cur, true)

	// 2. forged PoI: one sibling hash altered
	forged := poiMsg{Epoch: cur.Epoch, Seq: cur.Seq, Proof: cur.Proof.Clone()}
	if len(forged.Proof.Siblings) > 0 {
		b := []byte(forged.Proof.Siblings[0])
		b[0] ^= 1
		forged.Proof.Siblings[0] = string(b)
	}
	check("forged PoI (one sibling altered)", forged, false)

	// 3. a genuine PoI that belongs to another certificate
	if other := n.otherLeaf(leaf); other != "" {
		if op, err := n.fetchProof(other); err == nil {
			check("PoI of another certificate", poiMsg{Epoch: op.Root.Epoch, Seq: op.Root.Seq, Proof: op.Proof}, false)
		}
	}

	// 4. a member satellite must not be able to revoke or unrevoke
	for _, path := range []string{"/v1/revoke", "/v1/unrevoke"} {
		for _, req := range []wire.RevokeRequest{{Leaf: leaf}, {SpiffeID: s.ID.String()}} {
			body, _ := json.Marshal(req)
			got, why := "reject", ""
			resp, err := n.http.Post(*manager+path, "application/json", bytes.NewReader(body))
			if err != nil {
				why = err.Error()
			} else {
				why = fmt.Sprintf("HTTP %d", resp.StatusCode)
				if resp.StatusCode/100 == 2 {
					got = "accept"
				}
				resp.Body.Close()
			}
			ok := got == "reject"
			if !ok {
				fails++
			}
			what := "certificate"
			if req.SpiffeID != "" {
				what = "identity"
			}
			fmt.Printf("PROBE|member calls %s (%s) on the Leader|reject|%s|%s|%s\n", path, what, got,
				map[bool]string{true: "PASS", false: "FAIL"}[ok], why)
		}
	}
	if after, err := n.fetchProof(leaf); err != nil || !after.Live {
		fmt.Println("ERROR|own certificate left the tree after the member's revoke attempts")
		return 1
	}

	// 5. the Leader revokes this certificate; then replay the old PoI
	fmt.Printf("READY|%s\n", leaf)
	var revokedSeq uint64
	for deadline := time.Now().Add(90 * time.Second); ; time.Sleep(50 * time.Millisecond) {
		if pr, err := n.fetchProof(leaf); err == nil && !pr.Live {
			revokedSeq = pr.Root.Seq
			break
		}
		if time.Now().After(deadline) {
			fmt.Println("ERROR|the Leader did not revoke the certificate")
			return 2
		}
	}
	fmt.Printf("REVOKED|%d|%d\n", time.Now().UnixMilli(), revokedSeq)
	time.Sleep(time.Second) // the update reaches members in well under a second

	check("revoked certificate replaying its pre-revocation PoI", cur, false)
	if after, err := n.fetchProof(leaf); err == nil {
		check("revoked certificate with the post-revocation proof", poiMsg{Epoch: after.Root.Epoch, Seq: after.Root.Seq, Proof: after.Proof}, false)
	}
	// every other member must reject the replayed pre-revocation PoI too
	for _, p := range strings.Split(*peers, ",") {
		if p = strings.TrimSpace(p); p != "" && p != *name {
			check("replay of revoked certificate to "+p, cur, false, p)
		}
	}
	if fails > 0 {
		return 1
	}
	return 0
}

// freshX509Context returns the Workload API context once its SVID is far
// enough from rotation for the whole probe (a few seconds) to use it: the
// agent rotates at half of NotAfter-NotBefore, and SPIRE backdates NotBefore
// by 10 s, so a 30 s SVID is rotated about 10 s after it was issued. After a
// rotation the probe waits 2 s more so satnode has registered the new SVID.
func freshX509Context() (*workloadapi.X509Context, error) {
	deadline := time.Now().Add(90 * time.Second)
	for {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		xc, err := workloadapi.FetchX509Context(ctx, workloadapi.WithAddr(*socket))
		cancel()
		if err != nil {
			return nil, err
		}
		c := xc.DefaultSVID().Certificates[0]
		life := c.NotAfter.Sub(c.NotBefore)
		rotateAt := c.NotBefore.Add(life / 2)
		if time.Until(rotateAt) >= life/8 || time.Now().After(deadline) {
			return xc, nil
		}
		if d := time.Until(rotateAt); d > 0 {
			time.Sleep(d)
		}
		time.Sleep(2 * time.Second)
	}
}

func (n *node) fetchProof(leaf string) (wire.ProofResponse, error) {
	var pr wire.ProofResponse
	resp, err := n.http.Get(*manager + "/v1/poi?leaf=" + leaf)
	if err != nil {
		return pr, err
	}
	defer resp.Body.Close()
	if err := json.NewDecoder(resp.Body).Decode(&pr); err != nil {
		return pr, err
	}
	if !pr.Root.Verify(n.pub) {
		return pr, fmt.Errorf("bad Leader signature")
	}
	return pr, nil
}

// otherLeaf picks another live workload leaf from the Leader's state.
func (n *node) otherLeaf(mine string) string {
	resp, err := n.http.Get(*manager + "/v1/state")
	if err != nil {
		return ""
	}
	defer resp.Body.Close()
	var st wire.State
	if json.NewDecoder(resp.Body).Decode(&st) != nil {
		return ""
	}
	for _, l := range st.Leaves {
		if l.Leaf != mine && l.Kind == "workload" {
			return l.Leaf
		}
	}
	return ""
}

// probe performs one mTLS connection presenting msg and returns the peer's verdict.
func (n *node) probe(peer string, msg poiMsg) verdict {
	addr := net.JoinHostPort("nestedA-"+peer, fmt.Sprint(*mtlsPort))
	raw, err := net.DialTimeout("tcp", addr, 5*time.Second)
	if err != nil {
		return verdict{Reason: "dial: " + err.Error()}
	}
	conn := tls.Client(raw, n.tlsConfig(nil))
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(15 * time.Second))
	if err := conn.Handshake(); err != nil {
		return verdict{Reason: "TLS handshake: " + err.Error()}
	}
	enc, dec := json.NewEncoder(conn), json.NewDecoder(conn)
	if err := enc.Encode(msg); err != nil {
		return verdict{Reason: "send: " + err.Error()}
	}
	var in poiMsg
	if err := dec.Decode(&in); err != nil {
		return verdict{Reason: "receive: " + err.Error()}
	}
	enc.Encode(verdict{Accept: true, Reason: "probe does not judge"})
	var theirs verdict
	if err := dec.Decode(&theirs); err != nil {
		return verdict{Reason: "no verdict: " + err.Error()}
	}
	return theirs
}
