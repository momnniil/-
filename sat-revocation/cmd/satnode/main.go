// Command satnode runs on every member satellite next to its spire-agent
// (same network and PID namespace). It covers the Agent and Workload layers
// of TANET §3.2/§3.3:
//
//   - agent role (root): reads the spire-agent's own Agent-SVID and key from
//     the agent data directory and registers H(Agent-SVID) as a leaf
//   - workload role (uid 1001, started by the supervisor): gets the Workload
//     SVID from the local Workload API and registers H(Workload-SVID)
//   - both roles follow the Leader's update stream over the ISL and keep
//     their own PoI current locally (vcer.ApplyChange); on a gap or mismatch
//     they fetch the full PoI from the Leader (no peer repair)
//   - the workload role runs mTLS with the other satellites: after the
//     SPIFFE handshake both sides exchange PoIs and accept the peer only if
//     its certificate's PoI matches a current signed root (revocation check)
//
// Without -role, satnode is the supervisor: it runs the agent role itself
// (when -agent-data is set) and starts the workload role as uid 1001.
package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/spiffe/go-spiffe/v2/bundle/x509bundle"
	"github.com/spiffe/go-spiffe/v2/spiffeid"
	"github.com/spiffe/go-spiffe/v2/svid/x509svid"
	"github.com/spiffe/go-spiffe/v2/workloadapi"

	"satrev/vcer"
	"satrev/wire"
)

var (
	role       = flag.String("role", "", "agent | workload (empty: supervisor)")
	name       = flag.String("name", "agent1", "satellite name")
	socket     = flag.String("socket", "unix:///opt/spire/sockets/workload_api.sock", "Workload API address")
	agentData  = flag.String("agent-data", "", "spire-agent data directory (agent-data.json, keys.json)")
	manager    = flag.String("manager", "https://nestedA-server:9090", "Leader smt-manager URL (https: mTLS with this role's SVID; http: plain)")
	managerID  = flag.String("manager-id", "spiffe://example.org/leader/smt-manager", "SPIFFE ID the Leader's member API must present (https)")
	pubPath    = flag.String("leader-pub", "leader.pub", "Leader public key")
	telemetry  = flag.String("telemetry", "", "directory for status JSON files (optional)")
	peers      = flag.String("peers", "", "comma-separated satellite names to run mTLS with (workload role)")
	mtlsPort   = flag.Int("mtls-port", 8443, "mTLS port of the workload service")
	mtlsEvery  = flag.Duration("mtls-every", 20*time.Second, "interval between mTLS rounds")
	workloadID = flag.Int("workload-uid", 1001, "uid for the workload role (supervisor)")
	probePeer  = flag.String("peer", "agent1", "probe/check: the peer satellite")
	ctlPath    = flag.String("ctl", "/run/satnode/ctl.sock", "workload role's local control socket (check)")
	maxSilence = flag.Duration("max-leader-silence", 30*time.Second,
		"reject every peer after this long without a verified message from the Leader (fail-closed; 0 = never)")
)

func main() {
	flag.Parse()
	switch *role {
	case "":
		supervise()
	case "agent", "workload":
		run(*role)
		select {}
	case "probe":
		os.Exit(runProbe())
	case "check":
		os.Exit(runCheck())
	default:
		log.Fatalf("unknown role %q", *role)
	}
}

// supervise runs the agent role in-process (root can read the agent's key)
// and keeps the workload role running as an unprivileged child process.
func supervise() {
	if *agentData != "" {
		go run("agent")
	}
	// directory for the workload role's control socket, owned by its uid only
	ctlDir := filepath.Dir(*ctlPath)
	if err := os.MkdirAll(ctlDir, 0700); err == nil {
		os.Chown(ctlDir, *workloadID, *workloadID)
		os.Chmod(ctlDir, 0700)
	}
	for {
		args := append([]string{"-role", "workload"}, os.Args[1:]...)
		cmd := exec.Command(os.Args[0], args...)
		cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
		uid := uint32(*workloadID)
		cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uid, Gid: uid}}
		err := cmd.Run()
		log.Printf("%s workload role exited: %v (restarting)", *name, err)
		time.Sleep(3 * time.Second)
	}
}

// ---- common node logic ----------------------------------------------------

type credential struct {
	certs []*x509.Certificate // leaf first
	key   crypto.Signer
}

type peerResult struct {
	OK         bool      `json:"ok"`
	Reason     string    `json:"reason"`
	PeerID     string    `json:"peer_id,omitempty"`
	PeerSerial string    `json:"peer_serial,omitempty"`
	At         time.Time `json:"at"`
}

type status struct {
	Name          string                 `json:"name"`
	Role          string                 `json:"role"`
	SpiffeID      string                 `json:"spiffe_id"`
	Serial        string                 `json:"serial"`
	NotAfter      time.Time              `json:"not_after"`
	Leaf          string                 `json:"leaf"`
	Registered    bool                   `json:"registered"`
	Revoked       bool                   `json:"revoked"`
	Note          string                 `json:"note,omitempty"`
	Root          wire.SignedRoot        `json:"root"`
	PoISiblings   int                    `json:"poi_siblings"`
	PoIValid      bool                   `json:"poi_valid"`
	Proof         vcer.PoI               `json:"proof"`
	Registrations int                    `json:"registrations"`
	Applied       int                    `json:"updates_applied"`
	Resyncs       int                    `json:"resyncs"`
	RevokeFloor   uint64                 `json:"revoke_floor"`
	LastUpdate    time.Time              `json:"last_update"`
	LastLeader    time.Time              `json:"last_leader"`       // last verified message from the Leader
	Written       time.Time              `json:"written"`           // when this status file was written
	LastLagMs     int64                  `json:"last_apply_lag_ms"` // Leader signed the root -> applied here
	MaxLagMs      int64                  `json:"max_apply_lag_ms"`  // over updates received live on the stream
	LastError     string                 `json:"last_error,omitempty"`
	Outbound      map[string]*peerResult `json:"mtls_outbound,omitempty"` // this satellite verifying peers it dialed
	Inbound       map[string]*peerResult `json:"mtls_inbound,omitempty"`  // this satellite verifying peers that dialed it
}

type node struct {
	role       string
	pub        ed25519.PublicKey
	http       *http.Client // Leader member API, short requests
	streamHTTP *http.Client // Leader member API, update stream (same transport)
	logp       string

	newCred chan *credential
	mine    atomic.Pointer[credential] // newest SVID of this role: the mTLS client certificate to the Leader

	mu      sync.Mutex
	cred    *credential // credential whose leaf is registered (and presented in mTLS)
	leaf    string
	poi     vcer.PoI
	root    wire.SignedRoot
	history []wire.SignedRoot // recent roots, newest last
	floor   uint64            // roots older than the last revocation/rotation are not accepted
	revoked map[string]string // leaves seen removed -> "revoked in update #N" / "rotated out in update #N"
	bundles *x509bundle.Set
	// last verified message (heartbeat, update, registration or resync
	// response) from the Leader; peers are rejected when it is too old
	lastLeader time.Time
	// when the current update stream connected
	streamStart time.Time
	st          status
	// resync requests, served by resyncWorker outside n.mu (see resyncLocked)
	resyncKick chan struct{}
}

func run(r string) *node {
	pub, err := wire.LoadPublicKey(*pubPath)
	if err != nil {
		log.Fatal(err)
	}
	n := &node{role: r, pub: pub,
		logp: fmt.Sprintf("%s/%s ", *name, r), newCred: make(chan *credential, 1), revoked: map[string]string{},
		resyncKick: make(chan struct{}, 1)}
	n.http, n.streamHTTP = n.leaderClients(*manager, *managerID)
	n.st.Name, n.st.Role = *name, r
	go n.resyncWorker()
	if r == "agent" {
		go n.watchAgentData(*agentData)
	} else {
		n.st.Outbound, n.st.Inbound = map[string]*peerResult{}, map[string]*peerResult{}
		go n.watchWorkloadAPI(*socket)
		go n.serveMTLS()
		go n.dialPeers()
		go n.serveControl(*ctlPath)
	}
	go n.registrar()
	go n.follow()
	go func() {
		for range time.Tick(5 * time.Second) {
			n.mu.Lock()
			n.writeStatusLocked()
			n.mu.Unlock()
		}
	}()
	return n
}

func (n *node) logf(format string, a ...any) { log.Printf(n.logp+format, a...) }

// offer hands a credential to the registrar, keeping only the newest. It
// never blocks: it is called with n.mu held (epoch change in handle), and the
// registrar may itself be waiting for n.mu inside register.
func (n *node) offer(c *credential) {
	n.mine.Store(c)
	for {
		select {
		case n.newCred <- c:
			return
		default:
		}
		select { // full: drop the older pending credential and try again
		case <-n.newCred:
		default:
		}
	}
}

// ---- credential sources ---------------------------------------------------

type watcher struct{ n *node }

func (w watcher) OnX509ContextUpdate(c *workloadapi.X509Context) {
	s := c.DefaultSVID()
	w.n.mu.Lock()
	w.n.bundles = c.Bundles
	w.n.mu.Unlock()
	w.n.logf("Workload API: SVID %s serial %X expires %s", s.ID, s.Certificates[0].SerialNumber, s.Certificates[0].NotAfter.UTC().Format("15:04:05"))
	w.n.offer(&credential{certs: s.Certificates, key: s.PrivateKey})
}

func (w watcher) OnX509ContextWatchError(err error) { w.n.logf("Workload API watch: %v", err) }

func (n *node) watchWorkloadAPI(addr string) {
	for {
		client, err := workloadapi.New(context.Background(), workloadapi.WithAddr(addr))
		if err == nil {
			err = client.WatchX509Context(context.Background(), watcher{n})
			client.Close()
		}
		n.logf("Workload API: %v (retrying)", err)
		time.Sleep(3 * time.Second)
	}
}

// watchAgentData polls the spire-agent's persisted state for its Agent-SVID.
func (n *node) watchAgentData(dir string) {
	last := ""
	for ; ; time.Sleep(5 * time.Second) {
		c, cas, err := loadAgentCredential(dir)
		if err != nil {
			n.setError("agent data: %v", err)
			continue
		}
		// the agent's trust bundle verifies the Leader's SVID (mTLS)
		if set, err := bundleSet(c.certs[0], cas); err == nil {
			n.mu.Lock()
			n.bundles = set
			n.mu.Unlock()
		} else {
			n.setError("agent data: %v", err)
		}
		leaf := vcer.LeafHash(c.certs[0].Raw)
		if leaf != last {
			last = leaf
			n.logf("Agent-SVID %s serial %X expires %s", c.certs[0].URIs[0], c.certs[0].SerialNumber, c.certs[0].NotAfter.UTC().Format("15:04:05"))
			n.offer(c)
		}
	}
}

// loadAgentCredential reads agent-data.json (Agent-SVID chain and trust
// bundle) and keys.json (disk KeyManager), picking the key that matches the
// SVID.
func loadAgentCredential(dir string) (*credential, []*x509.Certificate, error) {
	var data struct {
		SVID   [][]byte `json:"svid"`
		Bundle [][]byte `json:"bundle"`
	}
	var keys struct {
		Keys map[string][]byte `json:"keys"`
	}
	if err := readJSON(filepath.Join(dir, "agent-data.json"), &data); err != nil {
		return nil, nil, err
	}
	if err := readJSON(filepath.Join(dir, "keys.json"), &keys); err != nil {
		return nil, nil, err
	}
	if len(data.SVID) == 0 {
		return nil, nil, errors.New("no Agent-SVID yet")
	}
	c := &credential{}
	for _, der := range data.SVID {
		if b, _ := pem.Decode(der); b != nil { // spire-agent stores each certificate as PEM
			der = b.Bytes
		}
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			return nil, nil, err
		}
		c.certs = append(c.certs, cert)
	}
	want, _ := x509.MarshalPKIXPublicKey(c.certs[0].PublicKey)
	for _, der := range keys.Keys {
		k, err := x509.ParsePKCS8PrivateKey(der)
		if err != nil {
			continue
		}
		s, ok := k.(crypto.Signer)
		if !ok {
			continue
		}
		if got, _ := x509.MarshalPKIXPublicKey(s.Public()); bytes.Equal(got, want) {
			c.key = s
			return c, parsePEMOrDER(data.Bundle), nil
		}
	}
	return nil, nil, errors.New("no key matches the Agent-SVID")
}

// parsePEMOrDER parses certificates stored one per entry, PEM or DER
// (spire-agent stores PEM); unparsable entries are skipped.
func parsePEMOrDER(entries [][]byte) []*x509.Certificate {
	var out []*x509.Certificate
	for _, der := range entries {
		if b, _ := pem.Decode(der); b != nil {
			der = b.Bytes
		}
		if c, err := x509.ParseCertificate(der); err == nil {
			out = append(out, c)
		}
	}
	return out
}

func readJSON(path string, v any) error {
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	return json.Unmarshal(b, v)
}

// ---- registration ---------------------------------------------------------

func (n *node) registrar() {
	var pending *credential
	retry := time.NewTimer(time.Hour)
	for {
		select {
		case c := <-n.newCred:
			pending = c
		case <-retry.C:
		}
		if pending == nil {
			continue
		}
		err := n.register(pending)
		switch {
		case err == nil:
			pending = nil
			retry.Reset(time.Hour)
		case errors.Is(err, errRejected):
			retry.Reset(30 * time.Second) // revoked: retry slowly (it may be unrevoked)
		default:
			retry.Reset(3 * time.Second)
		}
	}
}

var errRejected = errors.New("rejected by Leader")

func (n *node) register(c *credential) error {
	leafCert := c.certs[0]
	leaf := vcer.LeafHash(leafCert.Raw)
	t := time.Now().UnixMilli()
	digest := wire.RegisterDigest(leaf, t)
	sig, err := c.key.Sign(rand.Reader, digest[:], crypto.SHA256)
	if err != nil {
		return err
	}
	req := wire.RegisterRequest{TimeMs: t, Sig: sig}
	for _, cert := range c.certs {
		req.Chain = append(req.Chain, cert.Raw)
	}
	body, _ := json.Marshal(req)
	resp, err := n.http.Post(*manager+"/v1/register", "application/json", bytes.NewReader(body))
	if err != nil {
		n.setError("register: %v", err)
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		msg, _ := io.ReadAll(resp.Body)
		n.mu.Lock()
		n.st.Note = fmt.Sprintf("registration of serial %X refused: %s", leafCert.SerialNumber, bytes.TrimSpace(msg))
		if resp.StatusCode == http.StatusForbidden {
			n.st.Revoked = true
		}
		n.writeStatusLocked()
		n.mu.Unlock()
		n.logf("register serial %X refused: %s", leafCert.SerialNumber, bytes.TrimSpace(msg))
		if resp.StatusCode == http.StatusServiceUnavailable {
			return fmt.Errorf("Leader not ready: %s", msg) // retried every 3 s
		}
		return fmt.Errorf("%w: %s", errRejected, msg)
	}
	var pr wire.ProofResponse
	if err := json.NewDecoder(resp.Body).Decode(&pr); err != nil {
		return err
	}
	if !pr.Root.Verify(n.pub) || pr.Leaf != leaf || !vcer.Verify(pr.Root.Root, leaf, pr.Proof) {
		n.setError("register: invalid response from Leader")
		return errors.New("invalid register response")
	}

	n.mu.Lock()
	defer n.mu.Unlock()
	if n.root.Epoch != pr.Root.Epoch {
		n.history, n.floor, n.revoked = nil, 0, map[string]string{}
	}
	n.lastLeader = time.Now()
	n.cred, n.leaf = c, leaf
	n.st.SpiffeID, n.st.Serial = leafCert.URIs[0].String(), fmt.Sprintf("%032X", leafCert.SerialNumber)
	n.st.NotAfter, n.st.Leaf = leafCert.NotAfter, leaf
	n.st.Registered, n.st.Revoked, n.st.Note = true, false, ""
	n.st.Registrations++
	if n.root.Epoch == pr.Root.Epoch && pr.Root.Seq < n.root.Seq {
		n.resyncLocked("stream ahead of registration")
	} else {
		// may jump over updates the stream has not delivered yet; the signed
		// LastRevoke in pr.Root still raises the floor past any revocation
		n.poi = pr.Proof
		n.setRootLocked(pr.Root)
	}
	n.logf("registered serial %s leaf %s.. at update #%d root %s..", n.st.Serial, leaf[:16], n.root.Seq, short(n.root.Root))
	n.writeStatusLocked()
	return nil
}

// setRootLocked records a new current root. Every root carries the seq of
// the Leader's newest revocation (signed), so however the member got here
// (next update, resync, registration jump) roots older than that revocation
// stop being accepted.
func (n *node) setRootLocked(r wire.SignedRoot) {
	n.root = r
	n.history = append(n.history, r)
	if len(n.history) > 64 {
		n.history = n.history[len(n.history)-64:]
	}
	n.raiseFloorLocked(r.LastRevoke)
}

func (n *node) raiseFloorLocked(seq uint64) {
	if seq > n.floor {
		n.floor = seq
	}
	n.st.RevokeFloor = n.floor
}

// ---- update stream (Leader -> member over the ISL) ------------------------

func (n *node) follow() {
	for {
		n.mu.Lock()
		ready, since, epoch := n.leaf != "", n.root.Seq, n.root.Epoch
		n.mu.Unlock()
		if !ready {
			time.Sleep(time.Second)
			continue
		}
		err := n.stream(since, epoch)
		n.logf("update stream ended: %v (reconnecting)", err)
		time.Sleep(2 * time.Second)
	}
}

func (n *node) stream(since uint64, epoch string) error {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	u := fmt.Sprintf("%s/v1/updates?since=%d&epoch=%s", *manager, since, url.QueryEscape(epoch))
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	resp, err := n.streamHTTP.Do(req) // no overall timeout: long-lived stream
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	n.mu.Lock()
	n.streamStart = time.Now()
	n.mu.Unlock()

	alive := make(chan struct{}, 1) // heartbeats arrive every 10s; silence = link down
	go func() {
		t := time.NewTimer(35 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-alive:
				t.Reset(35 * time.Second)
			case <-t.C:
				cancel()
				return
			case <-ctx.Done():
				return
			}
		}
	}()

	sc := bufio.NewScanner(resp.Body)
	sc.Buffer(make([]byte, 64*1024), 1<<20)
	for sc.Scan() {
		select {
		case alive <- struct{}{}:
		default:
		}
		var msg wire.StreamMsg
		if err := json.Unmarshal(sc.Bytes(), &msg); err != nil {
			return err
		}
		n.handle(msg)
	}
	if err := sc.Err(); err != nil {
		return err
	}
	return io.EOF
}

func (n *node) handle(msg wire.StreamMsg) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if hb := msg.Heartbeat; hb != nil {
		if !hb.Verify(n.pub) {
			n.st.LastError = "heartbeat with bad Leader signature ignored"
			return
		}
		n.lastLeader = time.Now()
		if hb.Epoch != n.root.Epoch {
			n.epochChangedLocked(hb.Epoch)
			return
		}
		switch {
		case msg.Resync:
			// the resync runs without the lock: until it is applied, roots older
			// than a revocation the heartbeat announces are no longer accepted
			n.raiseFloorLocked(hb.LastRevoke)
			n.resyncLocked("Leader no longer has the missed updates")
		case hb.LastRevoke > n.root.Seq:
			// a revocation we have not applied: stop accepting our older roots
			// right away (fail closed even if the resync below fails)
			n.raiseFloorLocked(hb.LastRevoke)
			n.resyncLocked(fmt.Sprintf("missed revocation #%d", hb.LastRevoke))
		case hb.Seq > n.root.Seq && time.Since(time.UnixMilli(hb.Time)) > 5*time.Second:
			n.resyncLocked(fmt.Sprintf("missed updates %d..%d", n.root.Seq+1, hb.Seq))
		}
		return
	}
	u := msg.Update
	if u == nil || n.leaf == "" {
		return
	}
	if !u.Root.Verify(n.pub) || u.Root.Epoch != n.root.Epoch {
		n.st.LastError = "update with bad signature/epoch ignored"
		return
	}
	n.lastLeader = time.Now()
	switch {
	case u.Root.Seq <= n.root.Seq:
		return // already reflected
	case u.Root.Seq != n.root.Seq+1:
		// same as for heartbeats: a skipped revocation (signed into u.Root)
		// raises the floor right away, the resync runs without the lock
		n.raiseFloorLocked(u.Root.LastRevoke)
		n.resyncLocked(fmt.Sprintf("gap %d -> %d", n.root.Seq, u.Root.Seq))
		return
	}
	if err := vcer.ApplyChange(n.leaf, &n.poi, u.Change); err != nil {
		n.resyncLocked("apply failed: " + err.Error())
		return
	}
	// only explains rejections; the floor comes from u.Root.LastRevoke
	switch {
	case u.Change.Revoked && u.Reason == "revoke":
		n.revoked[u.Change.Leaf] = fmt.Sprintf("revoked in update #%d", u.Root.Seq)
	case u.Change.Revoked && u.Reason == "rotate-out":
		n.revoked[u.Change.Leaf] = fmt.Sprintf("replaced by a newer SVID (rotated out) in update #%d", u.Root.Seq)
	}
	n.setRootLocked(u.Root)
	n.st.Applied++
	n.st.LastUpdate = time.Now().UTC()
	n.st.LastLagMs = time.Since(time.UnixMilli(u.Root.Time)).Milliseconds()
	// only updates pushed live count; the backlog replayed right after a
	// (re)connection is old by definition
	if live := time.Since(n.streamStart) > 2*time.Second; live && n.st.LastLagMs > n.st.MaxLagMs {
		n.st.MaxLagMs = n.st.LastLagMs
	}
	if u.Change.Leaf == n.leaf && u.Change.Revoked {
		n.st.Revoked = true
		n.st.Note = "own certificate removed from the tree (" + u.Reason + ")"
		n.logf("own certificate removed: %s", u.Reason)
	} else if !n.st.Revoked && !vcer.Verify(n.root.Root, n.leaf, n.poi) {
		// (a revoked holder's leaf is no longer in the tree, nothing to resync)
		n.resyncLocked("PoI does not match new root")
		return
	}
	n.writeStatusLocked()
}

// resyncLocked asks for a full PoI resync from the Leader (no peer repair).
// It is called with n.mu held, so it only records the request: the HTTP
// request runs in resyncWorker without the lock, so a slow or unreachable
// Leader (client timeout 10 s) no longer stops peer checks, status writes and
// the update stream. Until the response is applied the satellite keeps its
// current root and floor, and checkLocked judges peers by the usual rules
// (callers raise the floor first when they know of a skipped revocation).
func (n *node) resyncLocked(why string) {
	n.st.Resyncs++
	n.logf("resync: %s", why)
	select {
	case n.resyncKick <- struct{}{}:
	default: // one is already pending (a nil channel in tests never takes it)
	}
}

// resyncWorker serves resync requests one at a time; requests that arrive
// while one is in flight are merged into a single follow-up resync.
func (n *node) resyncWorker() {
	for range n.resyncKick {
		n.resync()
	}
}

// resync fetches the full PoI for the current leaf without holding n.mu
// during the request, then applies it only if it still fits: same leaf (not
// re-registered meanwhile), same epoch, and a root not older than the one the
// satellite holds now (the stream may have moved on while unlocked).
func (n *node) resync() {
	n.mu.Lock()
	leaf := n.leaf
	n.mu.Unlock()
	if leaf == "" {
		return
	}
	var pr wire.ProofResponse
	var fail string
	resp, err := n.http.Get(*manager + "/v1/poi?leaf=" + leaf)
	if err != nil {
		fail = "resync: " + err.Error()
	} else {
		// the same checks as a registration response
		if json.NewDecoder(resp.Body).Decode(&pr) != nil || !pr.Root.Verify(n.pub) || pr.Leaf != leaf {
			fail = "resync: invalid response"
		}
		resp.Body.Close()
	}

	n.mu.Lock()
	defer n.mu.Unlock()
	if fail != "" {
		n.st.LastError = fail
		return
	}
	n.lastLeader = time.Now()
	if n.leaf != leaf {
		return // re-registered meanwhile: the registration response already set PoI and root
	}
	if pr.Root.Epoch != n.root.Epoch {
		n.epochChangedLocked(pr.Root.Epoch)
		return
	}
	if pr.Root.Seq < n.root.Seq {
		n.st.LastError = fmt.Sprintf("resync: Leader returned root #%d, older than ours #%d (ignored)", pr.Root.Seq, n.root.Seq)
		return
	}
	if pr.Live && !vcer.Verify(pr.Root.Root, leaf, pr.Proof) {
		n.st.LastError = "resync: PoI from the Leader does not match its root (ignored)"
		return
	}
	n.poi = pr.Proof
	n.setRootLocked(pr.Root) // skipped revocations are covered by pr.Root.LastRevoke
	if !pr.Live {
		n.st.Revoked = true
		n.st.Note = "own certificate is not in the tree"
	}
	n.writeStatusLocked()
}

// epochChangedLocked: the Leader started over with an empty tree.
func (n *node) epochChangedLocked(epoch string) {
	n.logf("Leader epoch changed (%s -> %s): re-registering", n.root.Epoch, epoch)
	n.leaf, n.root = "", wire.SignedRoot{}
	if n.cred != nil {
		n.offer(n.cred)
	}
}

// ---- mTLS between workloads with PoI exchange -----------------------------

// poiMsg is sent by both sides right after the TLS handshake.
type poiMsg struct {
	Epoch string   `json:"epoch"`
	Seq   uint64   `json:"seq"`
	Proof vcer.PoI `json:"proof"`
}

type verdict struct {
	Accept bool   `json:"accept"`
	Reason string `json:"reason"`
}

// tlsCert returns the registered SVID for a handshake and records its leaf
// in *sent (if not nil), so the PoI sent afterwards can be matched to it.
func (n *node) tlsCert(sent *string) (*tls.Certificate, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.cred == nil {
		return nil, errors.New("no registered SVID yet")
	}
	c := &tls.Certificate{PrivateKey: n.cred.key, Leaf: n.cred.certs[0]}
	for _, cert := range n.cred.certs {
		c.Certificate = append(c.Certificate, cert.Raw)
	}
	if sent != nil {
		*sent = n.leaf
	}
	return c, nil
}

// GetX509BundleForTrustDomain makes node an x509bundle.Source (Workload API bundles).
func (n *node) GetX509BundleForTrustDomain(td spiffeid.TrustDomain) (*x509bundle.Bundle, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.bundles == nil {
		return nil, errors.New("no trust bundle yet")
	}
	return n.bundles.GetX509BundleForTrustDomain(td)
}

// tlsConfig builds a per-connection config; sent receives the leaf of the
// certificate this side presents in the handshake.
func (n *node) tlsConfig(sent *string) *tls.Config {
	return &tls.Config{
		MinVersion:           tls.VersionTLS13,
		GetCertificate:       func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return n.tlsCert(sent) },
		GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) { return n.tlsCert(sent) },
		ClientAuth:           tls.RequireAnyClientCert,
		// standard chain checks are replaced by the SPIFFE X.509-SVID check below
		InsecureSkipVerify: true,
		VerifyPeerCertificate: func(raw [][]byte, _ [][]*x509.Certificate) error {
			id, _, err := x509svid.ParseAndVerify(raw, n)
			if err != nil {
				return err
			}
			if !strings.HasPrefix(id.String(), "spiffe://example.org/nestedA/") {
				return fmt.Errorf("unexpected peer %s", id)
			}
			return nil
		},
	}
}

// reasonRotated marks an exchange aborted because this side's own SVID was
// re-registered between the handshake and the PoI exchange.
const reasonRotated = "own SVID rotated during the handshake (PoI would not match it)"

// exchange runs the PoI exchange on an established mTLS connection and
// returns this side's verdict on the peer and the peer's verdict on us.
// sent must be the pointer given to tlsConfig for this connection.
func (n *node) exchange(conn *tls.Conn, sent *string) (mine, theirs verdict, peer *x509.Certificate) {
	conn.SetDeadline(time.Now().Add(10 * time.Second))
	if err := conn.Handshake(); err != nil {
		return verdict{Reason: "TLS handshake: " + err.Error()}, verdict{}, nil
	}
	peer = conn.ConnectionState().PeerCertificates[0]
	n.mu.Lock()
	if *sent != n.leaf { // our PoI now belongs to a different certificate than the one presented
		n.mu.Unlock()
		return verdict{Reason: reasonRotated}, verdict{}, peer
	}
	out := poiMsg{Epoch: n.root.Epoch, Seq: n.root.Seq, Proof: n.poi}
	n.mu.Unlock()
	enc, dec := json.NewEncoder(conn), json.NewDecoder(bufio.NewReader(conn))
	if err := enc.Encode(out); err != nil {
		return verdict{Reason: "send PoI: " + err.Error()}, verdict{}, peer
	}
	var in poiMsg
	if err := dec.Decode(&in); err != nil {
		return verdict{Reason: "receive PoI: " + err.Error()}, verdict{}, peer
	}
	mine = n.checkPeer(peer, in)
	enc.Encode(mine)
	dec.Decode(&theirs)
	return mine, theirs, peer
}

// checkPeer is the local revocation check (no query to Agent or Leader):
// rebuild the root from H(peer certificate) and the peer's PoI and compare it
// with this satellite's signed roots no older than the last revocation.
func (n *node) checkPeer(peer *x509.Certificate, in poiMsg) verdict {
	leaf := vcer.LeafHash(peer.Raw)
	deadline := time.Now().Add(3 * time.Second)
	for {
		n.mu.Lock()
		v, mySeq := n.checkLocked(leaf, in), n.root.Seq
		n.mu.Unlock()
		if v.Accept || in.Seq <= mySeq || time.Now().After(deadline) {
			return v
		}
		time.Sleep(200 * time.Millisecond) // peer is ahead: let our update stream catch up
	}
}

// checkLocked decides only by the PoI: the peer is accepted iff
// root(H(peer cert), peer PoI) equals one of our signed roots that is not
// older than the last revocation/rotation, and we have heard from the
// Leader recently (fail-closed: cut off from the Leader we cannot know about
// revocations, so we accept nobody). The revocation record only explains why.
func (n *node) checkLocked(leaf string, in poiMsg) verdict {
	if n.root.Epoch == "" || in.Epoch != n.root.Epoch {
		return verdict{Reason: "no common Leader root"}
	}
	if silent := time.Since(n.lastLeader); *maxSilence > 0 && silent > *maxSilence {
		return verdict{Reason: fmt.Sprintf("%s: no word from the Leader for %s, revocations may be missing",
			reasonSilent, silent.Truncate(time.Second))}
	}
	for i := len(n.history) - 1; i >= 0; i-- {
		r := n.history[i]
		if r.Seq < n.floor {
			break
		}
		if vcer.Verify(r.Root, leaf, in.Proof) {
			return verdict{Accept: true, Reason: fmt.Sprintf("PoI matches root #%d", r.Seq)}
		}
	}
	why := fmt.Sprintf("PoI rebuilds root %s.., matches no root since #%d", short(vcer.CalcPathRoot(leaf, in.Proof, 0, false)), n.floor)
	if what, ok := n.revoked[leaf]; ok {
		why += ": certificate " + what
	} else if in.Seq < n.floor && n.floor-in.Seq <= 3 {
		why += fmt.Sprintf(": %s (peer says root #%d)", reasonPeerBehind, in.Seq)
	}
	return verdict{Reason: why}
}

const (
	reasonSilent = "fail-closed"
	// the peer's PoI is for a root just before our floor: most likely an
	// honest peer that has not applied the newest update yet (one retry)
	reasonPeerBehind = "peer possibly not updated yet"
)

func (n *node) serveMTLS() {
	ln, err := net.Listen("tcp", fmt.Sprintf(":%d", *mtlsPort))
	if err != nil {
		n.logf("mTLS listen: %v", err)
		return
	}
	for {
		raw, err := ln.Accept()
		if err != nil {
			continue
		}
		go func(raw net.Conn) {
			sent := new(string)
			conn := tls.Server(raw, n.tlsConfig(sent))
			defer conn.Close()
			mine, _, peer := n.exchange(conn, sent)
			if mine.Reason == reasonRotated {
				return // not a verdict on the peer; the peer retries
			}
			key := ""
			if peer == nil {
				key = "unknown " + conn.RemoteAddr().String()
			}
			n.record(n.st.Inbound, peer, mine, key)
		}(raw)
	}
}

// dialOnce runs one outbound mTLS + PoI exchange with peer p.
func (n *node) dialOnce(p string) (mine, theirs verdict, peer *x509.Certificate) {
	addr := net.JoinHostPort("nestedA-"+p, fmt.Sprint(*mtlsPort))
	raw, err := net.DialTimeout("tcp", addr, 5*time.Second)
	if err != nil {
		return verdict{Reason: "dial: " + err.Error()}, verdict{}, nil
	}
	sent := new(string)
	conn := tls.Client(raw, n.tlsConfig(sent))
	defer conn.Close()
	return n.exchange(conn, sent)
}

func (n *node) dialPeers() {
	var list []string
	for _, p := range strings.Split(*peers, ",") {
		if p = strings.TrimSpace(p); p != "" && p != *name {
			list = append(list, p)
		}
	}
	sort.Strings(list)
	for range time.Tick(*mtlsEvery) {
		for _, p := range list {
			n.connectPeer(p)
		}
	}
}

// connectPeer runs one mTLS + PoI exchange with peer p (one retry if either
// side rotated its SVID mid-handshake), records it in mtls_outbound and
// returns the full result (used by the periodic rounds and by "check").
func (n *node) connectPeer(p string) checkResult {
	t0 := time.Now()
	mine, theirs, peer := n.dialOnce(p)
	// either side rotated its SVID mid-handshake (the peer then closes
	// without sending a PoI): one immediate retry
	if mine.Reason == reasonRotated || strings.HasPrefix(mine.Reason, "receive PoI") {
		mine, theirs, peer = n.dialOnce(p)
	}
	// one side's PoI was one update behind the other's floor (an update was
	// in flight during the exchange): retry once shortly after
	if strings.Contains(mine.Reason, reasonPeerBehind) || strings.Contains(theirs.Reason, reasonPeerBehind) {
		time.Sleep(500 * time.Millisecond)
		mine, theirs, peer = n.dialOnce(p)
	}
	res := checkResult{From: *name, To: p, Mine: mine, Theirs: theirs, Ms: time.Since(t0).Milliseconds()}
	n.mu.Lock()
	res.MySerial, res.MySeq, res.Floor = n.st.Serial, n.root.Seq, n.floor
	n.mu.Unlock()
	if peer == nil && !mine.Accept {
		n.recordName(p, mine)
		return res
	}
	if len(peer.URIs) > 0 {
		res.PeerID = peer.URIs[0].String()
	}
	res.PeerSerial = fmt.Sprintf("%032X", peer.SerialNumber)
	res.OK = mine.Accept && theirs.Accept
	if mine.Accept && !theirs.Accept {
		mine = verdict{Reason: "peer rejected us: " + theirs.Reason}
	}
	n.record(n.st.Outbound, peer, mine, p)
	return res
}

func (n *node) record(m map[string]*peerResult, peer *x509.Certificate, v verdict, key string) {
	r := &peerResult{OK: v.Accept, Reason: v.Reason, At: time.Now().UTC()}
	if peer != nil {
		if len(peer.URIs) > 0 {
			r.PeerID = peer.URIs[0].String()
		}
		r.PeerSerial = fmt.Sprintf("%032X", peer.SerialNumber)
	}
	if key == "" {
		key = r.PeerID
	}
	n.mu.Lock()
	if prev := m[key]; prev == nil || prev.OK != r.OK {
		n.logf("mTLS %s %s: %v (%s)", map[bool]string{true: "accept", false: "REJECT"}[r.OK], key, r.OK, r.Reason)
	}
	m[key] = r
	n.mu.Unlock()
}

func (n *node) recordName(p string, v verdict) {
	n.record(n.st.Outbound, nil, v, p)
}

// ---- status ---------------------------------------------------------------

func (n *node) setError(format string, a ...any) {
	n.mu.Lock()
	n.st.LastError = fmt.Sprintf(format, a...)
	n.writeStatusLocked()
	n.mu.Unlock()
}

func (n *node) writeStatusLocked() {
	n.st.Root = n.root
	n.st.Proof = n.poi
	n.st.PoISiblings = len(n.poi.Siblings)
	n.st.PoIValid = n.leaf != "" && vcer.Verify(n.root.Root, n.leaf, n.poi)
	n.st.LastLeader = n.lastLeader.UTC()
	n.st.Written = time.Now().UTC()
	if *telemetry == "" {
		return
	}
	file := *name + ".json"
	if n.role == "agent" {
		file = *name + "-agent.json"
	}
	b, _ := json.MarshalIndent(n.st, "", "  ")
	if err := wire.WriteJSONFile(filepath.Join(*telemetry, file), b); err != nil {
		n.logf("telemetry: %v", err)
	}
}

func short(h string) string {
	if len(h) < 16 {
		return "(empty)"
	}
	return h[:16]
}
