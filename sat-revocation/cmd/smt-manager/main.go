// Command smt-manager runs on the Leader satellite next to nestedA-server
// (TANET §3.1 "SPIRE Server" role for revocation). It keeps one SMT whose
// leaves are H(SVID) of the member satellites' live X.509-SVIDs and pushes
// one-change updates (signed root + changed leaf's PoI) to the members.
//
//	smt-manager keygen <dir>          write leader.key / leader.pub
//	smt-manager -listen :9090 -bundle bundle.pem -key leader.key [-telemetry dir]
//	smt-manager admin revoke|unrevoke|state ...   (run on the Leader, see admin.go)
//
// The member API is served over mTLS with SPIRE SVIDs on both sides (see
// mtls.go); -plain-http turns that off for testing.
//
// Member API (served on the ISL, reachable as nestedA-server:9090) — read
// and self-registration only, nothing here can revoke:
//
//	POST /v1/register   RegisterRequest -> ProofResponse   (new or rotated SVID)
//	GET  /v1/poi?leaf=  -> ProofResponse                   (full PoI resync)
//	GET  /v1/updates?since=N  newline-delimited StreamMsg  (push channel)
//	GET  /v1/state      State
//
// Leader admin API (unix socket inside the smt-manager container only,
// -admin-socket; never on the ISL):
//
//	POST /v1/revoke     RevokeRequest                      (certificate or identity)
//	POST /v1/unrevoke   {"spiffe_id": ...}
//	GET  /v1/state      State
//
// With -spire-socket/-spire-log the tree is kept in step with nestedA-server
// (see spire.go): SPIRE-side revocations (agent ban/evict, entry delete or
// change) revoke the matching leaves at once, identity revocations made here
// are applied to SPIRE (agent ban, entry removal) so it stops issuing, only
// SVIDs SPIRE currently stands behind may register, and SVIDs SPIRE issued
// that never reached the tree are listed in State.Spire.Unregistered.
package main

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"satrev/vcer"
	"satrev/wire"
)

const maxLog = 5000

type manager struct {
	mu            sync.Mutex
	tree          *vcer.Tree
	key           ed25519.PrivateKey
	epoch         string
	seq           uint64
	lastRevoke    uint64 // seq of the newest "revoke" update (signed into every root)
	root          wire.SignedRoot
	prefix        string                    // workload SPIFFE IDs of the Leader's group
	agentPrefix   string                    // agent SPIFFE IDs (must be issued by the Leader's intermediate CA)
	live          map[string]*wire.LeafInfo // leaf -> info
	current       map[string]string         // SPIFFE ID -> its newest live leaf
	newest        map[string]time.Time      // SPIFFE ID -> NotBefore of the newest certificate ever registered
	revokedIDs    map[string]time.Time
	revokedLeaves map[string]*wire.LeafInfo
	history       []wire.Update // history[i].Root.Seq == i+1+trimmed
	trimmed       uint64
	subs          map[chan wire.Update]struct{}
	telemetry     string
	registered    map[string]time.Time // serial (hex) of every SVID registered -> its NotAfter
	spire         *spireSync           // nil: SPIRE sync disabled
	statePath     string               // "" = state kept in memory only (see persist.go)
	stateErr      string               // last error writing the state file
	ground        *groundLink          // nil: no ground-ctl uplink (see ground.go)

	// trust bundle used to verify registrations; refreshed from nestedA-server
	// (refreshBundle) so a rotated root CA is accepted
	roots atomic.Pointer[x509.CertPool]

	// newest leader.json snapshot, written outside m.mu (telemetryWriter)
	telemetryCh chan []byte
}

func main() {
	if len(os.Args) == 3 && os.Args[1] == "keygen" {
		if err := wire.GenerateKeys(os.Args[2]); err != nil {
			log.Fatal(err)
		}
		fmt.Println("wrote", filepath.Join(os.Args[2], "leader.key"), "and leader.pub")
		return
	}
	if len(os.Args) >= 2 && os.Args[1] == "admin" {
		os.Exit(runAdminClient(os.Args[2:]))
	}
	listen := flag.String("listen", ":9090", "member API listen address (ISL)")
	adminSocket := flag.String("admin-socket", defaultAdminSocket, "Leader-only admin API (revoke/unrevoke) unix socket")
	bundle := flag.String("bundle", "bundle.pem", "trust bundle (PEM) used to verify registered SVIDs")
	keyPath := flag.String("key", "leader.key", "Leader signing key")
	prefix := flag.String("prefix", "spiffe://example.org/nestedA/", "workload SPIFFE IDs under this prefix may register")
	agentPrefix := flag.String("agent-prefix", "spiffe://example.org/spire/agent/", "agent SPIFFE IDs under this prefix may register (Agent-SVIDs)")
	telemetry := flag.String("telemetry", "", "directory for leader.json state snapshots (optional)")
	spireSocket := flag.String("spire-socket", "", "nestedA-server admin API socket (enables SPIRE sync)")
	spireLog := flag.String("spire-log", "", "nestedA-server log file (JSON, audit + DEBUG) followed for SPIRE changes")
	spireCLI := flag.String("spire-cli", "/opt/spire/bin/spire-server", "spire-server binary used for admin API calls")
	spireResync := flag.Duration("spire-resync", 10*time.Second, "full SPIRE snapshot + reconcile interval")
	spireLogMax := flag.Int64("spire-log-max", 64<<20, "truncate the followed log file beyond this size (bytes)")
	statePath := flag.String("state", "", "file the tree and revocation state are saved to and restored from (empty: memory only)")
	tlsID := flag.String("tls-id", "spiffe://example.org/leader/smt-manager", "SPIFFE ID of the Leader's member API SVID (minted by nestedA-server)")
	tlsTTL := flag.Duration("tls-ttl", time.Hour, "requested TTL of the minted Leader SVID (SPIRE caps it at its CA's expiry)")
	tlsCert := flag.String("tls-cert", "", "PEM certificate chain for the member API instead of minting one (with -tls-key)")
	tlsKey := flag.String("tls-key", "", "PEM private key for -tls-cert")
	plainHTTP := flag.Bool("plain-http", false, "serve the member API as plain HTTP (no encryption or authentication; testing only)")
	groundURL := flag.String("ground-url", "", "ground station ground-ctl uplink, e.g. http://ground-ctl:9191 (enables ground-issued revocation)")
	groundPub := flag.String("ground-pub", "ground.pub", "ground station public key, verifies ground commands (with -ground-url)")
	groundPoll := flag.Duration("ground-poll", 2*time.Second, "ground uplink poll interval (fetches fail while the Leader is out of view)")
	flag.Parse()

	key, err := wire.LoadPrivateKey(*keyPath)
	if err != nil {
		log.Fatal(err)
	}
	roots, err := loadBundle(*bundle)
	if err != nil {
		log.Fatal(err)
	}
	ep := make([]byte, 4)
	rand.Read(ep)
	m := newManager(key, hex.EncodeToString(ep), roots, *prefix, *agentPrefix)
	m.telemetry = *telemetry
	if *spireSocket != "" {
		m.spire = newSpireSync(m, execCLI(*spireCLI, *spireSocket), *spireLog, *spireLogMax)
	}
	if *groundURL != "" {
		pub, err := wire.LoadPublicKey(*groundPub)
		if err != nil {
			log.Fatalf("ground key: %v", err)
		}
		m.ground = newGroundLink(*groundURL, pub, 5*time.Second)
	}
	if *statePath != "" {
		what, err := m.loadState(*statePath)
		if err != nil {
			log.Fatalf("state: %v (move the file away to start with an empty tree)", err)
		}
		if what != "" {
			log.Printf("state restored from %s: %s", *statePath, what)
		} else {
			log.Printf("no saved state in %s: starting with an empty tree", *statePath)
		}
		m.statePath = *statePath
		m.mu.Lock()
		m.saveStateLocked()
		m.mu.Unlock()
	}
	if m.spire != nil {
		go m.spire.run(*spireResync)
		go m.refreshBundle(m.spire.cli, *spireResync)
		log.Printf("SPIRE sync: socket %s, log %s, resync every %s", *spireSocket, *spireLog, *spireResync)
	}
	go m.sweepExpired()
	if m.ground != nil {
		go m.groundLoop(*groundPoll)
		log.Printf("ground uplink: %s every %s", m.ground.url, *groundPoll)
	}

	cert := &leaderCert{}
	switch {
	case *plainHTTP:
	case *tlsCert != "":
		if err := cert.loadFiles(*tlsCert, *tlsKey); err != nil {
			log.Fatalf("member API certificate: %v", err)
		}
	case m.spire != nil:
		go cert.rotateMinted(m.spire.cli, *tlsID, *tlsTTL)
	default:
		log.Fatal("member API needs an SVID: give -spire-socket (minted by nestedA-server), -tls-cert/-tls-key, or -plain-http")
	}

	admin, err := listenAdmin(*adminSocket)
	if err != nil {
		log.Fatalf("admin socket: %v", err)
	}
	go func() { log.Fatal(http.Serve(admin, m.adminMux())) }()
	log.Printf("smt-manager epoch %s: member API on %s (mTLS: %t, prefix %s), Leader admin API on unix:%s",
		m.epoch, *listen, !*plainHTTP, m.prefix, *adminSocket)
	m.mu.Lock()
	m.writeTelemetryLocked()
	m.mu.Unlock()
	log.Fatal(m.serveMembers(*listen, cert, *plainHTTP))
}

func (m *manager) handleState(w http.ResponseWriter, r *http.Request) {
	m.mu.Lock()
	s := m.stateLocked()
	m.mu.Unlock()
	writeJSON(w, http.StatusOK, s)
}

func newManager(key ed25519.PrivateKey, epoch string, roots *x509.CertPool, prefix, agentPrefix string) *manager {
	m := &manager{
		tree: vcer.NewTree(), key: key, epoch: epoch, prefix: prefix, agentPrefix: agentPrefix,
		live: map[string]*wire.LeafInfo{}, current: map[string]string{}, newest: map[string]time.Time{},
		revokedIDs: map[string]time.Time{}, revokedLeaves: map[string]*wire.LeafInfo{},
		subs: map[chan wire.Update]struct{}{}, registered: map[string]time.Time{},
	}
	m.roots.Store(roots)
	m.root = m.sign()
	return m
}

func (m *manager) sign() wire.SignedRoot {
	r := wire.SignedRoot{Epoch: m.epoch, Seq: m.seq, Root: m.tree.Root(), LastRevoke: m.lastRevoke, Time: time.Now().UnixMilli()}
	r.Sign(m.key)
	return r
}

// applyLocked performs one tree change and broadcasts it as one update.
func (m *manager) applyLocked(op vcer.Op, info *wire.LeafInfo, reason string) bool {
	return m.applyDetailLocked(op, info, reason, "")
}

// revokeLeafLocked removes a live leaf as a revocation (members raise their
// revocation floor) and remembers it so it can never register again.
func (m *manager) revokeLeafLocked(leaf, why string) bool {
	info, ok := m.live[leaf]
	if !ok {
		return false
	}
	delete(m.live, leaf)
	info.RevokedWhy = why
	m.revokedLeaves[leaf] = info
	log.Printf("revoking %s serial %s: %s", info.SpiffeID, info.Serial, why)
	return m.applyDetailLocked(vcer.Op{Leaf: leaf, Revoke: true}, info, "revoke", why)
}

// revokeWhereLocked revokes every live leaf matching pred; returns how many.
func (m *manager) revokeWhereLocked(pred func(*wire.LeafInfo) bool, why string) int {
	var hit []string
	for leaf, info := range m.live {
		if pred(info) {
			hit = append(hit, leaf)
		}
	}
	sort.Strings(hit) // deterministic update order
	for _, leaf := range hit {
		m.revokeLeafLocked(leaf, why)
	}
	return len(hit)
}

func (m *manager) applyDetailLocked(op vcer.Op, info *wire.LeafInfo, reason, detail string) bool {
	c, ok := m.tree.Apply(op)
	if !ok {
		return false
	}
	m.seq++
	// a rotated-out certificate has not expired yet: like a revoked one it
	// must stop being accepted with the PoIs it held, so both raise the
	// members' floor (roots older than this update are no longer accepted)
	if reason == "revoke" || reason == "rotate-out" {
		m.lastRevoke = m.seq
	}
	m.root = m.sign()
	u := wire.Update{Root: m.root, Change: c, SpiffeID: info.SpiffeID, Serial: info.Serial, Reason: reason, Detail: detail}
	// saved before anyone sees the update, so a restarted Leader never
	// continues behind what members already applied
	m.saveStateLocked()
	m.history = append(m.history, u)
	if len(m.history) > maxLog {
		drop := len(m.history) - maxLog
		m.history = append([]wire.Update(nil), m.history[drop:]...)
		m.trimmed += uint64(drop)
	}
	for ch := range m.subs {
		select {
		case ch <- u:
		default: // slow subscriber: drop it, it reconnects with ?since=
			delete(m.subs, ch)
			close(ch)
		}
	}
	log.Printf("update #%d %-10s %s serial %s leaf %s.. root %s..", m.seq, reason, info.SpiffeID, info.Serial, info.Leaf[:16], short(m.root.Root))
	m.writeTelemetryLocked()
	return true
}

func (m *manager) handleRegister(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST only", http.StatusMethodNotAllowed)
		return
	}
	var req wire.RegisterRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || len(req.Chain) == 0 {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	cert, id, kind, err := m.verifyRegistration(req)
	if err != nil {
		log.Printf("register rejected from %s: %v", r.RemoteAddr, err)
		http.Error(w, err.Error(), http.StatusForbidden)
		return
	}
	// over mTLS a member may register only its own identity
	if p := peerID(r); r.TLS != nil && p != id {
		log.Printf("register rejected from %s: connection authenticated as %s, registering %s", r.RemoteAddr, p, id)
		http.Error(w, "SPIFFE ID differs from the mTLS client certificate", http.StatusForbidden)
		return
	}
	leaf := vcer.LeafHash(cert.Raw)
	serial := fmt.Sprintf("%032X", cert.SerialNumber)
	if m.spire != nil {
		m.spire.prepare(kind, id, serial) // catch up on the server log / snapshot (no tree lock held)
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	if _, bad := m.revokedIDs[id]; bad {
		http.Error(w, "identity revoked", http.StatusForbidden)
		return
	}
	if _, bad := m.revokedLeaves[leaf]; bad {
		http.Error(w, "certificate revoked", http.StatusForbidden)
		return
	}
	// only SVIDs that SPIRE currently stands behind may enter the tree
	var src issuance
	if _, isLive := m.live[leaf]; m.spire != nil && !isLive {
		var code int
		var why string
		if src, code, why = m.spire.admitLocked(kind, id, serial); code != 0 {
			log.Printf("register rejected: %s serial %s: %s", id, serial, why)
			http.Error(w, why, code)
			return
		}
	}
	if _, ok := m.live[leaf]; !ok {
		// A certificate older than one this identity already registered is a
		// late (delayed) or replayed registration, e.g. a rotated-out SVID whose
		// key leaked. Letting it in would rotate the real current SVID out.
		if nb, seen := m.newest[id]; seen && cert.NotBefore.Before(nb) {
			log.Printf("register rejected: %s serial %X is older than its registered certificate (NotBefore %s < %s)",
				id, cert.SerialNumber, cert.NotBefore.UTC().Format(time.RFC3339), nb.UTC().Format(time.RFC3339))
			http.Error(w, "certificate superseded by a newer one", http.StatusConflict)
			return
		}
		info := &wire.LeafInfo{Leaf: leaf, Kind: kind, SpiffeID: id, Serial: serial,
			NotBefore: cert.NotBefore, NotAfter: cert.NotAfter, Registered: time.Now().UTC(),
			EntryID: src.EntryID, AgentID: src.AgentID, Revision: src.Revision}
		prev, hadPrev := m.current[id]
		m.live[leaf] = info
		m.newest[id] = cert.NotBefore
		m.registered[serial] = cert.NotAfter
		m.current[id] = leaf
		m.applyLocked(vcer.Op{Leaf: leaf}, info, "register")
		// rotation: the identity's previous certificate leaves the tree
		if hadPrev && prev != leaf {
			if old, live := m.live[prev]; live {
				delete(m.live, prev)
				m.applyLocked(vcer.Op{Leaf: prev, Revoke: true}, old, "rotate-out")
			}
		}
	}
	writeJSON(w, http.StatusOK, wire.ProofResponse{Leaf: leaf, Proof: m.tree.Path(leaf), Root: m.root, Live: true})
}

// verifyRegistration checks the SVID chain against the trust bundle, the
// SPIFFE ID (workload of the group, or agent issued by the Leader's
// intermediate CA), freshness and proof of possession of the SVID key.
func (m *manager) verifyRegistration(req wire.RegisterRequest) (*x509.Certificate, string, string, error) {
	var certs []*x509.Certificate
	for _, der := range req.Chain {
		c, err := x509.ParseCertificate(der)
		if err != nil {
			return nil, "", "", fmt.Errorf("bad certificate: %v", err)
		}
		certs = append(certs, c)
	}
	leafCert := certs[0]
	id, kind, err := m.verifyChain(certs)
	if err != nil {
		return nil, "", "", err
	}
	if d := time.Since(time.UnixMilli(req.TimeMs)); d > time.Minute || d < -time.Minute {
		return nil, "", "", errors.New("stale registration")
	}
	digest := wire.RegisterDigest(vcer.LeafHash(leafCert.Raw), req.TimeMs)
	if !verifySig(leafCert.PublicKey, digest[:], req.Sig) {
		return nil, "", "", errors.New("proof of possession failed")
	}
	return leafCert, id, kind, nil
}

func verifySig(pub crypto.PublicKey, digest, sig []byte) bool {
	switch k := pub.(type) {
	case *ecdsa.PublicKey:
		return ecdsa.VerifyASN1(k, digest, sig)
	case *rsa.PublicKey:
		return rsa.VerifyPKCS1v15(k, crypto.SHA256, digest, sig) == nil
	}
	return false
}

func (m *manager) handlePoI(w http.ResponseWriter, r *http.Request) {
	leaf := r.URL.Query().Get("leaf")
	m.mu.Lock()
	defer m.mu.Unlock()
	writeJSON(w, http.StatusOK, wire.ProofResponse{Leaf: leaf, Proof: m.tree.Path(leaf), Root: m.root, Live: m.tree.Has(leaf)})
}

func (m *manager) handleUpdates(w http.ResponseWriter, r *http.Request) {
	fl, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming unsupported", http.StatusInternalServerError)
		return
	}
	since, _ := strconv.ParseUint(r.URL.Query().Get("since"), 10, 64)
	epoch := r.URL.Query().Get("epoch")

	m.mu.Lock()
	var backlog []wire.Update
	resync := epoch != m.epoch || since > m.seq || since < m.trimmed
	if !resync {
		backlog = append(backlog, m.history[since-m.trimmed:]...)
	}
	ch := make(chan wire.Update, 256)
	m.subs[ch] = struct{}{}
	hb := m.root
	m.mu.Unlock()
	defer func() {
		m.mu.Lock()
		if _, ok := m.subs[ch]; ok {
			delete(m.subs, ch)
			close(ch)
		}
		m.mu.Unlock()
	}()

	w.Header().Set("Content-Type", "application/x-ndjson")
	enc := json.NewEncoder(w)
	send := func(msg wire.StreamMsg) bool {
		if err := enc.Encode(msg); err != nil {
			return false
		}
		fl.Flush()
		return true
	}
	// backlog first, then the root it leads to (so the first heartbeat is never ahead)
	for i := range backlog {
		if !send(wire.StreamMsg{Update: &backlog[i]}) {
			return
		}
	}
	if !send(wire.StreamMsg{Resync: resync, Heartbeat: &hb}) {
		return
	}
	tick := time.NewTicker(10 * time.Second)
	defer tick.Stop()
	for {
		select {
		case u, ok := <-ch:
			if !ok || !send(wire.StreamMsg{Update: &u}) {
				return
			}
		case <-tick.C:
			m.mu.Lock()
			hb := m.root
			m.mu.Unlock()
			if !send(wire.StreamMsg{Heartbeat: &hb}) {
				return
			}
		case <-r.Context().Done():
			return
		}
	}
}

func (m *manager) handleRevoke(w http.ResponseWriter, r *http.Request) {
	var req wire.RevokeRequest
	if r.Method != http.MethodPost || json.NewDecoder(r.Body).Decode(&req) != nil {
		http.Error(w, "POST a RevokeRequest", http.StatusBadRequest)
		return
	}
	root, why, spireErr := m.revoke(req, "at the Leader")
	if why != "" {
		http.Error(w, why, http.StatusNotFound)
		return
	}
	if spireErr != nil {
		w.Header().Set("X-Spire-Error", spireErr.Error())
	}
	writeJSON(w, http.StatusOK, root)
}

// revoke revokes one certificate (req.Leaf) or an identity (req.SpiffeID).
// by says who ordered it ("at the Leader", "by ground command #3") and goes
// into the revoked leaves' reason. A certificate that is not in the tree is
// not an error of the caller: notFound says why nothing changed. spireErr is
// set when the identity was revoked in the tree but SPIRE failed.
func (m *manager) revoke(req wire.RevokeRequest, by string) (root wire.SignedRoot, notFound string, spireErr error) {
	// the tree is changed first (members stop accepting at once); SPIRE follows
	m.mu.Lock()
	id := req.SpiffeID
	if id == "" {
		if !m.revokeLeafLocked(req.Leaf, "certificate revoked "+by) {
			why := "leaf not in the tree (rotated out, expired or never registered): members already reject it"
			if info, ok := m.revokedLeaves[req.Leaf]; ok {
				why = "certificate already revoked (" + info.RevokedWhy + ")"
			}
			m.mu.Unlock()
			return wire.SignedRoot{}, why, nil
		}
	} else {
		m.revokedIDs[id] = time.Now().UTC()
		log.Printf("identity revoked %s: %s", by, id)
		m.revokeWhereLocked(func(i *wire.LeafInfo) bool { return i.SpiffeID == id }, "identity revoked "+by)
		if strings.HasPrefix(id, m.agentPrefix) {
			// a revoked (banned) agent no longer vouches for the workloads it fetched SVIDs for
			m.revokeWhereLocked(func(i *wire.LeafInfo) bool { return i.AgentID == id }, "issuing agent revoked "+by)
		}
	}
	root = m.root
	m.saveStateLocked()
	m.writeTelemetryLocked()
	m.mu.Unlock()

	// certificate-level revocation has no SPIRE counterpart (SPIRE keeps
	// issuing to the identity); identity revocation stops SPIRE issuing
	if id != "" && m.spire != nil {
		err := m.spire.revokeIdentity(id)
		m.mu.Lock()
		m.saveStateLocked() // entries removed in SPIRE, kept for unrevoke
		m.mu.Unlock()
		if err != nil {
			log.Printf("SPIRE: revoking %s: %v", id, err)
			m.spire.setError(fmt.Sprintf("revoke %s in SPIRE: %v", id, err))
			spireErr = err
		}
	}
	return root, "", spireErr
}

func (m *manager) handleUnrevoke(w http.ResponseWriter, r *http.Request) {
	var req wire.RevokeRequest
	if r.Method != http.MethodPost || json.NewDecoder(r.Body).Decode(&req) != nil || req.SpiffeID == "" {
		http.Error(w, "POST {\"spiffe_id\": ...}", http.StatusBadRequest)
		return
	}
	if err := m.unrevoke(req.SpiffeID, "at the Leader"); err != nil {
		http.Error(w, "unrevoked in the tree, SPIRE failed: "+err.Error(), http.StatusBadGateway)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// unrevoke lifts an identity revocation; the error is SPIRE's (the tree side
// cannot fail).
func (m *manager) unrevoke(id, by string) error {
	m.mu.Lock()
	delete(m.revokedIDs, id)
	m.saveStateLocked()
	m.writeTelemetryLocked()
	m.mu.Unlock()
	log.Printf("identity unrevoked %s: %s (registers again with its next SVID)", by, id)
	if m.spire != nil {
		err := m.spire.unrevokeIdentity(id)
		m.mu.Lock()
		m.saveStateLocked() // recreated entries are no longer kept
		m.writeTelemetryLocked()
		m.mu.Unlock()
		if err != nil {
			log.Printf("SPIRE: unrevoking %s: %v", id, err)
			m.spire.setError(fmt.Sprintf("unrevoke %s in SPIRE: %v", id, err))
			return err
		}
	}
	return nil
}

// sweepExpired removes leaves whose certificate has expired, one update each.
func (m *manager) sweepExpired() {
	for range time.Tick(5 * time.Second) {
		now := time.Now()
		m.mu.Lock()
		before := len(m.revokedLeaves) + len(m.registered)
		for leaf, info := range m.live {
			if now.After(info.NotAfter) {
				delete(m.live, leaf)
				if m.current[info.SpiffeID] == leaf {
					delete(m.current, info.SpiffeID)
				}
				m.applyLocked(vcer.Op{Leaf: leaf, Revoke: true}, info, "expire")
			}
		}
		for leaf, info := range m.revokedLeaves {
			if now.After(info.NotAfter) {
				delete(m.revokedLeaves, leaf)
			}
		}
		for serial, notAfter := range m.registered {
			if now.After(notAfter) {
				delete(m.registered, serial)
			}
		}
		if len(m.revokedLeaves)+len(m.registered) != before {
			m.saveStateLocked()
		}
		m.writeTelemetryLocked()
		m.mu.Unlock()
	}
}

func (m *manager) stateLocked() wire.State {
	s := wire.State{Root: m.root, Updates: int(m.seq), Leaves: []wire.LeafInfo{}, RevokedIDs: []string{}, RevokedLeaves: []wire.LeafInfo{},
		StateFile: m.statePath, StateError: m.stateErr}
	for _, i := range m.live {
		s.Leaves = append(s.Leaves, *i)
	}
	for _, i := range m.revokedLeaves {
		s.RevokedLeaves = append(s.RevokedLeaves, *i)
	}
	for id := range m.revokedIDs {
		s.RevokedIDs = append(s.RevokedIDs, id)
	}
	sort.Slice(s.Leaves, func(a, b int) bool { return s.Leaves[a].SpiffeID < s.Leaves[b].SpiffeID })
	sort.Strings(s.RevokedIDs)
	if m.spire != nil {
		s.Spire = m.spire.statusLocked()
	}
	s.Ground = m.groundStatusLocked()
	return s
}

// writeTelemetryLocked snapshots the state for telemetry/leader.json. Only the
// snapshot (serialised while m.mu is held, so it is consistent) is taken
// here; the file is written by telemetryWriter after the lock is released, so
// registrations, pushes and PoI queries do not wait for the disk. Only the
// newest snapshot is written: a pending older one is replaced.
func (m *manager) writeTelemetryLocked() {
	if m.telemetry == "" {
		return
	}
	b, _ := json.MarshalIndent(m.stateLocked(), "", "  ")
	if m.telemetryCh == nil {
		m.telemetryCh = make(chan []byte, 1)
		go m.telemetryWriter(m.telemetryCh, filepath.Join(m.telemetry, "leader.json"))
	}
	// every caller holds m.mu, so there is one sender at a time
	select {
	case m.telemetryCh <- b:
	default:
		select {
		case <-m.telemetryCh: // drop the older pending snapshot
		default:
		}
		m.telemetryCh <- b
	}
}

func (m *manager) telemetryWriter(ch <-chan []byte, path string) {
	for b := range ch {
		if err := wire.WriteJSONFile(path, b); err != nil {
			log.Printf("telemetry: %v", err)
		}
	}
}

func loadBundle(path string) (*x509.CertPool, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	pool, _, err := parseBundle(raw)
	if err != nil {
		return nil, fmt.Errorf("%s: %v", path, err)
	}
	return pool, nil
}

// parseBundle reads PEM certificates; it also returns their SHA-256
// fingerprints (sorted) so callers can tell whether the bundle changed.
func parseBundle(raw []byte) (*x509.CertPool, []string, error) {
	pool := x509.NewCertPool()
	var fps []string
	for {
		var b *pem.Block
		b, raw = pem.Decode(raw)
		if b == nil {
			break
		}
		c, err := x509.ParseCertificate(b.Bytes)
		if err != nil {
			return nil, nil, err
		}
		pool.AddCert(c)
		sum := sha256.Sum256(c.Raw)
		fps = append(fps, hex.EncodeToString(sum[:8]))
	}
	if len(fps) == 0 {
		return nil, nil, errors.New("no certificates")
	}
	sort.Strings(fps)
	return pool, fps, nil
}

// refreshBundle keeps the trust bundle in step with nestedA-server's
// ("spire-server bundle show"): when the root CA rotates, SVIDs chained to
// the new root must be accepted for registration as soon as SPIRE trusts it.
// The -bundle file is only the starting point.
func (m *manager) refreshBundle(cli cliFunc, every time.Duration) {
	var last string
	for ; ; time.Sleep(every) {
		out, err := cli("bundle", "show")
		if err != nil {
			continue // the next snapshot error is reported by the SPIRE sync
		}
		pool, fps, err := parseBundle(out)
		if err != nil {
			log.Printf("trust bundle from nestedA-server: %v", err)
			continue
		}
		if cur := strings.Join(fps, ","); cur != last {
			m.roots.Store(pool)
			if last != "" {
				log.Printf("trust bundle updated from nestedA-server: %d root CA(s) %s", len(fps), cur)
			}
			last = cur
		}
	}
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(v)
}

func short(h string) string {
	if len(h) < 16 {
		return "(empty)"
	}
	return h[:16]
}
