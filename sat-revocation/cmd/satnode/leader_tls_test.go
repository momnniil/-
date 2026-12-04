package main

// mTLS to the Leader: the member presents its newest SVID and accepts only a
// server SVID that chains to the SPIRE bundle and carries -manager-id.

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/spiffe/go-spiffe/v2/bundle/x509bundle"
	"github.com/spiffe/go-spiffe/v2/spiffeid"
)

const (
	leaderID = "spiffe://example.org/leader/smt-manager"
	memberID = "spiffe://example.org/nestedA/agent1/workload"
)

type tca struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
}

func newTCA(t *testing.T) *tca {
	t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	u, _ := url.Parse("spiffe://example.org")
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "root"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), URIs: []*url.URL{u},
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	return &tca{c, k}
}

var tserial int64 = 1000

// svid issues an X.509-SVID (leaf only; the CA is the bundle).
func (ca *tca) svid(t *testing.T, id string) *credential {
	t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	u, _ := url.Parse(id)
	tserial++
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(tserial), NotBefore: time.Now().Add(-time.Minute),
		NotAfter: time.Now().Add(time.Hour), URIs: []*url.URL{u}, KeyUsage: x509.KeyUsageDigitalSignature}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, &k.PublicKey, ca.key)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	return &credential{certs: []*x509.Certificate{c}, key: k}
}

func (ca *tca) set() *x509bundle.Set {
	return x509bundle.NewSet(x509bundle.FromX509Authorities(spiffeid.RequireTrustDomainFromString("example.org"),
		[]*x509.Certificate{ca.cert}))
}

// fakeLeaderAPI serves /v1/state over TLS with server's certificate, asks for
// a client certificate, and records the client's SPIFFE ID and serial.
type fakeLeaderAPI struct {
	*httptest.Server
	mu      sync.Mutex
	clients []*x509.Certificate
}

func startFakeLeaderAPI(t *testing.T, server *credential) *fakeLeaderAPI {
	t.Helper()
	f := &fakeLeaderAPI{}
	f.Server = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		f.clients = append(f.clients, r.TLS.PeerCertificates[0])
		f.mu.Unlock()
		w.Write([]byte("{}"))
	}))
	f.TLS = &tls.Config{MinVersion: tls.VersionTLS13, ClientAuth: tls.RequireAnyClientCert,
		Certificates: []tls.Certificate{{Certificate: [][]byte{server.certs[0].Raw}, PrivateKey: server.key}}}
	f.StartTLS()
	t.Cleanup(f.Close)
	return f
}

func (f *fakeLeaderAPI) lastClient() *x509.Certificate {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.clients) == 0 {
		return nil
	}
	return f.clients[len(f.clients)-1]
}

func memberNode(bundles *x509bundle.Set, base string) *node {
	n := &node{role: "workload", newCred: make(chan *credential, 1), bundles: bundles}
	n.http, n.streamHTTP = n.leaderClients(base, leaderID)
	return n
}

func get(n *node, base string) error {
	resp, err := n.http.Get(base + "/v1/state")
	if err == nil {
		resp.Body.Close()
	}
	return err
}

func TestLeaderTLSChecksLeaderSVID(t *testing.T) {
	ca, other := newTCA(t), newTCA(t)
	cases := []struct {
		name   string
		server *credential
		ok     bool
	}{
		{"Leader SVID", ca.svid(t, leaderID), true},
		{"another member impersonating the Leader", ca.svid(t, "spiffe://example.org/nestedA/agent2/workload"), false},
		{"Leader ID from an untrusted CA", other.svid(t, leaderID), false},
	}
	for _, c := range cases {
		f := startFakeLeaderAPI(t, c.server)
		n := memberNode(ca.set(), f.URL)
		n.offer(ca.svid(t, memberID))
		err := get(n, f.URL)
		if c.ok != (err == nil) {
			t.Errorf("%s: ok=%v, err=%v", c.name, c.ok, err)
		}
		if c.ok {
			if cl := f.lastClient(); cl == nil || cl.URIs[0].String() != memberID {
				t.Errorf("%s: Leader saw client %v, want %s", c.name, cl, memberID)
			}
		}
	}
}

func TestLeaderTLSNeedsOwnSVID(t *testing.T) {
	ca := newTCA(t)
	f := startFakeLeaderAPI(t, ca.svid(t, leaderID))
	n := memberNode(ca.set(), f.URL)
	if err := get(n, f.URL); err == nil {
		t.Fatal("connected without an SVID")
	}
	// no bundle yet (Workload API / agent data not read): the Leader cannot be checked
	n = memberNode(nil, f.URL)
	n.offer(ca.svid(t, memberID))
	if err := get(n, f.URL); err == nil {
		t.Fatal("connected without a trust bundle")
	}
}

func TestLeaderTLSPresentsNewestSVID(t *testing.T) {
	ca := newTCA(t)
	f := startFakeLeaderAPI(t, ca.svid(t, leaderID))
	n := memberNode(ca.set(), f.URL)
	first, second := ca.svid(t, memberID), ca.svid(t, memberID)
	n.offer(first)
	if err := get(n, f.URL); err != nil {
		t.Fatal(err)
	}
	n.offer(second) // rotation
	n.http.CloseIdleConnections()
	if err := get(n, f.URL); err != nil {
		t.Fatal(err)
	}
	if got := f.lastClient().SerialNumber; got.Cmp(second.certs[0].SerialNumber) != 0 {
		t.Fatalf("presented serial %X, want the rotated %X", got, second.certs[0].SerialNumber)
	}
}

func TestPlainManagerURL(t *testing.T) {
	n := &node{}
	short, stream := n.leaderClients("http://nestedA-server:9090", leaderID)
	if cfg := short.Transport.(*http.Transport).TLSClientConfig; (cfg != nil && cfg.GetClientCertificate != nil) || short.Transport != stream.Transport {
		t.Fatal("http:// manager URL must use one plain transport")
	}
	if short.Timeout == 0 || stream.Timeout != 0 {
		t.Fatal("stream client must have no overall timeout, the other one must")
	}
}

// The agent role has no Workload API: it verifies the Leader with the trust
// bundle spire-agent keeps in agent-data.json.
func TestAgentDataTrustBundle(t *testing.T) {
	ca := newTCA(t)
	agent := ca.svid(t, "spiffe://example.org/spire/agent/x509pop/abc")
	pemOf := func(c *x509.Certificate) []byte {
		return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})
	}
	key, _ := x509.MarshalPKCS8PrivateKey(agent.key)
	dir := t.TempDir()
	write := func(name string, v any) {
		b, _ := json.Marshal(v)
		if err := os.WriteFile(filepath.Join(dir, name), b, 0600); err != nil {
			t.Fatal(err)
		}
	}
	write("agent-data.json", map[string]any{"svid": [][]byte{pemOf(agent.certs[0])}, "bundle": [][]byte{pemOf(ca.cert)}})
	write("keys.json", map[string]any{"keys": map[string][]byte{"agent-svid-A": key}})

	c, cas, err := loadAgentCredential(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(cas) != 1 || !cas[0].Equal(ca.cert) {
		t.Fatalf("bundle from agent data: %d certificates", len(cas))
	}
	set, err := bundleSet(c.certs[0], cas)
	if err != nil {
		t.Fatal(err)
	}
	f := startFakeLeaderAPI(t, ca.svid(t, leaderID))
	n := memberNode(set, f.URL)
	n.offer(c)
	if err := get(n, f.URL); err != nil {
		t.Fatalf("agent role to the Leader: %v", err)
	}
	if got := f.lastClient().URIs[0].String(); got != "spiffe://example.org/spire/agent/x509pop/abc" {
		t.Fatalf("Leader saw %s, want the Agent-SVID", got)
	}
	if _, err := bundleSet(c.certs[0], nil); err == nil {
		t.Fatal("empty bundle accepted")
	}
}
