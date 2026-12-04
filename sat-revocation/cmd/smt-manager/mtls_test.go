package main

// mTLS on the member API: the Leader serves its minted SVID, every client
// must present an SVID of the group, and a registration must come from the
// identity it registers.

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"satrev/vcer"
	"satrev/wire"
)

const leaderTestID = "spiffe://example.org/leader/smt-manager"

func (ca *testCA) issueID(t *testing.T, id string) svid {
	t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	u, _ := url.Parse(id)
	serial++
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(serial), NotBefore: time.Now().Add(-time.Minute),
		NotAfter: time.Now().Add(30 * time.Minute), URIs: []*url.URL{u}, KeyUsage: x509.KeyUsageDigitalSignature}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, &k.PublicKey, ca.key)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	return svid{c, k}
}

func (s svid) tlsCert(ca *testCA) *tls.Certificate {
	return &tls.Certificate{Certificate: [][]byte{s.cert.Raw, ca.cert.Raw}, PrivateKey: s.key, Leaf: s.cert}
}

// startMemberAPI serves m's member API over mTLS with a Leader SVID from ca.
func startMemberAPI(t *testing.T, m *manager, ca *testCA) *httptest.Server {
	t.Helper()
	lc := &leaderCert{}
	lc.cur.Store(ca.issueID(t, leaderTestID).tlsCert(ca))
	srv := httptest.NewUnstartedServer(m.memberMux())
	srv.TLS = m.memberTLSConfig(lc)
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv
}

// memberClient presents client (nil: no certificate). The Leader's identity
// is checked by satnode (its own tests); here only the server side matters.
func memberClient(client *tls.Certificate) *http.Client {
	cfg := &tls.Config{InsecureSkipVerify: true}
	if client != nil {
		cfg.Certificates = []tls.Certificate{*client}
	}
	return &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{TLSClientConfig: cfg}}
}

func TestMemberAPIRequiresGroupSVID(t *testing.T) {
	ca, other := newTestCA(t), newTestCA(t)
	m := newTestManager(ca)
	srv := startMemberAPI(t, m, ca)

	cases := []struct {
		name   string
		client *tls.Certificate
		ok     bool
	}{
		{"workload SVID of the group", ca.issueID(t, testID).tlsCert(ca), true},
		{"no client certificate", nil, false},
		{"SVID from an untrusted CA", other.issueID(t, testID).tlsCert(other), false},
		{"SPIFFE ID outside the group", ca.issueID(t, "spiffe://example.org/nestedB/agent1").tlsCert(ca), false},
		// root-agent's SVID is signed by the ground root directly (chain of 2), not a member
		{"agent ID not issued by the Leader's CA", ca.issueID(t, "spiffe://example.org/spire/agent/x509pop/root").tlsCert(ca), false},
	}
	for _, c := range cases {
		resp, err := memberClient(c.client).Get(srv.URL + "/v1/state")
		if c.ok {
			if err != nil || resp.StatusCode != http.StatusOK {
				t.Errorf("%s: want 200, got %v %v", c.name, resp, err)
			}
		} else if err == nil {
			t.Errorf("%s: want the TLS handshake refused, got HTTP %d", c.name, resp.StatusCode)
		}
		if resp != nil {
			resp.Body.Close()
		}
	}
}

func TestMemberAPIIsTLS13Only(t *testing.T) {
	ca := newTestCA(t)
	srv := startMemberAPI(t, newTestManager(ca), ca)
	c := memberClient(ca.issueID(t, testID).tlsCert(ca))
	c.Transport.(*http.Transport).TLSClientConfig.MaxVersion = tls.VersionTLS12
	if resp, err := c.Get(srv.URL + "/v1/state"); err == nil {
		resp.Body.Close()
		t.Fatal("TLS 1.2 accepted")
	}
	// Go answers plain HTTP on a TLS port with a 400 page; it must not reach the API
	if resp, err := http.Get(strings.Replace(srv.URL, "https://", "http://", 1) + "/v1/state"); err == nil {
		resp.Body.Close()
		if resp.StatusCode == http.StatusOK {
			t.Fatal("plain HTTP reached the member API")
		}
	}
}

func registerOver(t *testing.T, c *http.Client, base string, s svid, ca *testCA) int {
	t.Helper()
	now := time.Now().UnixMilli()
	d := wire.RegisterDigest(vcer.LeafHash(s.cert.Raw), now)
	sig, _ := ecdsa.SignASN1(rand.Reader, s.key, d[:])
	body, _ := json.Marshal(wire.RegisterRequest{Chain: [][]byte{s.cert.Raw, ca.cert.Raw}, TimeMs: now, Sig: sig})
	resp, err := c.Post(base+"/v1/register", "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	return resp.StatusCode
}

func TestRegistrationBoundToTLSIdentity(t *testing.T) {
	ca := newTestCA(t)
	m := newTestManager(ca)
	srv := startMemberAPI(t, m, ca)

	agent1 := ca.issueID(t, "spiffe://example.org/nestedA/agent1/workload")
	agent2 := ca.issueID(t, "spiffe://example.org/nestedA/agent2/workload")
	c1 := memberClient(agent1.tlsCert(ca))

	// agent2's certificate and key, but sent over agent1's connection
	if code := registerOver(t, c1, srv.URL, agent2, ca); code != http.StatusForbidden {
		t.Fatalf("registering another identity over mTLS: want 403, got %d", code)
	}
	if m.tree.Has(vcer.LeafHash(agent2.cert.Raw)) {
		t.Fatal("other identity entered the tree")
	}
	if code := registerOver(t, c1, srv.URL, agent1, ca); code != http.StatusOK {
		t.Fatalf("registering own identity: want 200, got %d", code)
	}
	// rotation: the connection still carries the previous SVID of the same identity
	next := ca.issueID(t, "spiffe://example.org/nestedA/agent1/workload")
	if code := registerOver(t, c1, srv.URL, next, ca); code != http.StatusOK {
		t.Fatalf("registering a rotated SVID of the same identity: want 200, got %d", code)
	}
}

func TestMintSVIDFromSpire(t *testing.T) {
	ca := newTestCA(t)
	s := ca.issueID(t, leaderTestID)
	key, _ := x509.MarshalPKCS8PrivateKey(s.key)
	var got []string
	cli := func(args ...string) ([]byte, error) {
		got = args
		return json.Marshal(map[string]any{"x509_svid": [][]byte{s.cert.Raw, ca.cert.Raw},
			"private_key": key, "root_cas": [][]byte{ca.cert.Raw}})
	}
	c, err := mintSVID(cli, leaderTestID, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	want := "x509 mint -spiffeID " + leaderTestID + " -ttl 1h0m0s -output json"
	if strings.Join(got, " ") != want {
		t.Fatalf("CLI call %q, want %q", strings.Join(got, " "), want)
	}
	if len(c.Certificate) != 2 || c.Leaf.URIs[0].String() != leaderTestID {
		t.Fatalf("minted certificate: %d certs, leaf %v", len(c.Certificate), c.Leaf.URIs)
	}

	// served by the member API: a member sees the minted SVID
	lc := &leaderCert{}
	if _, err := lc.get(nil); err == nil {
		t.Fatal("certificate served before one was minted")
	}
	lc.cur.Store(c)
	if cur, _ := lc.get(nil); cur.Leaf.SerialNumber.Cmp(s.cert.SerialNumber) != 0 {
		t.Fatal("wrong certificate served")
	}
}
