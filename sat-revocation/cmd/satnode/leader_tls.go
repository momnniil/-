package main

// mTLS to the Leader's member API (smt-manager, see its mtls.go). The member
// presents its newest SVID (Agent-SVID for the agent role, Workload SVID for
// the workload and probe roles) and accepts the Leader only if its SVID
// chains to the SPIRE trust bundle and carries -manager-id. An http://
// -manager URL turns this off (plain HTTP, for a Leader run with -plain-http).

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/spiffe/go-spiffe/v2/bundle/x509bundle"
	"github.com/spiffe/go-spiffe/v2/svid/x509svid"
)

// leaderClients returns the client for short requests (10 s timeout) and the
// one for the long-lived update stream (no overall timeout), sharing one
// transport.
func (n *node) leaderClients(managerURL, managerID string) (*http.Client, *http.Client) {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	if strings.HasPrefix(managerURL, "https://") {
		tr.TLSClientConfig = n.leaderTLSConfig(managerID)
	}
	return &http.Client{Timeout: 10 * time.Second, Transport: tr}, &http.Client{Transport: tr}
}

func (n *node) leaderTLSConfig(managerID string) *tls.Config {
	return &tls.Config{
		MinVersion:           tls.VersionTLS13,
		GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) { return n.clientCert() },
		// the standard (DNS name) check is replaced by the SPIFFE ID check below
		InsecureSkipVerify: true,
		VerifyPeerCertificate: func(raw [][]byte, _ [][]*x509.Certificate) error {
			id, _, err := x509svid.ParseAndVerify(raw, n)
			if err != nil {
				return fmt.Errorf("Leader certificate: %w", err)
			}
			if id.String() != managerID {
				return fmt.Errorf("Leader certificate is %s, want %s", id, managerID)
			}
			return nil
		},
	}
}

// clientCert is the newest SVID this role has (offered for registration),
// so the first registration and every rotation can already use mTLS.
func (n *node) clientCert() (*tls.Certificate, error) {
	c := n.mine.Load()
	if c == nil {
		return nil, errors.New("no SVID yet")
	}
	tc := &tls.Certificate{PrivateKey: c.key, Leaf: c.certs[0]}
	for _, cert := range c.certs {
		tc.Certificate = append(tc.Certificate, cert.Raw)
	}
	return tc, nil
}

// bundleSet builds an x509bundle.Set for the trust domain of the SVID leaf
// from the CA certificates the spire-agent keeps in agent-data.json.
func bundleSet(leaf *x509.Certificate, cas []*x509.Certificate) (*x509bundle.Set, error) {
	id, err := x509svid.IDFromCert(leaf)
	if err != nil {
		return nil, err
	}
	if len(cas) == 0 {
		return nil, errors.New("no trust bundle in agent data")
	}
	return x509bundle.NewSet(x509bundle.FromX509Authorities(id.TrustDomain(), cas)), nil
}
