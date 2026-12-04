package main

// mTLS on the member API (ISL). The Leader presents its own X.509-SVID,
// minted by nestedA-server ("spire-server x509 mint" over the admin socket,
// so it works while the ground link is down) and rotated at half its
// lifetime. Members present their current SVID (Agent-SVID for the agent
// role, Workload SVID for the workload role). Both sides check the peer's
// chain against the SPIRE trust bundle and its SPIFFE ID:
//
//   - the Leader accepts only SVIDs of its group (the same -prefix /
//     -agent-prefix rule as registration, verifyChain);
//   - members accept only the Leader's SPIFFE ID (-tls-id, satnode -manager-id).
//
// Revocation is still decided per request (registration answers 403 for a
// revoked certificate or identity), so a revoked member keeps the same
// answers it got over plain HTTP. A registration must come over a
// connection authenticated as the same SPIFFE ID it registers.

import (
	"crypto"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"strings"
	"sync/atomic"
	"time"
)

// leaderCert holds the Leader's current TLS certificate (rotated in place).
type leaderCert struct {
	cur atomic.Pointer[tls.Certificate]
}

func (l *leaderCert) get(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	if c := l.cur.Load(); c != nil {
		return c, nil
	}
	return nil, errors.New("Leader SVID not available yet")
}

// mintResult is "spire-server x509 mint -output json".
type mintResult struct {
	X509SVID   [][]byte `json:"x509_svid"`
	PrivateKey []byte   `json:"private_key"`
}

// mintSVID asks nestedA-server for an X.509-SVID for id.
func mintSVID(cli cliFunc, id string, ttl time.Duration) (*tls.Certificate, error) {
	out, err := cli("x509", "mint", "-spiffeID", id, "-ttl", ttl.String(), "-output", "json")
	if err != nil {
		return nil, err
	}
	var r mintResult
	if err := json.Unmarshal(out, &r); err != nil {
		return nil, fmt.Errorf("x509 mint output: %v", err)
	}
	if len(r.X509SVID) == 0 || len(r.PrivateKey) == 0 {
		return nil, errors.New("x509 mint output: no SVID or key")
	}
	key, err := x509.ParsePKCS8PrivateKey(r.PrivateKey)
	if err != nil {
		return nil, fmt.Errorf("x509 mint key: %v", err)
	}
	return buildCert(r.X509SVID, key)
}

func buildCert(chain [][]byte, key any) (*tls.Certificate, error) {
	if _, ok := key.(crypto.Signer); !ok {
		return nil, errors.New("private key cannot sign")
	}
	leaf, err := x509.ParseCertificate(chain[0])
	if err != nil {
		return nil, err
	}
	return &tls.Certificate{Certificate: chain, PrivateKey: key, Leaf: leaf}, nil
}

// rotateMinted keeps l filled with a fresh minted SVID: renewed at half of
// its lifetime (SPIRE caps the TTL at its CA's expiry), retried every 5 s on
// failure (e.g. nestedA-server not up yet).
func (l *leaderCert) rotateMinted(cli cliFunc, id string, ttl time.Duration) {
	for {
		c, err := mintSVID(cli, id, ttl)
		if err != nil {
			log.Printf("Leader SVID: %v (retrying in 5s)", err)
			time.Sleep(5 * time.Second)
			continue
		}
		l.cur.Store(c)
		life := c.Leaf.NotAfter.Sub(c.Leaf.NotBefore)
		next := time.Until(c.Leaf.NotBefore.Add(life / 2))
		if next < time.Second {
			next = time.Second
		}
		log.Printf("Leader SVID %s serial %X expires %s (renewal in %s)", id, c.Leaf.SerialNumber,
			c.Leaf.NotAfter.UTC().Format(time.RFC3339), next.Round(time.Second))
		time.Sleep(next)
	}
}

// loadFiles keeps l filled from PEM files (re-read every 30 s, so an external
// rotator such as spiffe-helper can replace them).
func (l *leaderCert) loadFiles(certPath, keyPath string) error {
	load := func() error {
		c, err := tls.LoadX509KeyPair(certPath, keyPath)
		if err != nil {
			return err
		}
		l.cur.Store(&c)
		return nil
	}
	if err := load(); err != nil {
		return err
	}
	go func() {
		for range time.Tick(30 * time.Second) {
			if err := load(); err != nil {
				log.Printf("Leader TLS certificate: %v (keeping the previous one)", err)
			}
		}
	}()
	return nil
}

// verifyChain checks an SVID chain (leaf first) against the current trust
// bundle and the group's SPIFFE IDs. It returns the SPIFFE ID and "workload"
// or "agent". Used for registrations and for mTLS client certificates.
func (m *manager) verifyChain(certs []*x509.Certificate) (string, string, error) {
	if len(certs) == 0 {
		return "", "", errors.New("no certificate")
	}
	leafCert := certs[0]
	inter := x509.NewCertPool()
	for _, c := range certs[1:] {
		inter.AddCert(c)
	}
	chains, err := leafCert.Verify(x509.VerifyOptions{Roots: m.roots.Load(), Intermediates: inter,
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}})
	if err != nil {
		return "", "", fmt.Errorf("chain does not verify: %v", err)
	}
	if len(leafCert.URIs) != 1 {
		return "", "", errors.New("not an X.509-SVID")
	}
	id := leafCert.URIs[0].String()
	switch {
	case strings.HasPrefix(id, m.prefix):
		return id, "workload", nil
	case strings.HasPrefix(id, m.agentPrefix) && len(chains[0]) >= 3:
		// leaf -> Leader intermediate CA -> ground root: an agent of this group
		// (root-agent's SVID is signed by the ground root directly and is excluded)
		return id, "agent", nil
	}
	return "", "", errors.New("SPIFFE ID outside the Leader's group")
}

// memberTLSConfig: TLS 1.3, the Leader's SVID, and a client SVID of the
// group required on every connection.
func (m *manager) memberTLSConfig(cert *leaderCert) *tls.Config {
	return &tls.Config{
		MinVersion:     tls.VersionTLS13,
		GetCertificate: cert.get,
		ClientAuth:     tls.RequireAnyClientCert,
		VerifyPeerCertificate: func(raw [][]byte, _ [][]*x509.Certificate) error {
			var certs []*x509.Certificate
			for _, der := range raw {
				c, err := x509.ParseCertificate(der)
				if err != nil {
					return err
				}
				certs = append(certs, c)
			}
			_, _, err := m.verifyChain(certs)
			return err
		},
	}
}

// peerID is the SPIFFE ID of the mTLS client ("" on a plain connection).
func peerID(r *http.Request) string {
	if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 || len(r.TLS.PeerCertificates[0].URIs) != 1 {
		return ""
	}
	return r.TLS.PeerCertificates[0].URIs[0].String()
}

// serveMembers serves the member API: mTLS unless plain is set.
func (m *manager) serveMembers(listen string, cert *leaderCert, plain bool) error {
	srv := &http.Server{Addr: listen, Handler: m.memberMux(), ErrorLog: log.New(os.Stderr, "member API: ", log.LstdFlags)}
	if plain {
		log.Printf("WARNING: member API on %s is plain HTTP (-plain-http): no encryption, no authentication", listen)
		return srv.ListenAndServe()
	}
	srv.TLSConfig = m.memberTLSConfig(cert)
	return srv.ListenAndServeTLS("", "")
}
