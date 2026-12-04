// Command ground-ctl lets the ground station order revocations that reach
// the Leader satellite at its next pass (see wire/ground.go for the protocol).
//
//	ground-ctl keygen <dir>       write ground.key / ground.pub
//	ground-ctl serve -listen :9191 -key ground.key -leader-pub leader.pub -queue queue.json
//	ground-ctl [-socket path] revoke   -spiffe-id <id> | -leaf <H(SVID)> [-note text] [-ttl 24h]
//	ground-ctl [-socket path] unrevoke -spiffe-id <id> [-note text] [-ttl 24h]
//	ground-ctl [-socket path] status
//	ground-ctl [-socket path] wait -seq N [-timeout 30m]
//
// "serve" runs at the ground station, on the ground link. It keeps a
// numbered queue of commands signed with the ground key (persisted in
// -queue) and offers it to the Leader:
//
//	GET  /v1/uplink?after=N   UplinkResponse   (the Leader's smt-manager polls this)
//	POST /v1/ack              AckRequest       (receipts signed with the Leader key)
//
// Nothing on that listener can add a command: commands are queued only
// through the admin API on a unix socket inside the ground-ctl container
// (mode 0600), used by the other subcommands:
//
//	POST /v1/queue   {"action", "spiffe_id", "leaf", "note", "ttl_s"} -> entry
//	GET  /v1/status  -> status (every command: waiting for a pass, sent, or its receipt)
//
// The ground never connects to the Leader. While the Leader is out of view
// its polls simply do not arrive; the commands wait in the queue.
package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"satrev/wire"
)

const (
	defaultAdminSocket = "/run/ground-ctl/admin.sock"
	queueVersion       = 1
	maxBody            = 1 << 20
)

func main() {
	if len(os.Args) == 3 && os.Args[1] == "keygen" {
		if err := wire.GenerateKeyPair(os.Args[2], "ground"); err != nil {
			log.Fatal(err)
		}
		fmt.Println("wrote", filepath.Join(os.Args[2], "ground.key"), "and ground.pub")
		return
	}
	if len(os.Args) >= 2 && os.Args[1] == "serve" {
		os.Exit(runServe(os.Args[2:]))
	}
	os.Exit(runClient(os.Args[1:], os.Stdout, os.Stderr))
}

// ---- queue ----

// Entry is one queued command and what became of it.
type Entry struct {
	Cmd          wire.GroundCommand  `json:"command"`
	Queued       time.Time           `json:"queued"`
	FirstFetched *time.Time          `json:"first_fetched,omitempty"` // first time the Leader pulled it
	Receipt      *wire.GroundReceipt `json:"receipt,omitempty"`
	Acked        *time.Time          `json:"acked,omitempty"` // when the receipt reached the ground
}

// State is a short word for status output.
func (e *Entry) State() string {
	switch {
	case e.Receipt != nil:
		return e.Receipt.Result
	case e.FirstFetched != nil:
		return "sent" // the Leader pulled it; its receipt has not come down yet
	case e.Cmd.Expires != 0 && time.Now().UnixMilli() > e.Cmd.Expires:
		return "expiring" // the Leader will refuse it when it arrives
	default:
		return "waiting" // for the next pass
	}
}

type queueFile struct {
	Version   int      `json:"version"`
	LeaderPub string   `json:"leader_pub"`
	LastSeq   uint64   `json:"last_seq"`
	Entries   []*Entry `json:"entries"`
	// the Leader's last poll: when, and the seq it had handled
	LeaderContact *time.Time `json:"leader_contact,omitempty"`
	LeaderSeq     uint64     `json:"leader_seq"`
}

type station struct {
	mu        sync.Mutex
	key       ed25519.PrivateKey
	leaderPub ed25519.PublicKey
	path      string // "" = memory only (tests)
	ttl       time.Duration
	q         queueFile
	now       func() time.Time
}

func newStation(key ed25519.PrivateKey, leaderPub ed25519.PublicKey, path string, ttl time.Duration) (*station, error) {
	s := &station{key: key, leaderPub: leaderPub, path: path, ttl: ttl, now: time.Now,
		q: queueFile{Version: queueVersion, LeaderPub: hex.EncodeToString(leaderPub)}}
	if path == "" {
		return s, nil
	}
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return s, s.saveLocked()
	}
	if err != nil {
		return nil, err
	}
	var q queueFile
	if err := json.Unmarshal(raw, &q); err != nil || q.Version != queueVersion {
		return nil, fmt.Errorf("%s: unreadable queue (version %d, %v): move it away to start empty", path, q.Version, err)
	}
	if q.LeaderPub != s.q.LeaderPub {
		old := path + ".other-leader"
		log.Printf("queue %s belongs to another Leader key: moved to %s, starting empty", path, old)
		if err := os.Rename(path, old); err != nil {
			return nil, err
		}
		return s, s.saveLocked()
	}
	s.q = q
	return s, nil
}

func (s *station) saveLocked() error {
	if s.path == "" {
		return nil
	}
	b, _ := json.MarshalIndent(s.q, "", " ")
	tmp := s.path + ".tmp"
	if err := os.WriteFile(tmp, b, 0600); err != nil {
		return err
	}
	return os.Rename(tmp, s.path)
}

type queueRequest struct {
	Action   string `json:"action"`
	SpiffeID string `json:"spiffe_id,omitempty"`
	Leaf     string `json:"leaf,omitempty"`
	Note     string `json:"note,omitempty"`
	TTL      int64  `json:"ttl_s,omitempty"` // 0: the server's -ttl
}

func checkQueueRequest(r queueRequest) error {
	if r.SpiffeID != "" && !strings.HasPrefix(r.SpiffeID, "spiffe://") {
		return fmt.Errorf("not a SPIFFE ID: %q", r.SpiffeID)
	}
	if r.Leaf != "" {
		if len(r.Leaf) != 64 {
			return fmt.Errorf("leaf must be the 64-digit hex H(SVID)")
		}
		if _, err := hex.DecodeString(r.Leaf); err != nil || strings.ToLower(r.Leaf) != r.Leaf {
			return fmt.Errorf("leaf must be the 64-digit lower-case hex H(SVID)")
		}
	}
	switch r.Action {
	case wire.GroundRevoke:
		if (r.SpiffeID == "") == (r.Leaf == "") {
			return fmt.Errorf("revoke takes exactly one of spiffe_id and leaf")
		}
	case wire.GroundUnrevoke:
		if r.SpiffeID == "" || r.Leaf != "" {
			return fmt.Errorf("unrevoke takes a spiffe_id only")
		}
	default:
		return fmt.Errorf("unknown action %q (revoke, unrevoke)", r.Action)
	}
	if r.TTL < 0 {
		return fmt.Errorf("negative ttl")
	}
	return nil
}

// enqueue signs and queues one command.
func (s *station) enqueue(r queueRequest) (*Entry, error) {
	if err := checkQueueRequest(r); err != nil {
		return nil, err
	}
	ttl := s.ttl
	if r.TTL > 0 {
		ttl = time.Duration(r.TTL) * time.Second
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	c := wire.GroundCommand{Seq: s.q.LastSeq + 1, Action: r.Action, SpiffeID: r.SpiffeID, Leaf: r.Leaf,
		Note: r.Note, Issued: now.UnixMilli()}
	if ttl > 0 {
		c.Expires = now.Add(ttl).UnixMilli()
	}
	c.Sign(s.key)
	e := &Entry{Cmd: c, Queued: now.UTC()}
	s.q.Entries = append(s.q.Entries, e)
	s.q.LastSeq = c.Seq
	if err := s.saveLocked(); err != nil {
		s.q.Entries = s.q.Entries[:len(s.q.Entries)-1]
		s.q.LastSeq--
		return nil, fmt.Errorf("queue not saved: %v", err)
	}
	log.Printf("queued #%d %s %s%s (expires %s)", c.Seq, c.Action, c.SpiffeID, c.Leaf, expiry(c))
	return e, nil
}

func expiry(c wire.GroundCommand) string {
	if c.Expires == 0 {
		return "never"
	}
	return time.UnixMilli(c.Expires).UTC().Format(time.RFC3339)
}

// uplink answers one Leader poll.
func (s *station) uplink(after uint64) (wire.UplinkResponse, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now().UTC()
	s.q.LeaderContact, s.q.LeaderSeq = &now, after
	if after > s.q.LastSeq {
		// The Leader has handled more commands than this queue ever issued:
		// the queue was reset while the Leader kept its state. None of the
		// commands here can have been applied (the Leader only applies
		// LeaderSeq+1, and all of these are lower), so give the ones without
		// a receipt new numbers after the Leader's.
		next := after
		for _, e := range s.q.Entries {
			if e.Receipt == nil {
				next++
				log.Printf("renumbering #%d -> #%d (the Leader is at #%d)", e.Cmd.Seq, next, after)
				e.Cmd.Seq = next
				e.Cmd.Sign(s.key)
			}
		}
		s.q.LastSeq = next
	}
	resp := wire.UplinkResponse{Commands: []wire.GroundCommand{}, AckedThrough: s.ackedThroughLocked()}
	for _, e := range s.q.Entries {
		if resp.AckedThrough != 0 && e.Cmd.Seq == resp.AckedThrough {
			resp.Proof = e.Receipt
		}
	}
	for _, e := range s.q.Entries {
		if e.Cmd.Seq > after {
			resp.Commands = append(resp.Commands, e.Cmd)
			if e.FirstFetched == nil {
				e.FirstFetched = &now
			}
		}
	}
	return resp, s.saveLocked()
}

// ackedThroughLocked is the highest seq up to which every command has a receipt.
func (s *station) ackedThroughLocked() uint64 {
	var through uint64
	for _, e := range s.q.Entries {
		if e.Receipt == nil {
			break
		}
		through = e.Cmd.Seq
	}
	return through
}

// ack stores the Leader's receipts. Receipts with a bad signature or for an
// unknown seq are refused; the valid ones in the same request are kept.
func (s *station) ack(rs []wire.GroundReceipt) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now().UTC()
	var bad []string
	for i := range rs {
		r := rs[i]
		if !r.Verify(s.leaderPub) {
			bad = append(bad, fmt.Sprintf("#%d: bad Leader signature", r.Seq))
			continue
		}
		var e *Entry
		for _, x := range s.q.Entries {
			if x.Cmd.Seq == r.Seq {
				e = x
			}
		}
		if e == nil {
			bad = append(bad, fmt.Sprintf("#%d: no such command", r.Seq))
			continue
		}
		if e.Receipt != nil {
			continue // re-sent: already have it
		}
		e.Receipt, e.Acked = &r, &now
		lat := now.Sub(e.Queued).Truncate(time.Millisecond)
		log.Printf("receipt #%d %s %s%s: %s %s (Leader root seq %d; %s after queuing)",
			r.Seq, e.Cmd.Action, e.Cmd.SpiffeID, e.Cmd.Leaf, r.Result, r.Detail, r.RootSeq, lat)
	}
	if err := s.saveLocked(); err != nil {
		return err
	}
	if len(bad) > 0 {
		return errors.New(strings.Join(bad, "; "))
	}
	return nil
}

// ---- status ----

type statusEntry struct {
	*Entry
	StateWord string `json:"state"`
	Expires   string `json:"expires"`
}

type status struct {
	LeaderContact *time.Time    `json:"leader_contact,omitempty"`
	LeaderSeq     uint64        `json:"leader_seq"`
	LastSeq       uint64        `json:"last_seq"`
	Entries       []statusEntry `json:"entries"`
}

func (s *station) status() status {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := status{LeaderContact: s.q.LeaderContact, LeaderSeq: s.q.LeaderSeq, LastSeq: s.q.LastSeq, Entries: []statusEntry{}}
	for _, e := range s.q.Entries {
		c := *e
		st.Entries = append(st.Entries, statusEntry{Entry: &c, StateWord: c.State(), Expires: expiry(c.Cmd)})
	}
	return st
}

// ---- HTTP ----

func (s *station) uplinkMux() *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/uplink", func(w http.ResponseWriter, r *http.Request) {
		after, err := strconv.ParseUint(r.URL.Query().Get("after"), 10, 64)
		if r.Method != http.MethodGet || err != nil {
			http.Error(w, "GET /v1/uplink?after=N", http.StatusBadRequest)
			return
		}
		resp, err := s.uplink(after)
		if err != nil {
			log.Printf("QUEUE NOT SAVED: %v", err)
		}
		writeJSON(w, http.StatusOK, resp)
	})
	mux.HandleFunc("/v1/ack", func(w http.ResponseWriter, r *http.Request) {
		var req wire.AckRequest
		if r.Method != http.MethodPost || json.NewDecoder(io.LimitReader(r.Body, maxBody)).Decode(&req) != nil {
			http.Error(w, "POST an AckRequest", http.StatusBadRequest)
			return
		}
		if err := s.ack(req.Receipts); err != nil {
			log.Printf("ack: %v", err)
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	return mux
}

func (s *station) adminMux() *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/queue", func(w http.ResponseWriter, r *http.Request) {
		var req queueRequest
		if r.Method != http.MethodPost || json.NewDecoder(io.LimitReader(r.Body, maxBody)).Decode(&req) != nil {
			http.Error(w, "POST a queue request", http.StatusBadRequest)
			return
		}
		e, err := s.enqueue(req)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		writeJSON(w, http.StatusOK, e)
	})
	mux.HandleFunc("/v1/status", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, s.status())
	})
	return mux
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(v)
}

// listenAdmin creates the admin socket, accessible to its owner only.
func listenAdmin(path string) (net.Listener, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return nil, err
	}
	os.Chmod(filepath.Dir(path), 0700)
	os.Remove(path)
	ln, err := net.Listen("unix", path)
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(path, 0600); err != nil {
		ln.Close()
		return nil, err
	}
	return ln, nil
}

func runServe(args []string) int {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	listen := fs.String("listen", ":9191", "uplink listen address (ground link): the Leader polls it")
	adminSocket := fs.String("admin-socket", defaultAdminSocket, "admin API unix socket (queue commands, status)")
	keyPath := fs.String("key", "ground.key", "ground signing key")
	leaderPubPath := fs.String("leader-pub", "leader.pub", "Leader public key (verifies receipts)")
	queuePath := fs.String("queue", "queue.json", "queue file (commands and receipts)")
	ttl := fs.Duration("ttl", 24*time.Hour, "default command lifetime: the Leader refuses it after this (0 = never)")
	if fs.Parse(args) != nil {
		return 2
	}
	key, err := wire.LoadPrivateKey(*keyPath)
	if err != nil {
		log.Print(err)
		return 1
	}
	lpub, err := wire.LoadPublicKey(*leaderPubPath)
	if err != nil {
		log.Print(err)
		return 1
	}
	s, err := newStation(key, lpub, *queuePath, *ttl)
	if err != nil {
		log.Print(err)
		return 1
	}
	admin, err := listenAdmin(*adminSocket)
	if err != nil {
		log.Printf("admin socket: %v", err)
		return 1
	}
	go func() { log.Fatal(http.Serve(admin, s.adminMux())) }()
	log.Printf("ground-ctl: uplink on %s, admin API on unix:%s, queue %s (%d commands, last #%d)",
		*listen, *adminSocket, *queuePath, len(s.q.Entries), s.q.LastSeq)
	log.Print(http.ListenAndServe(*listen, s.uplinkMux()))
	return 1
}

// ---- client ----

func runClient(args []string, stdout, stderr io.Writer) int {
	usage := func() int {
		fmt.Fprintln(stderr, `usage: ground-ctl [-socket path] <command>
  revoke   -spiffe-id <id> | -leaf <H(SVID)> [-note text] [-ttl d]   queue a revocation for the Leader
  unrevoke -spiffe-id <id> [-note text] [-ttl d]                     queue lifting an identity revocation
  status   [-json]                                                   queued commands and their receipts
  wait     -seq N [-timeout d]                                       wait for command N's receipt
ground-ctl keygen <dir> | serve [flags]`)
		return 2
	}
	fs := flag.NewFlagSet("ground-ctl", flag.ContinueOnError)
	fs.SetOutput(stderr)
	socket := fs.String("socket", defaultAdminSocket, "admin API unix socket")
	if fs.Parse(args) != nil || fs.NArg() < 1 {
		return usage()
	}
	cmd, rest := fs.Arg(0), fs.Args()[1:]
	sub := flag.NewFlagSet(cmd, flag.ContinueOnError)
	sub.SetOutput(stderr)
	id := sub.String("spiffe-id", "", "SPIFFE ID")
	leaf := sub.String("leaf", "", "leaf value H(SVID)")
	note := sub.String("note", "", "free text kept with the command")
	ttl := sub.Duration("ttl", 0, "command lifetime (0: the server's -ttl)")
	seq := sub.Uint64("seq", 0, "command seq")
	timeout := sub.Duration("timeout", 30*time.Minute, "how long to wait")
	asJSON := sub.Bool("json", false, "print JSON")
	if sub.Parse(rest) != nil || sub.NArg() != 0 {
		return usage()
	}
	client := &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", *socket)
		}}}
	getStatus := func() (*status, error) {
		resp, err := client.Get("http://ground/v1/status")
		if err != nil {
			return nil, err
		}
		defer resp.Body.Close()
		var st status
		if err := json.NewDecoder(resp.Body).Decode(&st); err != nil {
			return nil, err
		}
		return &st, nil
	}
	switch cmd {
	case "revoke", "unrevoke":
		body, _ := json.Marshal(queueRequest{Action: cmd, SpiffeID: *id, Leaf: *leaf, Note: *note, TTL: int64(ttl.Seconds())})
		resp, err := client.Post("http://ground/v1/queue", "application/json", bytes.NewReader(body))
		if err != nil {
			fmt.Fprintln(stderr, "ground-ctl admin API:", err)
			return 1
		}
		defer resp.Body.Close()
		out, _ := io.ReadAll(resp.Body)
		if resp.StatusCode != http.StatusOK {
			fmt.Fprintf(stderr, "refused: %s", out)
			return 1
		}
		var e Entry
		json.Unmarshal(out, &e)
		fmt.Fprintf(stdout, "queued #%d %s %s%s, expires %s: goes up at the Leader's next pass (ground-ctl wait -seq %d)\n",
			e.Cmd.Seq, e.Cmd.Action, e.Cmd.SpiffeID, e.Cmd.Leaf, expiry(e.Cmd), e.Cmd.Seq)
		return 0
	case "status":
		st, err := getStatus()
		if err != nil {
			fmt.Fprintln(stderr, "ground-ctl admin API:", err)
			return 1
		}
		if *asJSON {
			b, _ := json.MarshalIndent(st, "", "  ")
			fmt.Fprintln(stdout, string(b))
			return 0
		}
		printStatus(stdout, st)
		return 0
	case "wait":
		if *seq == 0 {
			return usage()
		}
		deadline := time.Now().Add(*timeout)
		for {
			st, err := getStatus()
			if err != nil {
				fmt.Fprintln(stderr, "ground-ctl admin API:", err)
				return 1
			}
			var e *statusEntry
			for i := range st.Entries {
				if st.Entries[i].Cmd.Seq == *seq {
					e = &st.Entries[i]
				}
			}
			if e == nil {
				fmt.Fprintf(stderr, "no command #%d\n", *seq)
				return 1
			}
			if e.Receipt != nil {
				fmt.Fprintln(stdout, describe(*e))
				if e.Receipt.Result == wire.ReceiptApplied || e.Receipt.Result == wire.ReceiptNoop {
					return 0
				}
				return 1
			}
			if time.Now().After(deadline) {
				fmt.Fprintf(stderr, "timed out: %s\n", describe(*e))
				return 1
			}
			time.Sleep(time.Second)
		}
	default:
		return usage()
	}
}

func describe(e statusEntry) string {
	target := e.Cmd.SpiffeID + e.Cmd.Leaf
	s := fmt.Sprintf("#%d %-8s %-9s %s", e.Cmd.Seq, e.Cmd.Action, e.StateWord, target)
	if r := e.Receipt; r != nil {
		s += fmt.Sprintf("  (Leader %s, root seq %d, %s after queuing)",
			time.UnixMilli(r.Time).UTC().Format("15:04:05"), r.RootSeq, time.UnixMilli(r.Time).Sub(e.Queued).Truncate(time.Second))
		if r.Detail != "" {
			s += ": " + r.Detail
		}
	} else if e.FirstFetched != nil {
		s += fmt.Sprintf("  (pulled by the Leader %s, receipt pending)", e.FirstFetched.Format("15:04:05"))
	} else {
		s += fmt.Sprintf("  (queued %s, expires %s)", e.Queued.Format("15:04:05"), e.Expires)
	}
	if e.Cmd.Note != "" {
		s += "  note: " + e.Cmd.Note
	}
	return s
}

func printStatus(w io.Writer, st *status) {
	if st.LeaderContact == nil {
		fmt.Fprintln(w, "Leader: no contact yet")
	} else {
		fmt.Fprintf(w, "Leader: last poll %s (%s ago), had handled up to #%d\n",
			st.LeaderContact.Format(time.RFC3339), time.Since(*st.LeaderContact).Truncate(time.Second), st.LeaderSeq)
	}
	if len(st.Entries) == 0 {
		fmt.Fprintln(w, "no commands queued")
		return
	}
	for _, e := range st.Entries {
		fmt.Fprintln(w, describe(e))
	}
}
