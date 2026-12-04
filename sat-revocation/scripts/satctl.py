#!/usr/bin/env python3
"""satctl: operator commands for the satellite SMT revocation emulation.
Run on the VM host (the operator / ground side of the emulation).

  status                    tree state (root, sequence number, leaves, revoked identities,
                            SPIRE sync) and which root each satellite currently has
  matrix [-v]               7x7 table: who accepts whom in mTLS (-v: all reasons)
  revoke <agentN>           revoke agentN's workload identity (Leader; also removes
                            its entry in SPIRE so no new SVID is issued)
  revoke-cert <agentN>      revoke only agentN's current workload certificate
  unrevoke <agentN>         lift the identity revocation (entry recreated in SPIRE)
  check <agentA> <agentB>   make agentA connect to agentB right now (real mTLS + PoI
                            exchange) and show both verdicts and why
  spire <agentN>            what SPIRE has issued to agentN (workload + Agent SVID) and
                            whether each is in the tree
  recover-leader            bring the Leader satellite back after root-agent exited or
                            restarted: restart root-agent, nestedA-server, smt-manager in
                            that order (the last two share root-agent's network
                            namespace), then any member agent/satnode that stopped.
                            Needs the ground link (root-agent re-attests to root-server).

Ground-issued revocation (ground-ctl at the ground station; the Leader pulls the
queue at its next pass, applies it in order and sends back signed receipts):
  ground-revoke <agentN> [--wait]       queue revoking agentN's workload identity
  ground-revoke-cert <agentN> [--wait]  queue revoking agentN's current certificate (the one
                                        in its status file now; if it rotates before the pass
                                        the Leader answers no-op)
  ground-unrevoke <agentN> [--wait]     queue lifting the identity revocation
  ground-status                         the ground queue: waiting / sent / receipt of each command,
                                        and the Leader's last poll
  --wait: block until the Leader's receipt comes down (at most 30 min)

Revocation runs on the Leader only: revoke/unrevoke go through smt-manager's admin
socket inside the Leader container (docker exec). Data sources: the Leader's state
(admin API), telemetry/<satellite>/*.json, nestedA-server (spire-server CLI + its log file).
NESTED_DIR overrides the nested-spire directory (default ~/spire/...). It also
sets the container names (<folder name>-<service>-1, e.g. NESTED_DIR=.../nested-spire_30x
-> nested-spire_30x-smt-manager-1); COMPOSE_PROJECT_NAME overrides the prefix.

Wrappers (same subcommands, any working directory; install once with
scripts/install-satctl.sh, which links them into ~/.local/bin):
  satctl      always nested-spire      (the real-time deployment)
  satctl_30   always nested-spire_30x  (the x30 deployment)
They set NESTED_DIR themselves (an exported NESTED_DIR is ignored) and
SATCTL_EXPECT_PROFILE=real / x30. Every subcommand first writes one line to stderr:
  deployment: <folder>, profile <PROFILE>, x<TIME_SCALE>, containers <prefix>-*
and, when SATCTL_EXPECT_PROFILE is set and the folder's .env has another PROFILE,
a warning (the command still runs). stdout is unchanged.
"""
import json, os, re, subprocess, sys, time
from datetime import datetime, timezone

NESTED = os.environ.get("NESTED_DIR", os.path.expanduser("~/spire/spire-tutorials/docker-compose/nested-spire"))
TELE = os.path.join(NESTED, "telemetry")
SERVER_LOG = os.path.join(NESTED, "nestedA", "server-log", "server.log")
# compose project = container name prefix: same rule as docker compose and the
# dashboard (COMPOSE_PROJECT_NAME, else the deployment folder's name), so
# NESTED_DIR=.../nested-spire_30x manages nested-spire_30x-* containers
PROJECT = os.environ.get("COMPOSE_PROJECT_NAME") or os.path.basename(os.path.normpath(NESTED))
COMPOSE = ["docker", "compose", "-f", os.path.join(NESTED, "docker-compose.yaml")]
# docker-compose.yaml requires KEEPER_PROTECT (in the .env set-env.sh writes).
# Without a .env every docker compose command fails ("restart" in
# recover-leader too): give it a placeholder like clean-env.sh does.
if "KEEPER_PROTECT" not in os.environ and not os.path.exists(os.path.join(NESTED, ".env")):
    os.environ["KEEPER_PROTECT"] = "0s"
LEADER = f"{PROJECT}-smt-manager-1"
SERVER = f"{PROJECT}-nestedA-server-1"
GROUND = f"{PROJECT}-ground-ctl-1"
SATS = [f"agent{i}" for i in range(1, 8)]
# the Leader satellite: root-agent owns the network namespace, the other two join it
LEADER_SVCS = ("root-agent", "nestedA-server", "smt-manager")


def ctr(service):
    return f"{PROJECT}-{service}-1"


def tele_file(name):
    """telemetry/<satellite>/<name>.json: each satellite has its own directory
    (mounted only into that satellite), e.g. agent3/agent3-agent.json, leader/leader.json."""
    d = "leader" if name == "leader" else name.split("-")[0]
    return os.path.join(TELE, d, name + ".json")


# ---- helpers -------------------------------------------------------------------

def die(msg, code=1):
    print(msg, file=sys.stderr)
    sys.exit(code)


def run(*args):
    p = subprocess.run(args, capture_output=True, text=True)
    if p.returncode != 0:
        die(f"failed: {' '.join(args[:6])} ...\n{p.stderr.strip() or p.stdout.strip()}")
    if p.stderr.strip():
        print(p.stderr.strip(), file=sys.stderr)
    return p.stdout


def admin(*args):
    """smt-manager admin API, inside the Leader container only."""
    out = run("docker", "exec", LEADER, "/opt/sat/bin/smt-manager", "admin", *args)
    return json.loads(out) if out.strip() else None


def spire(*args):
    return run("docker", "exec", SERVER, "/opt/spire/bin/spire-server", *args)


def tele(name):
    try:
        with open(tele_file(name)) as f:
            return json.load(f)
    except FileNotFoundError:
        return None


def container(c):
    """(status, started_at datetime) of a container, or None if it does not exist."""
    p = subprocess.run(["docker", "inspect", "-f", "{{.State.Status}}|{{.State.StartedAt}}", c],
                       capture_output=True, text=True)
    if p.returncode != 0:
        return None
    status, started = p.stdout.strip().split("|", 1)
    return status, ts(started)


def leader_problem():
    """None if the Leader satellite is up, else why it is not. nestedA-server and
    smt-manager share root-agent's network namespace: if root-agent exits, they lose
    their network while still shown as running; if root-agent was restarted after
    them, they are still attached to its old (gone) namespace."""
    s = {svc: container(ctr(svc)) for svc in LEADER_SVCS}
    ra = s["root-agent"]
    if ra is None:
        return "root-agent container does not exist"
    if ra[0] != "running":
        return (f"root-agent is {ra[0]}: nestedA-server and smt-manager have no network, "
                "members fail-closed after 30 s")
    for svc in ("nestedA-server", "smt-manager"):
        x = s[svc]
        if x is None or x[0] != "running":
            return f"{svc} is {x[0] if x else 'missing'}"
        if x[1] and ra[1] and x[1] < ra[1]:
            return (f"root-agent restarted at {ra[1]:%H:%M:%S} UTC, after {svc} started: {svc} is still on "
                    "root-agent's old network namespace (no network)")
    return None


# satnode rewrites its status file every 5 s and dials every peer every 20 s;
# older data means the satellite is not running (stopped, paused, crashed)
STALE_STATUS = 15
STALE_MTLS = 50
LEADER_SILENCE = 30  # satnode -max-leader-silence: beyond it the satellite rejects every peer


def tele_age(name, t):
    """Seconds since satnode last wrote this status file."""
    w = ts(t.get("written")) if t else None
    if w:
        return (datetime.now(timezone.utc) - w).total_seconds()
    try:
        return datetime.now().timestamp() - os.path.getmtime(tele_file(name))
    except OSError:
        return None


def ts(s):
    """Go RFC3339 (nanoseconds) -> aware datetime."""
    if not s or s.startswith("0001-"):
        return None
    # Go drops trailing zeros, so the fraction has 1-9 digits; Python 3.10's
    # fromisoformat only takes 3 or 6: pad or cut it to exactly 6
    s = re.sub(r"\.(\d+)", lambda m: "." + (m.group(1) + "000000")[:6], s.replace("Z", "+00:00"))
    return datetime.fromisoformat(s)


def dur(sec):
    sec = int(sec)
    neg, sec = sec < 0, abs(sec)
    h, m, s = sec // 3600, sec % 3600 // 60, sec % 60
    t = f"{h}h{m:02d}m" if h else (f"{m}m{s:02d}s" if m else f"{s}s")
    return "-" + t if neg else t


def until(s):
    t = ts(s)
    return dur((t - datetime.now(timezone.utc)).total_seconds()) if t else "?"


def ago(s):
    t = ts(s)
    return dur((datetime.now(timezone.utc) - t).total_seconds()) + " ago" if t else "never"


def sat(name):
    if name not in SATS:
        die(f"unknown satellite {name!r} (agent1..agent7)", 2)
    return name


def wid(name):
    return f"spiffe://example.org/nestedA/{name}/workload"


def short(x, n=8):
    return (x[:n] + "..") if x else "-"


def dec2hex(d):
    return "%032X" % int(d)


# ---- status ----------------------------------------------------------------------

def cmd_status():
    lp = leader_problem()
    if lp:
        print(f"LEADER DOWN: {lp}\n  recover with: satctl recover-leader (needs the ground link)\n")
    st = admin("state")
    r = st["root"]
    leaves = st["leaves"]
    agents = sum(1 for l in leaves if l["kind"] == "agent")
    print(f"Leader (smt-manager)  epoch {r['epoch']}  update #{r['seq']}  root {short(r['root'], 16)}"
          f"  last revocation #{r.get('last_revoke', 0)}")
    print(f"  leaves: {len(leaves)} live ({agents} Agent-SVID, {len(leaves) - agents} workload SVID); "
          f"{len(st['revoked_leaves'])} revoked certificates not yet expired")
    print(f"  revoked identities: {', '.join(st['revoked_ids']) or 'none'}")
    sp = st.get("spire")
    if sp:
        unreg = ", ".join(f"{u['spiffe_id'].split('/')[-2] if u['kind'] == 'workload' else u['spiffe_id'][-12:]}"
                          f"({u['kind']} {short(u['serial'])})" for u in sp["unregistered"]) or "none"
        print(f"  SPIRE sync: snapshot {ago(sp['last_sync'])}, {sp['agents']} agents, {sp['entries']} entries, "
              f"banned: {', '.join(a[-12:] for a in sp['banned']) or 'none'}, "
              f"suspended: {', '.join(sp['suspended']) or 'none'}")
        print(f"              issued but not in the tree: {unreg}")
        print(f"              last SPIRE change: {sp.get('last_event') or '-'}"
              + (f"\n              last error: {sp['last_error']}" if sp.get("last_error") else ""))
    if st.get("state_error"):
        print(f"  STATE NOT SAVED: {st['state_error']} (a Leader restart would lose recent changes)")
    elif not st.get("state_file"):
        print("  state kept in memory only (smt-manager without -state): a Leader restart loses all revocations")
    live = {l["serial"] for l in leaves}
    now = datetime.now(timezone.utc)
    stale_rows = 0
    print()
    print(f"{'satellite':10}{'role':10}{'data age':10}{'serial':12}{'expires in':12}{'root':8}{'floor':7}{'PoI':6}{'in tree':9}note")
    for s in SATS:
        for role, f in (("workload", s), ("agent", s + "-agent")):
            t = tele(f)
            if not t:
                print(f"{s:10}{role:10}(no status)")
                continue
            age = tele_age(f, t)
            stale = age is None or age > STALE_STATUS
            stale_rows += stale
            behind = "" if t["root"]["seq"] >= r["seq"] else "*"
            note = t.get("note") or t.get("last_error") or ""
            if t.get("revoked"):
                note = "REVOKED " + note
            ll = ts(t.get("last_leader"))
            silent = (now - ll).total_seconds() if ll else None
            if role == "workload" and t.get("registered") and silent is not None and silent > LEADER_SILENCE:
                note = f"NO LEADER CONTACT for {dur(silent)}: rejects every peer (fail-closed). " + note
            if stale:
                note = "STALE: satnode not writing status (stopped/paused?), values below are old. " + note
            age_s = "?" if age is None else dur(age)
            print(f"{s:10}{role:10}{age_s + ('!' if stale else ''):10}{short(t.get('serial')):12}{until(t.get('not_after')):12}"
                  f"{'#' + str(t['root']['seq']) + behind:8}{'#' + str(t.get('revoke_floor', 0)):7}"
                  f"{('ok' if t.get('poi_valid') else 'BAD'):6}{('yes' if t.get('serial') in live else 'NO'):9}{note[:110]}")
    print(f"\n  data age: when the satellite last wrote its status (normally every 5 s; ! = older than {STALE_STATUS} s, the row is stale)"
          f"\n  root: the latest root update this satellite has applied (* = behind the Leader's #{r['seq']})"
          f"\n  floor: roots older than this are no longer accepted (last revocation/rotation it knows of)"
          f"\n  in tree: checked against the Leader now; serial/root/floor/PoI are the satellite's own report")
    if stale_rows:
        print(f"\n  {stale_rows} stale row(s): use 'check <agentA> <agentB>' for a live test")


# ---- matrix ----------------------------------------------------------------------

def cmd_matrix(verbose=False):
    now = datetime.now(timezone.utc)
    print("row = satellite that connected, column = peer;  OK = both accepted;  * = old result (see below)\n")
    print(f"{'':8}" + "".join(f"{n:8}" for n in SATS))
    reasons, stale_rows = [], []
    for a in SATS:
        st = tele(a)
        if not st:
            print(f"{a:8}(no status)")
            continue
        rowage = tele_age(a, st)
        out = st.get("mtls_outbound") or {}
        row = f"{a:8}"
        for b in SATS:
            if a == b:
                row += f"{'-':8}"
                continue
            r = out.get(b)
            if not r:
                row += f"{'?':8}"
                continue
            age = (now - ts(r["at"])).total_seconds()
            old = age > STALE_MTLS
            row += f"{('OK' if r['ok'] else 'REJECT') + ('*' if old else ''):8}"
            if verbose or not r["ok"] or old:
                reasons.append(f"  {a} -> {b}: {r['reason']} (peer serial {short(r.get('peer_serial'))}, {dur(age)} ago"
                               + (", OLD" if old else "") + ")")
        notes = []
        if st.get("revoked"):
            notes.append("own cert revoked")
        if rowage is None or rowage > STALE_STATUS:
            notes.append(f"STALE: last status {dur(rowage) + ' ago' if rowage is not None else 'unknown'}")
            stale_rows.append(a)
        print(row + (f"  [{'; '.join(notes)}]" if notes else ""))
    if reasons:
        print("\n" + "\n".join(reasons))
    print(f"\n  each cell is the latest round (every 20 s); * = older than {STALE_MTLS} s: the row's satellite has not"
          " dialed since (stopped, paused or cut off), so the cell is NOT the current state")
    if stale_rows:
        print(f"  stale rows: {', '.join(stale_rows)} - use 'check {stale_rows[0]} <peer>' to test now")


# ---- revoke / unrevoke -------------------------------------------------------------

def cmd_revoke(name):
    r = admin("revoke", "-spiffe-id", wid(name))
    print(f"revoked identity {wid(name)} at the Leader: update #{r['seq']} root {short(r['root'], 16)}")
    left = json.loads(spire("entry", "show", "-spiffeID", wid(name), "-output", "json") or "{}").get("entries") or []
    print(f"SPIRE: {'entry removed, nestedA-server issues no more SVIDs for it' if not left else 'entry STILL present: ' + str(len(left))}")


def cmd_revoke_cert(name):
    t = tele(name)
    if not t or not t.get("leaf"):
        die(f"no current certificate known for {name} ({os.path.relpath(tele_file(name), NESTED)})")
    r = admin("revoke", "-leaf", t["leaf"])
    print(f"revoked {name}'s certificate serial {t['serial']} (leaf {short(t['leaf'], 16)}): update #{r['seq']}")
    print("the identity stays valid: SPIRE keeps issuing, the next SVID is accepted again")


def cmd_unrevoke(name):
    # the Leader lifts the revocation in the tree first; a SPIRE failure comes
    # back as an error, but the entry check below says what actually happened
    p = subprocess.run(["docker", "exec", LEADER, "/opt/sat/bin/smt-manager", "admin", "unrevoke",
                        "-spiffe-id", wid(name)], capture_output=True, text=True)
    left = json.loads(spire("entry", "show", "-spiffeID", wid(name), "-output", "json") or "{}").get("entries") or []
    print(f"unrevoked {wid(name)} at the Leader")
    if left:
        print(f"SPIRE entry present ({left[0]['id']}): the satellite registers again as soon as SPIRE gives it a new SVID"
              " (a few seconds)")
    else:
        print("SPIRE entry NOT present: SPIRE issues no SVID for this identity, so the satellite does NOT come back.")
        print("  create the entry again on nestedA-server (spire-server entry create ... -spiffeID " + wid(name) + ")")
    if p.returncode != 0:
        print(f"Leader reported: {' '.join((p.stdout + ' ' + p.stderr).split())}", file=sys.stderr)
        sys.exit(1)


# ---- ground-ctl ------------------------------------------------------------------

def ground(*args, check=True):
    """ground-ctl admin API, inside the ground-ctl container (ground station) only."""
    p = subprocess.run(["docker", "exec", GROUND, "/opt/sat/bin/ground-ctl", *args], capture_output=True, text=True)
    if check and p.returncode != 0:
        die(f"ground-ctl {args[0]}: {(p.stderr or p.stdout).strip()}")
    return p


def cmd_ground_queue(action, name, wait, leaf=None):
    target = ["-leaf", leaf] if leaf else ["-spiffe-id", wid(name)]
    out = ground(action, *target, "-note", f"satctl ground-{action}{'-cert' if leaf else ''} {name}").stdout.strip()
    print(out)
    m = re.match(r"queued #(\d+)", out)
    if not wait or not m:
        return
    print("waiting for the Leader's receipt (next pass)...", flush=True)
    p = ground("wait", "-seq", m.group(1), "-timeout", "30m", check=False)
    print((p.stdout + p.stderr).strip())
    if p.returncode != 0:
        sys.exit(1)


def cmd_ground_revoke_cert(name, wait):
    t = tele(name)
    if not t or not t.get("leaf"):
        die(f"no current certificate known for {name} ({os.path.relpath(tele_file(name), NESTED)})")
    print(f"{name}'s certificate now: serial {t['serial']} (leaf {short(t['leaf'], 16)})")
    cmd_ground_queue("revoke", name, wait, leaf=t["leaf"])


def cmd_ground_status():
    print(ground("status").stdout.rstrip())
    st = admin("state") or {}
    g = st.get("ground")
    if not g:
        print("Leader: ground uplink not configured (smt-manager without -ground-url)")
        return
    contact = ago(datetime.fromtimestamp(g["last_contact_ms"] / 1000, timezone.utc).isoformat()) if g.get("last_contact_ms") else "never"
    print(f"Leader side: handled up to #{g['last_seq']}, last contact {contact}, "
          f"{g['unacked']} receipt(s) not yet down" + (f", last error: {g['last_error']}" if g.get("last_error") else ""))


# ---- check ---------------------------------------------------------------------

def cmd_check(a, b):
    if a == b:
        die("check needs two different satellites", 2)
    out = run("docker", "exec", "-u", "1001", ctr(f"satnode{a[5:]}"), "/opt/sat/bin/satnode",
              "-role", "check", "-name", a, "-peer", b)
    r = json.loads(out)
    if r.get("error"):
        die(r["error"])
    v = lambda x: "ACCEPT" if x.get("accept") else "REJECT"
    print(f"{a} -> {b}: mTLS + PoI exchange now ({r['ms']} ms)")
    print(f"  {a} presented serial {short(r['my_serial'])}, holds root #{r['my_root_seq']} (floor #{r['my_revoke_floor']})")
    if r.get("peer_serial"):
        print(f"  {b} presented serial {short(r['peer_serial'])} ({r.get('peer_id')})")
    print(f"  {a}'s verdict on {b}: {v(r['mine'])} - {r['mine'].get('reason', '')}")
    if r.get("peer_serial"):
        print(f"  {b}'s verdict on {a}: {v(r['theirs'])} - {r['theirs'].get('reason', '')}")
    print(f"  result: {'OK, both accepted' if r['ok'] else 'REJECTED'}")


# ---- spire -----------------------------------------------------------------------

def tree_status(serial, st):
    for l in st["leaves"]:
        if l["serial"] == serial:
            return f"IN TREE (registered {ago(l['registered'])})"
    for l in st["revoked_leaves"]:
        if l["serial"] == serial:
            return f"REVOKED ({l.get('revoked_why') or 'revoked'})"
    for u in (st.get("spire") or {}).get("unregistered", []):
        if u["serial"] == serial:
            return "NOT IN TREE: issued by SPIRE but not registered (satnode down?)"
    return "not in tree (superseded by a newer SVID, expired, or not registered yet)"


def cmd_spire(name):
    st = admin("state")
    print(f"== {name}: what SPIRE (nestedA-server) has issued, and the tree ==\n")

    entries = json.loads(spire("entry", "show", "-spiffeID", wid(name), "-output", "json") or "{}").get("entries") or []
    print(f"workload identity {wid(name)}")
    if not entries:
        rev = wid(name) in st["revoked_ids"]
        print(f"  SPIRE entry: none{' (identity revoked at the Leader: entry removed)' if rev else ''}"
              " -> SPIRE issues no SVID for it")
    for e in entries:
        p = e["parent_id"]
        print(f"  SPIRE entry {e['id']}  parent ...{p['path'][-12:]}  revision {e['revision_number']}  TTL {e['x509_svid_ttl']}s")
    issued = []
    try:
        with open(SERVER_LOG) as f:
            for line in f:
                if "Signed X509 SVID" in line and wid(name) in line:
                    d = json.loads(line)
                    if d.get("spiffe_id") == wid(name) and d.get("serial_num"):
                        issued.append(d)
    except (FileNotFoundError, PermissionError) as e:
        print(f"  (server log not readable: {e})")
    t = tele(name) or {}
    if issued:
        d = issued[-1]
        serial = dec2hex(d["serial_num"])
        print(f"  latest SVID SPIRE issued: serial {serial}")
        print(f"      issued {ago(d['time'])}, expires in {until(d['expiration'])}, entry {d.get('entry_id', '?')}")
        print(f"      tree: {tree_status(serial, st)}")
        held = t.get("serial")
        print(f"      satnode holds: {short(held)}" + ("  (the same one)" if held == serial else "  (a different one)" if held else ""))
        print(f"  SVIDs issued to it in the current server log: {len(issued)}")
    else:
        print("  no issuance in the current server log (rotated/truncated); satnode holds "
              f"{short(t.get('serial'))}: {tree_status(t.get('serial'), st) if t.get('serial') else '-'}")

    print()
    agents = json.loads(spire("agent", "list", "-output", "json") or "{}").get("agents") or []
    mine = [a for a in agents if any(s["value"] == f"subject:cn:{name}" for s in a.get("selectors") or [])]
    ta = tele(name + "-agent") or {}
    if not mine:
        print(f"Agent-SVID: no attested agent for {name} in SPIRE (evicted?)"
              + (f"; satnode last had {ta.get('spiffe_id')}" if ta.get("spiffe_id") else ""))
        return
    a = mine[0]
    aid = "spiffe://%s%s" % (a["id"]["trust_domain"], a["id"]["path"])
    serial = dec2hex(a["x509svid_serial_number"])
    exp = datetime.fromtimestamp(int(a["x509svid_expires_at"]), timezone.utc).isoformat()
    print(f"Agent-SVID {aid}")
    print(f"  SPIRE: serial {serial}, expires in {until(exp)}, banned: {a.get('banned', False)}")
    print(f"  tree: {tree_status(serial, st)}")
    print(f"  satnode (agent role) holds: {short(ta.get('serial'))}"
          + ("  (the same one)" if ta.get("serial") == serial else ""))


# ---- recover-leader ----------------------------------------------------------------

def wait_for(cond, timeout, step=2):
    t0 = time.time()
    while time.time() - t0 < timeout:
        if cond():
            return True
        time.sleep(step)
    return False


def quiet(*args):
    return subprocess.run(args, capture_output=True, text=True).returncode == 0


def running(c):
    x = container(c)
    return bool(x) and x[0] == "running"


def cmd_recover_leader():
    lp = leader_problem()
    print(f"Leader: {lp or 'up (restarting it anyway)'}\n")

    print("1/3 restart root-agent (re-attests to root-server over the ground link)")
    run(*COMPOSE, "restart", "root-agent")
    if not wait_for(lambda: quiet("docker", "exec", ctr("root-agent"), "/opt/spire/bin/spire-agent", "healthcheck",
                                  "-socketPath", "/opt/spire/sockets/workload_api.sock"), 90):
        tail = subprocess.run(["docker", "logs", "--tail", "3", ctr("root-agent")], capture_output=True, text=True)
        die("root-agent is not healthy after 90 s. Most likely the ground link is down (no pass now, or the\n"
            "dashboard's link simulation blocks it): it keeps retrying by itself (restart: unless-stopped);\n"
            "run 'satctl recover-leader' again while the Leader is over the ground station.\n"
            "  root-agent log: " + " | ".join((tail.stdout + tail.stderr).strip().splitlines()[-3:])[:600])
    print("    root-agent attested and healthy")

    print("2/3 restart nestedA-server (joins root-agent's new network namespace)")
    run(*COMPOSE, "restart", "nestedA-server")
    if not wait_for(lambda: quiet("docker", "exec", SERVER, "/opt/spire/bin/spire-server", "healthcheck"), 90):
        die("nestedA-server is not healthy after 90 s: docker logs " + SERVER)
    print("    nestedA-server healthy")

    print("3/3 restart smt-manager (tree state is reloaded from its state file)")
    run(*COMPOSE, "restart", "smt-manager")
    if not wait_for(lambda: quiet("docker", "exec", LEADER, "/opt/sat/bin/smt-manager", "admin", "state"), 60):
        die("smt-manager admin API does not answer after 60 s: docker logs " + LEADER)
    st = admin("state")
    print(f"    smt-manager up: update #{st['root']['seq']}, {len(st['leaves'])} live leaves")

    # members whose agent exited meanwhile (their Agent-SVID can expire while
    # nestedA-server is unreachable): agent first, satnode joins its namespaces
    print("\nmember satellites:")
    for s in SATS:
        agent, node = ctr(f"nestedA-{s}"), ctr(f"satnode{s[5:]}")
        if running(agent) and running(node):
            print(f"  {s}: running")
            continue
        if not running(agent):
            # an agent stopped with an expired/refused SVID may need a second start
            for _ in range(4):
                quiet("docker", "restart", agent)
                time.sleep(8)
                if running(agent):
                    break
        quiet("docker", "restart", node)
        ok = running(agent) and running(node)
        print(f"  {s}: {'restarted' if ok else 'STILL DOWN (docker logs ' + agent + ')'}")
    lp = leader_problem()
    print(f"\nLeader: {lp or 'up'}. Members re-register within about 30 s: check with 'satctl status' / 'satctl matrix'.")
    if lp:
        sys.exit(1)


# ---- deployment header -------------------------------------------------------------

def profile_env():
    """<NESTED_DIR>/.env written by set-env.sh <profile> (same reading as test-revocation.py)."""
    try:
        with open(os.path.join(NESTED, ".env")) as f:
            return dict(l.strip().split("=", 1) for l in f if "=" in l and not l.lstrip().startswith("#"))
    except OSError:
        return {}


def deployment_header():
    """One stderr line naming the deployment this command acts on (stdout stays unchanged),
    plus a warning when the satctl / satctl_30 wrapper expects another profile."""
    folder = os.path.basename(os.path.normpath(NESTED))
    env = profile_env()
    prof = env.get("PROFILE")
    if prof:
        what = f"profile {prof}, x{env.get('TIME_SCALE', '?')}"
    else:
        what = "profile unknown (no .env)"
    print(f"deployment: {folder}, {what}, containers {PROJECT}-*", file=sys.stderr, flush=True)
    expect = os.environ.get("SATCTL_EXPECT_PROFILE")
    if expect and prof and prof != expect:
        name = os.environ.get("SATCTL_COMMAND") or "satctl"
        print(f"warning: {name} expects profile {expect} but {folder} is deployed with {prof}",
              file=sys.stderr, flush=True)


# ---- main ------------------------------------------------------------------------

def main(argv):
    if not argv or argv[0] in ("-h", "--help", "help"):
        print(__doc__)
        return
    cmd, args = argv[0], argv[1:]
    need = {"status": 0, "matrix": 0, "revoke": 1, "revoke-cert": 1, "unrevoke": 1, "check": 2, "spire": 1,
            "recover-leader": 0, "ground-revoke": 1, "ground-revoke-cert": 1, "ground-unrevoke": 1,
            "ground-status": 0}
    if cmd not in need:
        die(f"unknown command {cmd!r}\n{__doc__}", 2)
    deployment_header()
    if cmd == "matrix":
        return cmd_matrix("-v" in args)
    if len(args) < need[cmd]:
        die(__doc__, 2)
    if cmd == "status":
        cmd_status()
    elif cmd == "revoke":
        cmd_revoke(sat(args[0]))
    elif cmd == "revoke-cert":
        cmd_revoke_cert(sat(args[0]))
    elif cmd == "unrevoke":
        cmd_unrevoke(sat(args[0]))
    elif cmd == "check":
        cmd_check(sat(args[0]), sat(args[1]))
    elif cmd == "spire":
        cmd_spire(sat(args[0]))
    elif cmd == "recover-leader":
        cmd_recover_leader()
    elif cmd == "ground-revoke":
        cmd_ground_queue("revoke", sat(args[0]), "--wait" in args)
    elif cmd == "ground-revoke-cert":
        cmd_ground_revoke_cert(sat(args[0]), "--wait" in args)
    elif cmd == "ground-unrevoke":
        cmd_ground_queue("unrevoke", sat(args[0]), "--wait" in args)
    elif cmd == "ground-status":
        cmd_ground_status()


if __name__ == "__main__":
    main(sys.argv[1:])
