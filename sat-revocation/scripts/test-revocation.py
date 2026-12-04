#!/usr/bin/env python3
"""End-to-end revocation tests against the running nested SPIRE + SMT deployment.

Scenarios (each reports PASS/FAIL and timings):
  T0  baseline: every satellite registered, same signed root, 7x7 mTLS accepted
  T0  member satellites hold no Leader signing key, smt-manager, admin socket
      or SPIRE server admin socket (nestedA/server-api, root/server-api)
  T1  attack probe from agent3 against agent1 (valid / forged / foreign PoI);
      agent3 (a member) is refused when it calls revoke/unrevoke; the Leader
      revokes its certificate (admin socket) and the old PoI is replayed
  T2  certificate revocation propagation: update reaches every member, every
      peer rejects agent3 in mTLS
  T3  certificate-level revocation does not block the identity: agent3's next
      SVID registers and is accepted again
  T4  identity revocation while agent5 is cut off the ISL: agent5 catches up
      on reconnect and rejects agent3; the revocation reaches SPIRE (agent3's
      entry is removed) so SPIRE issues no further SVID for agent3
  T5  unrevoke: the entry is back in SPIRE, agent3 registers again and is accepted
  T6  satellite revocation: agent6's Agent-SVID and Workload-SVID identities
      both leave the tree, SPIRE bans agent6; unrevoke + restart restores it
  T7  SPIRE-side entry deletion (spire-server entry delete, not the Leader API):
      the Leader revokes agent4's workload leaf at once and peers reject it;
      recreating the entry lets agent4 back in
  T8  SPIRE-side agent ban (spire-server agent ban): agent7's Agent-SVID and
      workload leaves are revoked at once; evict + restart restores it
  T9  SVID issued while the holder's satnode is down: listed by the Leader as
      issued-but-unregistered, cleared once satnode is back
  T10 ground outage: root-agent's Agent-SVID outlives the longest gap between
      passes; with the ground link cut the Leader still revokes/unrevokes and
      members keep verifying; root-agent syncs again after reconnect
  T11 root-agent exits while the ground link is cut: Docker restarts it, it
      attests again once the link is back, and satctl recover-leader brings
      nestedA-server, smt-manager and the members back (tree kept)

Workload SVID rotation drives T3-T5; the waits scale with the deployed TTL
(experiment default 30 s, WORKLOAD_SVID_TTL=<seconds> bash scripts/set-env.sh).
Usage: python3 scripts/test-revocation.py          (NESTED_DIR overrides the location; the
                                                     container names follow its folder name)
       python3 scripts/test-revocation.py ground   (T10, T11 only)
       --allow-netem   run even though netem is on the ground link (see below)

The dashboard simulates the ground link by default (tc netem, loss 100% while
the Leader is out of view). T10/T11 reconnect the link and expect it to work,
so the run stops (exit 2) when the ground bridge carries netem: start the
dashboard with LINK_SIM=off, or switch the simulation off on the page.
"""
import json, os, re, subprocess, sys, time
from datetime import datetime, timezone

NESTED = os.environ.get("NESTED_DIR", os.path.expanduser("~/spire/spire-tutorials/docker-compose/nested-spire"))
TELE = os.path.join(NESTED, "telemetry")
# compose project = container name prefix: COMPOSE_PROJECT_NAME, else the deployment folder's
# name (same rule as docker compose, satctl and the dashboard): NESTED_DIR=.../nested-spire_30x
# tests the nested-spire_30x-* containers
PROJECT = os.environ.get("COMPOSE_PROJECT_NAME") or os.path.basename(os.path.normpath(NESTED))


def cname(service):
    return f"{PROJECT}-{service}-1"
SATS = [f"agent{i}" for i in range(1, 8)]
ROUND = 25  # mTLS rounds run every 20 s


def sh(*args, check=True):
    return subprocess.run(args, capture_output=True, text=True, check=check).stdout


def leader_url():
    # looked up on every call: root-agent's address changes when it restarts (T11)
    return "https://%s:9090" % sh("docker", "inspect", "-f",
                                 '{{(index .NetworkSettings.Networks "%s_space_net").IPAddress}}' % PROJECT,
                                 cname("root-agent")).strip()


LEADER = leader_url()


def api(path):
    # the member API (:9090) is mTLS with SPIRE SVIDs and the host has none:
    # read the Leader's state over its admin socket (same JSON as /v1/state)
    assert path == "/v1/state", path
    return admin("state")


LEADER_CTR = cname("smt-manager")


def admin(cmd, **kw):
    """Leader-only admin API: runs smt-manager's admin client inside the
    Leader's smt-manager container (the admin socket exists nowhere else)."""
    args = ["docker", "exec", LEADER_CTR, "/opt/sat/bin/smt-manager", "admin", cmd]
    for k, v in kw.items():
        args += ["-" + k.replace("_", "-"), v]
    out = sh(*args)
    return json.loads(out) if out.strip() else None


def tele(name):
    # telemetry/<satellite>/<name>.json: each satellite writes only its own directory
    with open(os.path.join(TELE, name.split("-")[0], name + ".json")) as f:
        return json.load(f)


def ts(s):
    # Go drops trailing zeros, so the fraction has 1-9 digits; Python 3.10's
    # fromisoformat only takes 3 or 6: pad or cut it to exactly 6
    s = re.sub(r"\.(\d+)", lambda m: "." + (m.group(1) + "000000")[:6], s.replace("Z", "+00:00"))
    return datetime.fromisoformat(s).timestamp()


def wait(cond, timeout, step=1.0):
    t0 = time.time()
    while time.time() - t0 < timeout:
        try:
            if cond():
                return True, time.time() - t0
        except (FileNotFoundError, KeyError, json.JSONDecodeError):
            pass
        time.sleep(step)
    return False, time.time() - t0


def verdicts(target, since, exclude=()):
    """Fresh (after `since`) outbound verdicts of every other satellite on target."""
    out = {}
    for s in SATS:
        if s == target or s in exclude:
            continue
        r = (tele(s).get("mtls_outbound") or {}).get(target)
        if r and ts(r["at"]) > since:
            out[s] = r["ok"]
    return out


def all_reject(target, since, exclude=()):
    v = verdicts(target, since, exclude)
    return len(v) == 6 - len(exclude) and not any(v.values())


def all_accept(target, since, exclude=()):
    v = verdicts(target, since, exclude)
    return len(v) == 6 - len(exclude) and all(v.values())


def leader_ids():
    return {l["spiffe_id"] for l in api("/v1/state")["leaves"]}


RESULTS = []


def record(test, ok, detail):
    RESULTS.append((test, ok, detail))
    print(f"[{'PASS' if ok else 'FAIL'}] {test}: {detail}", flush=True)


def wid(sat):
    return f"spiffe://example.org/nestedA/{sat}/workload"


SERVER_LOG = os.path.join(NESTED, "nestedA", "server-log", "server.log")


def spire(*args, check=True):
    """spire-server CLI of nestedA-server (the Leader's SPIRE server)."""
    return sh("docker", "exec", cname("nestedA-server"), "/opt/spire/bin/spire-server", *args, check=check)


def spire_entries(spiffe_id):
    out = json.loads(spire("entry", "show", "-spiffeID", spiffe_id, "-output", "json") or "{}")
    return out.get("entries") or []


def spire_agent(agent_id):
    for a in json.loads(spire("agent", "list", "-output", "json")).get("agents") or []:
        if "spiffe://%s%s" % (a["id"]["trust_domain"], a["id"]["path"]) == agent_id:
            return a
    return None


def issued_since(spiffe_id, t):
    """Workload SVIDs SPIRE signed for spiffe_id after unix time t (server log)."""
    n = 0
    with open(SERVER_LOG) as f:
        for line in f:
            if "Signed X509 SVID" in line and spiffe_id in line:
                d = json.loads(line)
                if d.get("spiffe_id") == spiffe_id and ts(d["time"]) >= int(t):
                    n += 1
    return n


def leaf_of(spiffe_id):
    for l in api("/v1/state")["leaves"]:
        if l["spiffe_id"] == spiffe_id:
            return l
    return None


def revoked_why(serial):
    for l in api("/v1/state")["revoked_leaves"]:
        if l["serial"] == serial:
            return l.get("revoked_why", "")
    return ""


def restart_satellite(sat):
    """Start a member satellite again after its agent stopped (banned):
    agent first (satnode joins its network/PID namespace), then satnode.
    An agent evicted while still running keeps its old SVID, so its first
    restart is refused by the server; it drops that SVID when it exits and
    re-attests on the next start. Restart until it stays up."""
    agent = cname(f"nestedA-{sat}")
    for _ in range(4):
        sh("docker", "restart", agent)
        time.sleep(8)
        if sh("docker", "inspect", "-f", "{{.State.Running}}", agent).strip() == "true":
            break
    sh("docker", "restart", cname(f"satnode{sat[5:]}"))


def wait_gone(spiffe_id, timeout=10):
    """Poll the Leader until spiffe_id has no live leaf; seconds it took."""
    return wait(lambda: leaf_of(spiffe_id) is None, timeout, 0.02)


# ---- ground link (Leader <-> root-server) ------------------------------------------

GROUND_NET = f"{PROJECT}_ground_link"
ROOT_AGENT = cname("root-agent")
def _profile_env():
    try:
        with open(os.path.join(NESTED, ".env")) as f:
            return dict(l.strip().split("=", 1) for l in f if "=" in l and not l.lstrip().startswith("#"))
    except OSError:
        return {}


def _seconds(d):
    d = str(d)
    return int(d[:-1]) * {"h": 3600, "m": 60, "s": 1}[d[-1]] if d[-1:] in "hms" else int(d)


# Values of the deployed profile (.env from set-env.sh <profile>; x30 when
# there is none). The Leader's certificates (root-agent Agent-SVID,
# intermediate CA: real 48 h, x30 96 min) are renewed by SPIRE at half life,
# so at any moment they have more than the normal outage, scenario (1) =
# 12 h of the design (x30: 24 min), left. root-ca-keeper switches root CA
# before the active one has <= that lifetime left, so they always get it in
# full. Scenario (2), 24 h design (x30 48 min), equals half the lifetime: it
# is survived only if it does not start just before a renewal.
_PENV = _profile_env()
TIME_SCALE = float(_PENV.get("TIME_SCALE") or 30)
NORMAL_GROUND_OUTAGE = int(12 * 3600 / TIME_SCALE)
LEADER_CERT_TTL = _seconds(_PENV.get("ROOT_AGENT_TTL") or "96m")
SPIRE_CACHE_LAG = 6  # s: nestedA-server's entry cache refresh (about 5 s) + margin
GROUND_OUTAGE = 120  # seconds the test cuts the link for (root-agent syncs every 5 s)


def root_spire(*args, check=True):
    return sh("docker", "exec", cname("root-server"), "/opt/spire/bin/spire-server", *args, check=check)


def root_agent_record():
    agents = json.loads(root_spire("agent", "list", "-output", "json")).get("agents") or []
    return agents[0] if agents else None


def ctr_state(c):
    out = sh("docker", "inspect", "-f", "{{.State.Status}}|{{.State.StartedAt}}|{{.RestartCount}}", c, check=False).strip()
    if not out:
        return None, 0.0, 0
    st, started, n = out.split("|")
    return st, ts(started), int(n)


def leader_down():
    """Why the Leader satellite is down, or None (same rule as satctl recover-leader)."""
    ra = ctr_state(ROOT_AGENT)
    if ra[0] != "running":
        return f"root-agent {ra[0]}"
    for svc in ("nestedA-server", "smt-manager"):
        x = ctr_state(cname(svc))
        if x[0] != "running":
            return f"{svc} {x[0]}"
        if x[1] < ra[1]:
            return f"{svc} on root-agent's old network namespace"
    return None


def ground(up):
    """Cut or restore the ground link (root-agent's ground_link interface). Retried:
    root-agent may be between restarts, and a link left cut would break later runs."""
    for _ in range(15):
        nets = sh("docker", "inspect", "-f", "{{json .NetworkSettings.Networks}}", ROOT_AGENT, check=False)
        if (GROUND_NET in nets) == up:
            return True
        sh("docker", "network", "connect" if up else "disconnect", GROUND_NET, ROOT_AGENT, check=False)
        time.sleep(1)
    print(f"    WARNING: could not {'restore' if up else 'cut'} the ground link "
          f"(docker network {'connect' if up else 'disconnect'} {GROUND_NET} {ROOT_AGENT})", flush=True)
    return False


def sync_failures(since):
    p = subprocess.run(["docker", "logs", "--since", str(int(since)), ROOT_AGENT], capture_output=True, text=True)
    return sum("Synchronize failed" in l or "Could not reattest" in l for l in (p.stdout + p.stderr).splitlines())


def ca_left(container):
    """Seconds the active X.509 CA of a SPIRE server has left, or None."""
    out = sh("docker", "exec", container, "/opt/spire/bin/spire-server", "localauthority", "x509", "show",
             "-output", "json", check=False)
    try:
        return int(json.loads(out)["active"]["expires_at"]) - time.time()
    except (ValueError, KeyError, TypeError):
        return None


def ground_outage_tests():
    # T10a the Leader's certificates outlive the normal ground outage --------
    ra = root_agent_record()
    left = int(ra["x509svid_expires_at"]) - time.time() if ra else 0
    root_left, inter_left = ca_left(cname("root-server")), ca_left(cname("nestedA-server"))
    keeper = ctr_state(cname("root-ca-keeper"))[0]
    record("T10 the Leader's certificates outlive the normal ground outage (scenario 1); "
           "the root CA can sign them in full",
           bool(ra) and left > NORMAL_GROUND_OUTAGE and inter_left is not None and inter_left > NORMAL_GROUND_OUTAGE
           and root_left is not None and root_left > LEADER_CERT_TTL and keeper == "running",
           f"root-agent Agent-SVID {left / 60:.0f} min left, intermediate CA {(inter_left or 0) / 60:.0f} min, "
           f"root CA {(root_left or 0) / 60:.0f} min (must stay > {LEADER_CERT_TTL // 60}, root-ca-keeper {keeper}); "
           f"normal outage {NORMAL_GROUND_OUTAGE // 60} min; "
           f"restart policy {sh('docker', 'inspect', '-f', '{{.HostConfig.RestartPolicy.Name}}', ROOT_AGENT).strip()}")

    # T10b during a ground outage the group still verifies and revokes -------
    before = ctr_state(ROOT_AGENT)
    ground(False)
    t10 = time.time()
    try:
        time.sleep(20)  # root-agent's syncs to root-server start failing
        admin("revoke", spiffe_id=wid("agent2"))
        t10r = time.time()
        rej, dt = wait(lambda: all_reject("agent2", t10r), ROUND + 15)
        # the other members still accept each other (agent2 is revoked: its own dials fail)
        acc, _ = wait(lambda: all_accept("agent1", t10r, exclude=("agent2",)), ROUND + 15)
        admin("unrevoke", spiffe_id=wid("agent2"))
        back, dt2 = wait(lambda: wid("agent2") in leader_ids(), 120, 1)
        t10u = time.time()
        acc2, _ = wait(lambda: all_accept("agent2", t10u), ROUND + 15) if back else (False, 0)
        time.sleep(max(0, t10 + GROUND_OUTAGE - time.time()))
        fails = sync_failures(t10)
        after = ctr_state(ROOT_AGENT)
        alive = after[0] == "running" and after[2] == before[2] and leader_down() is None
    finally:
        ground(True)
    t_up = time.time()
    record("T10 ground outage: Leader revokes and unrevokes, members keep verifying", rej and acc and back and acc2 and alive,
           f"{GROUND_OUTAGE}s outage ({fails} failed root-agent syncs); agent2 revoked -> all peers reject in {dt:.0f}s={rej}, "
           f"agent1 still accepted={acc}; unrevoked -> registered {dt2:.0f}s later, accepted={acc2}; "
           f"root-agent kept running, no restart={alive}")
    time.sleep(30)
    later = sync_failures(t_up + 15)
    record("T10 ground link back: root-agent syncs with root-server again", later == 0 and leader_down() is None,
           f"failed syncs from 15 s after reconnect: {later}")

    # T11 root-agent exits during an outage: restarts by itself, recover-leader
    # brings the rest of the Leader back. The exit is forced the way SPIRE ends
    # an agent the server rejects: ban it (it exits on its next sync), evict it
    # (so it may attest again), and keep the ground link cut while it restarts.
    ra = root_agent_record()
    aid = "spiffe://%s%s" % (ra["id"]["trust_domain"], ra["id"]["path"])
    st0 = api("/v1/state")
    n0 = ctr_state(ROOT_AGENT)[2]
    t11 = time.time()
    root_spire("agent", "ban", "-spiffeID", aid)
    crashed, dtc = wait(lambda: ctr_state(ROOT_AGENT)[2] > n0 or ctr_state(ROOT_AGENT)[0] != "running", 60, 0.5)
    ground(False)
    root_spire("agent", "evict", "-spiffeID", aid, check=False)
    time.sleep(40)  # restarts fail without the ground link; members lose the Leader (> 30 s)
    down = leader_down()
    r = sh("docker", "exec", "-u", "1001", cname("satnode1"), "/opt/sat/bin/satnode", "-role", "check",
           "-name", "agent1", "-peer", "agent4", check=False)
    try:
        fail_closed = not json.loads(r).get("ok")
    except ValueError:
        fail_closed = True
    ground(True)
    t11u = time.time()
    selfstart, dts = wait(lambda: ctr_state(ROOT_AGENT)[0] == "running" and subprocess.run(
        ["docker", "exec", ROOT_AGENT, "/opt/spire/bin/spire-agent", "healthcheck", "-socketPath",
         "/opt/spire/sockets/workload_api.sock"], capture_output=True).returncode == 0, 240, 2)
    stale = leader_down()
    record("T11 root-agent exited during an outage restarts by itself once the link is back", crashed and selfstart,
           f"exited {dtc:.0f}s after the ban; while cut off: Leader {down}, members fail-closed={fail_closed}; "
           f"healthy again {dts:.0f}s after reconnect (restarts {ctr_state(ROOT_AGENT)[2] - n0}); "
           f"then: {stale or 'Leader up'}")
    rc = subprocess.run([sys.executable, os.path.join(os.path.dirname(os.path.abspath(__file__)), "satctl.py"),
                         "recover-leader"], capture_output=True, text=True, env=dict(os.environ, NESTED_DIR=NESTED))
    t11b = time.time()
    ok = all(wait(lambda s=s: all_accept(s, t11b), ROUND + 60)[0] for s in SATS)
    st1 = api("/v1/state")
    kept = st1["root"]["epoch"] == st0["root"]["epoch"] and st1["root"]["seq"] >= st0["root"]["seq"] \
        and st1["revoked_ids"] == st0["revoked_ids"]
    record("T11 satctl recover-leader restores the Leader and the whole group", rc.returncode == 0 and ok and kept
           and leader_down() is None,
           f"recover-leader exit {rc.returncode}; 7x7 mTLS accepted={ok} {time.time() - t11b:.0f}s later; "
           f"tree kept (epoch {st1['root']['epoch']}, #{st0['root']['seq']} -> #{st1['root']['seq']})={kept}; "
           f"whole scenario {time.time() - t11:.0f}s" + ("" if rc.returncode == 0 else "; " + (rc.stdout + rc.stderr)[-300:]))


def baseline_problems():
    """Satellites that differ from the T0 baseline (in the Leader's tree,
    registered, not revoked, PoI valid, on the Leader's current root)."""
    st = api("/v1/state")
    seq = st["root"]["seq"]
    ids = {l["spiffe_id"] for l in st["leaves"]}
    bad = []
    for s in SATS:
        try:
            t = tele(s)
        except (FileNotFoundError, json.JSONDecodeError):
            bad.append(f"{s}: no status file")
            continue
        why = []
        if wid(s) not in ids:
            why.append("not in the Leader's tree")
        if not t.get("registered"):
            why.append("not registered")
        if t.get("revoked"):
            why.append(f"revoked ({t.get('revoked')})")
        if not t.get("poi_valid"):
            why.append("PoI not valid")
        if (t.get("root") or {}).get("seq") != seq:
            why.append(f"on root #{(t.get('root') or {}).get('seq')}, Leader on #{seq}")
        if why:
            bad.append(f"{s}: {', '.join(why)}")
    return bad


def ground_baseline(ttl):
    """Starting state for `test-revocation.py ground` (same checks as T0): the
    ground tests assume every member is valid, e.g. T10 needs the other 5
    members to accept agent1. Waits up to one rotation period (ttl // 2, at
    least 60 s: members write their status every 5 s and the tree moves about
    once a second at x30) for a satellite that is just rotating or catching
    up. Returns (ok, why)."""
    last = ["not checked"]

    def ok_now():
        last[:] = baseline_problems()
        return not last
    ok, _ = wait(ok_now, max(ttl // 2, 60))
    if not ok:
        return False, "; ".join(last)
    t = time.time()
    rejected = []
    for s in SATS:
        if not wait(lambda s=s: all_accept(s, t), ROUND + 10)[0]:
            v = verdicts(s, t)
            rejected.append(f"{s} (fresh verdicts on it: {v or 'none'})")
    if rejected:
        return False, "7x7 mTLS not all accepted: " + "; ".join(rejected)
    return True, ""


def main():
    # waits that depend on SVID rotation scale with the deployed workload TTL
    # (agents rotate an SVID at about half its lifetime)
    ttl = int(spire_entries(wid("agent1"))[0]["x509_svid_ttl"])
    print(f"Leader {LEADER}, telemetry {TELE}, workload SVID TTL {ttl}s (rotation about every {ttl // 2}s)\n")

    # T0 baseline -----------------------------------------------------------
    def synced():
        seq = api("/v1/state")["root"]["seq"]
        return all(tele(s)["registered"] and tele(s)["poi_valid"] and not tele(s)["revoked"]
                   and tele(s)["root"]["seq"] == seq for s in SATS)
    ok, _ = wait(synced, 60)
    t = time.time()
    ok2 = all(wait(lambda s=s: all_accept(s, t), ROUND + 10)[0] for s in SATS)
    st = api("/v1/state")
    record("T0 baseline", ok and ok2, f"{len(st['leaves'])} leaves at update #{st['root']['seq']}, "
           f"all members on that root, 7x7 mTLS accepted={ok2}")

    # T0 member satellites hold nothing of the Leader's: no signing key, no
    # smt-manager program, no admin socket (only their satnode + leader.pub),
    # and no SPIRE server admin socket: "spire-server agent ban / entry
    # delete" revoke too, so only nestedA-server and smt-manager may have
    # nestedA/server-api (and only the ground station root/server-api)
    def spire_admin_mount(mt):
        src, dst = mt.get("Source", "").rstrip("/"), mt["Destination"].rstrip("/")
        return "nestedA/server-api" in src or "root/server-api" in src or dst == "/spire/api"

    bad = []
    for i in range(1, 8):
        for c in (cname(f"satnode{i}"), cname(f"nestedA-agent{i}")):
            for mt in json.loads(sh("docker", "inspect", "-f", "{{json .Mounts}}", c)):
                if spire_admin_mount(mt):
                    bad.append(f"{c[len(PROJECT) + 1:-2]}:{mt.get('Source', '')}->{mt['Destination']} (SPIRE server admin socket)")
        mounts = json.loads(sh("docker", "inspect", "-f", "{{json .Mounts}}", cname(f"satnode{i}")))
        for mt in mounts:
            dst, src = mt["Destination"], mt.get("Source", "")
            if dst.startswith("/opt/sat") and dst not in ("/opt/sat/bin/satnode", "/opt/sat/conf/leader.pub"):
                bad.append(f"satnode{i}:{dst}")
            if src.endswith("/smt") or "leader.key" in src or src.endswith("/bin") or "smt-admin" in src:
                bad.append(f"satnode{i}:{src}")
            # status files: only its own directory, so it cannot rewrite another satellite's report
            if dst == "/telemetry" and not src.rstrip("/").endswith(f"/telemetry/agent{i}"):
                bad.append(f"satnode{i}:{src}->/telemetry")
        # the member's spire-agent (satnode shares its PID namespace, so root
        # in satnode reaches it via /proc/1/root) must not get the Docker
        # socket: with it, root could docker exec into the Leader
        for mt in json.loads(sh("docker", "inspect", "-f", "{{json .Mounts}}", cname(f"nestedA-agent{i}"))):
            if mt.get("Source", "").rstrip("/") in ("/var/run", "/run", "/var/run/docker.sock", "/run/docker.sock") \
                    or "docker.sock" in mt["Destination"]:
                bad.append(f"nestedA-agent{i}:{mt['Source']}")
    leader_mounts = json.loads(sh("docker", "inspect", "-f", "{{json .Mounts}}", LEADER_CTR))
    sock_mounted = any(m["Destination"].startswith("/run/smt-admin") for m in leader_mounts)
    record("T0 members hold no Leader key, program, admin socket, SPIRE server admin socket, Docker socket "
           "or other satellite's status dir",
           not bad and not sock_mounted,
           f"forbidden member mounts: {bad or 'none'}; admin socket bind-mounted out of the Leader: {sock_mounted}")

    # T1 probe (runs on member agent3) -------------------------------------------
    # the member checks it cannot revoke, then waits for the Leader to do it
    p = subprocess.Popen(["docker", "exec", "-u", "1001", cname("satnode3"), "/opt/sat/bin/satnode", "-role", "probe",
                          "-name", "agent3", "-socket", "unix:///sockets/agent3/workload_api.sock", "-manager",
                          "https://nestedA-server:9090", "-leader-pub", "/opt/sat/conf/leader.pub", "-peer", "agent1",
                          "-peers", ",".join(SATS)], stdout=subprocess.PIPE, text=True)
    t_rev, rev_seq, rev_serial, replays = None, None, None, []
    for line in p.stdout:
        line = line.rstrip("\n")
        f = line.split("|")
        if f[0] == "READY":
            admin("revoke", leaf=f[1])  # the Leader revokes the member's certificate
            continue
        if f[0] == "PROBE" and f[1].startswith("replay of revoked certificate to "):
            replays.append((f[1].rsplit(" ", 1)[1], f[4] == "PASS", f[5]))
        elif f[0] == "PROBE":
            record(f"T1 probe: {f[1]}", f[4] == "PASS", f"expect {f[2]}, peer said {f[3]} ({f[5]})")
        elif f[0] == "REVOKED":
            t_rev, rev_seq = int(f[1]) / 1000, int(f[2])
        elif f[0] == "INFO":
            rev_serial = re.search(r"serial ([0-9A-F]{32})", line).group(1)
            print("   ", line)
        elif f[0] == "ERROR":
            print("   ", line)
    p.wait()
    if t_rev is None:
        record("T1 probe", False, "the Leader's revocation was not seen by the probe (see output above)")
        return

    # T2 propagation of the certificate revocation ---------------------------
    ok, dt = wait(lambda: all(tele(s)["root"]["seq"] >= rev_seq for s in SATS if s != "agent3"), 30, 0.2)
    lag = [tele(s).get("max_apply_lag_ms", -1) for s in SATS if s != "agent3"]
    record("T2 revocation update reaches all 6 members", ok,
           f"update #{rev_seq} applied by all; Leader-signs -> member-applies delay max {max(lag)} ms "
           f"over all live updates so far (members: {lag})")
    record("T2 every peer rejects the revoked certificate (replayed old PoI)",
           len(replays) == 6 and all(p for _, p, _ in replays),
           f"{sum(p for _, p, _ in replays)}/6 rejected; e.g. {replays[0][0]}: {replays[0][2]}" if replays else "no replays")
    since = time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(t_rev - 1))
    log3 = sh("docker", "logs", "--since", since, cname("satnode3"), check=False)
    log3 += subprocess.run(["docker", "logs", "--since", since, cname("satnode3")], capture_output=True, text=True).stderr
    record("T2 agent3 learns its certificate was revoked", "own certificate removed: revoke" in log3,
           "satnode3 log: 'own certificate removed: revoke'")
    # passive check: in normal mTLS traffic nobody may accept the revoked serial
    seen, accepted = set(), set()
    def observe():
        for s in SATS:
            st = tele(s)
            recs = list((st.get("mtls_outbound") or {}).items()) + list((st.get("mtls_inbound") or {}).items())
            for peer, r in recs:
                if r.get("peer_serial") == rev_serial and ts(r["at"]) > t_rev + 0.5:
                    seen.add((s, peer, r["at"]))
                    if r["ok"]:
                        accepted.add((s, peer))
        return False
    wait(observe, 30, 0.5)
    record("T2 no member accepts the revoked serial in regular mTLS traffic", not accepted,
           f"{len(seen)} handshakes with serial {rev_serial[:8]}.. observed after revocation, {len(accepted)} accepted")

    # T3 certificate-level revocation: next SVID is accepted -----------------
    old = tele("agent3")["serial"]
    ok, dt = wait(lambda: tele("agent3")["serial"] != old and tele("agent3")["registered"]
                  and not tele("agent3")["revoked"], 1200, 2)
    t3 = time.time()
    ok2, _ = wait(lambda: all_accept("agent3", t3), ROUND + 15) if ok else (False, 0)
    record("T3 new SVID after certificate revocation is accepted", ok and ok2,
           f"rotated {old[:8]}.. -> {tele('agent3')['serial'][:8]}.. after {dt:.0f}s; peers accept={ok2}")

    # T4 identity revocation while agent5 is cut off the ISL ----------------
    # (agent5's container leaves space_net; satnode5 shares its network namespace)
    net, ctr = f"{PROJECT}_space_net", cname("nestedA-agent5")
    before = tele("agent5")
    sh("docker", "network", "disconnect", net, ctr)
    t4 = time.time()
    r = admin("revoke", spiffe_id=wid("agent3"))
    seq4 = r["seq"]
    time.sleep(45)  # longer than the 35 s link watchdog: the stream really breaks
    behind = tele("agent5")["root"]["seq"] < seq4
    sh("docker", "network", "connect", "--alias", "nestedA-agent5", net, ctr)
    t_up = time.time()
    ok, dt = wait(lambda: tele("agent5")["root"]["seq"] >= seq4, 120, 0.5)
    after = tele("agent5")
    record("T4 member cut off the ISL catches up on the missed revocation", behind and ok,
           f"agent5 behind={behind} during the 45 s outage; caught up {dt:.1f}s after reconnect "
           f"(full-PoI resyncs {before['resyncs']}->{after['resyncs']}, updates applied {before['updates_applied']}->{after['updates_applied']})")
    ok, dt = wait(lambda: all_reject("agent3", t_up), ROUND + 30)
    record("T4 every peer (incl. agent5) rejects the revoked identity", ok, f"within {dt:.0f}s after reconnect")
    # tree -> SPIRE: the identity revocation removed agent3's entry, so SPIRE
    # issues nothing more for agent3. Watch past the point where agent3's
    # SVID would have been rotated (it was issued before t4, so it was due
    # for rotation before t4 + TTL/2).
    no_entry = spire_entries(wid("agent3")) == []
    print(f"    (watching {ttl // 2 + 20}s for SVIDs SPIRE might still sign for agent3)", flush=True)
    time.sleep(max(0, t4 + ttl // 2 + 20 - time.time()))
    # nestedA-server signs from an in-memory entry cache refreshed about every
    # 5 s, so an SVID requested within that window after the entry deletion
    # can still be signed (seen once: signed 1 s after BatchDeleteEntry). Such
    # an SVID cannot register (identity revoked) and peers reject it; only
    # signing after the cache window counts as SPIRE still issuing.
    n_late = issued_since(wid("agent3"), t4 + SPIRE_CACHE_LAG)
    n_window = issued_since(wid("agent3"), t4 + 1) - n_late
    t4b = time.time()
    ok2, _ = wait(lambda: all_reject("agent3", t4b), ROUND + 15)
    record("T4 revocation reaches SPIRE: no further SVID for agent3", no_entry and n_late == 0 and ok2
           and wid("agent3") not in leader_ids(),
           f"agent3 entry removed from SPIRE={no_entry}; SVIDs SPIRE signed for agent3 from "
           f"{SPIRE_CACHE_LAG}s after the revocation to {time.time() - t4:.0f}s: {n_late} "
           f"(within SPIRE's entry cache window: {n_window}, never registered); peers still reject={ok2}")

    # T5 unrevoke -------------------------------------------------------------
    admin("unrevoke", spiffe_id=wid("agent3"))
    back = len(spire_entries(wid("agent3"))) == 1
    ok, dt = wait(lambda: tele("agent3")["registered"] and not tele("agent3")["revoked"]
                  and wid("agent3") in leader_ids(), 300, 1)
    t5 = time.time()
    ok2, _ = wait(lambda: all_accept("agent3", t5), ROUND + 15) if ok else (False, 0)
    record("T5 unrevoked identity registers again and is accepted", back and ok and ok2,
           f"entry recreated in SPIRE={back}; new SVID registered {dt:.0f}s after unrevoke; peers accept={ok2}")

    # T6 satellite revocation (Agent-SVID + Workload-SVID) -------------------
    agent_id = tele("agent6-agent")["spiffe_id"]
    t6 = time.time()
    admin("revoke", spiffe_id=agent_id)
    admin("revoke", spiffe_id=wid("agent6"))
    ids = leader_ids()
    ok1 = agent_id not in ids and wid("agent6") not in ids
    banned = (spire_agent(agent_id) or {}).get("banned") is True and spire_entries(wid("agent6")) == []
    ok3, dt = wait(lambda: all_reject("agent6", t6), ROUND + 15)
    record("T6 satellite revocation removes both SVIDs and reaches SPIRE", ok1 and banned and ok3,
           f"both leaves gone={ok1}, SPIRE banned agent6 + removed its entry={banned}, "
           f"all peers reject within {dt:.0f}s={ok3}")
    admin("unrevoke", spiffe_id=agent_id)
    admin("unrevoke", spiffe_id=wid("agent6"))
    restart_satellite("agent6")
    ok, dt = wait(lambda: agent_id in leader_ids() and wid("agent6") in leader_ids(), 180, 1)
    t6b = time.time()
    ok2, _ = wait(lambda: all_accept("agent6", t6b), ROUND + 15) if ok else (False, 0)
    record("T6 unrevoke + restart restores the satellite", ok and ok2,
           f"Agent-SVID and workload registered again {dt:.0f}s after restart; peers accept={ok2}")

    # T7 SPIRE-side entry deletion -------------------------------------------
    entry = spire_entries(wid("agent4"))[0]
    serial4 = leaf_of(wid("agent4"))["serial"]
    seq7 = api("/v1/state")["root"]["seq"]
    t7 = time.time()
    spire("entry", "delete", "-entryID", entry["id"])
    t7r = time.time()
    ok, dt = wait_gone(wid("agent4"))
    why = revoked_why(serial4)
    ok2, _ = wait(lambda: all(tele(s)["root"]["seq"] > seq7 for s in SATS), 10, 0.1)
    t7b = time.time()
    ok3, _ = wait(lambda: all_reject("agent4", t7b), ROUND + 15)
    record("T7 SPIRE entry delete revokes the workload leaf at once", ok and ok2 and ok3 and why.startswith("SPIRE"),
           f"leaf gone {1000 * (t7 + dt - t7r):.0f} ms after spire-server returned "
           f"({1000 * dt:.0f} ms after the command started); reason '{why}'; all members updated={ok2}; peers reject={ok3}")
    sel = sum([["-selector", "%s:%s" % (s["type"], s["value"])] for s in entry["selectors"]], [])
    spire("entry", "create", "-parentID", "spiffe://%s%s" % (entry["parent_id"]["trust_domain"], entry["parent_id"]["path"]),
          "-spiffeID", wid("agent4"), "-x509SVIDTTL", str(entry["x509_svid_ttl"]), *sel)
    ok, dt = wait(lambda: wid("agent4") in leader_ids(), 120, 1)
    t7c = time.time()
    ok2, _ = wait(lambda: all_accept("agent4", t7c), ROUND + 15) if ok else (False, 0)
    record("T7 recreated entry lets agent4 back in", ok and ok2, f"new SVID registered {dt:.0f}s after entry create; peers accept={ok2}")

    # T8 SPIRE-side agent ban --------------------------------------------------
    agent7 = tele("agent7-agent")["spiffe_id"]
    t8 = time.time()
    spire("agent", "ban", "-spiffeID", agent7)
    t8r = time.time()
    ok, dt = wait(lambda: agent7 not in leader_ids() and wid("agent7") not in leader_ids(), 10, 0.02)
    reasons = sorted({l.get("revoked_why", "") for l in api("/v1/state")["revoked_leaves"]
                      if l["spiffe_id"] in (agent7, wid("agent7")) and ts(l["registered"]) < t8})
    record("T8 SPIRE agent ban revokes its Agent-SVID and workload leaves at once", ok,
           f"both leaves gone {1000 * (t8 + dt - t8r):.0f} ms after spire-server returned; reasons {reasons}")
    spire("agent", "evict", "-spiffeID", agent7)
    restart_satellite("agent7")
    ok, dt = wait(lambda: agent7 in leader_ids() and wid("agent7") in leader_ids(), 180, 1)
    t8b = time.time()
    ok2, _ = wait(lambda: all_accept("agent7", t8b), ROUND + 15) if ok else (False, 0)
    record("T8 evict (unban) + restart restores agent7", ok and ok2, f"registered again {dt:.0f}s after restart; peers accept={ok2}")

    # T9 SVID issued while the holder's satnode is down -------------------------
    def unregistered(sat):
        return [u for u in api("/v1/state")["spire"]["unregistered"] if u["spiffe_id"] == wid(sat)]
    sh("docker", "stop", cname("satnode2"))
    t9 = time.time()
    # the next SVID for agent2 comes at its rotation (within TTL/2), then the
    # Leader lists it after the registration grace period
    ok, dt = wait(lambda: unregistered("agent2"), ttl // 2 + 90, 2)
    u = unregistered("agent2")
    record("T9 SVID issued while satnode2 is down is reported as unregistered", ok,
           f"listed {dt:.0f}s after satnode2 stopped: {u[0]['serial'][:8]}.. entry {u[0]['entry_id'][:8]}.. "
           f"issued {u[0]['issued']}" if u else "never listed")
    sh("docker", "start", cname("satnode2"))
    ok, dt = wait(lambda: not unregistered("agent2") and wid("agent2") in leader_ids(), 120, 1)
    t9b = time.time()
    ok2, _ = wait(lambda: all_accept("agent2", t9b), ROUND + 15) if ok else (False, 0)
    record("T9 satnode2 back: SVID registered, gap closed", ok and ok2, f"after {dt:.0f}s; peers accept={ok2}")

    ground_outage_tests()
    summary()


def deployment():
    """What is deployed: PROFILE, TIME_SCALE, GIT_COMMIT, DEPLOYED_AT from the .env
    that scripts/set-env.sh <profile> wrote (None values when there is no .env)."""
    kv = _profile_env()
    return {"profile": kv.get("PROFILE"), "time_scale": kv.get("TIME_SCALE"),
            "git_commit": kv.get("GIT_COMMIT"), "deployed_at": kv.get("DEPLOYED_AT")}


DEPLOYMENT = deployment()


def summary():
    passed = sum(1 for _, ok, _ in RESULTS if ok)
    print(f"\n{passed}/{len(RESULTS)} checks passed")
    path = os.path.join(TELE, "test-revocation-%s.json" % time.strftime("%Y%m%d-%H%M%S"))
    with open(path, "w") as f:
        json.dump({"deployment": DEPLOYMENT,
                   "results": [{"test": t, "pass": ok, "detail": d} for t, ok, d in RESULTS]}, f, indent=2)
    print("results written to", path)
    sys.exit(0 if passed == len(RESULTS) else 1)


def ground_netem():
    """Interfaces of the ground link bridge that carry a netem qdisc (dashboard
    link simulation). Bridge name from the compose network, as the dashboard
    reads it; tc qdisc show needs no sudo."""
    rc = subprocess.run(["docker", "network", "inspect", "-f",
                         '{{index .Options "com.docker.network.bridge.name"}}', GROUND_NET],
                        capture_output=True, text=True)
    bridge = rc.stdout.strip()
    if rc.returncode != 0 or not bridge or bridge == "<no value>":
        bridge = "br-ground"
    try:
        devs = sorted(os.listdir(f"/sys/class/net/{bridge}/brif"))
    except OSError:
        return bridge, []
    tc = "/usr/sbin/tc" if os.path.exists("/usr/sbin/tc") else "tc"
    on = []
    for d in devs:
        out = subprocess.run([tc, "qdisc", "show", "dev", d], capture_output=True, text=True).stdout
        if "netem" in out:
            on.append(d)
    return bridge, on


# While the tests run, telemetry/test-revocation.running holds our pid and
# start time: the dashboard does not auto-recover the Leader then (T10/T11 cut
# root-agent off and run satctl recover-leader themselves). Removed on normal
# exit, on an exception, on Ctrl+C (atexit) and on SIGTERM/SIGHUP; a marker
# whose pid no longer exists is ignored by the dashboard.
RUN_MARKER = os.path.join(TELE, "test-revocation.running")


def clear_run_marker():
    try:
        with open(RUN_MARKER) as f:
            if json.load(f).get("pid") != os.getpid():
                return           # another run's marker
        os.remove(RUN_MARKER)
    except (OSError, ValueError):
        pass


def set_run_marker():
    import atexit, signal
    atexit.register(clear_run_marker)
    for sig in (signal.SIGTERM, signal.SIGHUP):
        signal.signal(sig, lambda signum, _: sys.exit(128 + signum))   # exit through atexit
    # started in the background (nohup … &) SIGINT is ignored: restore Ctrl+C so it also cleans up
    signal.signal(signal.SIGINT, signal.default_int_handler)
    try:
        with open(RUN_MARKER, "w") as f:
            json.dump({"pid": os.getpid(), "started": time.time(),
                       "started_at": time.strftime("%Y-%m-%dT%H:%M:%S%z")}, f)
    except OSError as ex:
        print(f"warning: could not write {RUN_MARKER} ({ex}); a running dashboard may auto-recover "
              f"the Leader during T10/T11", flush=True)


if __name__ == "__main__":
    allow_netem = "--allow-netem" in sys.argv[1:]
    args = [a for a in sys.argv[1:] if a != "--allow-netem"]
    d = DEPLOYMENT
    print(f"deployment: profile {d['profile'] or 'unknown (no .env)'}, time scale x{d['time_scale'] or '?'}, "
          f"commit {d['git_commit'] or 'unknown'}, deployed {d['deployed_at'] or '?'}", flush=True)
    bridge, netem_devs = ground_netem()
    if netem_devs:
        if not allow_netem:
            print(f"netem is on the ground link ({bridge}: {', '.join(netem_devs)}): the dashboard's link "
                  f"simulation can hold the link at 100% loss, so T10/T11 would fail. Tests NOT run "
                  f"(鏈路模擬開著，未執行). Start the dashboard with LINK_SIM=off, or switch the "
                  f"simulation off on the page; --allow-netem skips this check.", flush=True)
            sys.exit(2)
        print(f"warning: netem is on the ground link ({bridge}: {', '.join(netem_devs)}), "
              f"running anyway (--allow-netem)", flush=True)
    set_run_marker()
    if args == ["ground"]:
        # ground tests skip T0: check the starting state first, so a member
        # that is revoked or rotating is not reported as a T10 failure
        g_ttl = int(spire_entries(wid("agent1"))[0]["x509_svid_ttl"])
        ok, why = ground_baseline(g_ttl)
        if not ok:
            print(f"starting state does not match the baseline, ground tests NOT run "
                  f"(起始狀態不符，未執行): {why}", flush=True)
            sys.exit(2)
        print("starting state OK: 7 members in the tree on the Leader's root, 7x7 mTLS accepted\n", flush=True)
        ground_outage_tests()
        summary()
    main()
