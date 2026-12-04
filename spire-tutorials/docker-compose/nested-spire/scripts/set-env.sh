#!/bin/bash

set -e

DIR="$( cd "$( dirname "${BASH_SOURCE[0]}" )" && pwd )"
PARENT_DIR="$(dirname "$DIR")"

# ---- certificate lifetime profile (profiles/<name>.env) ---------------------
# Usage: ./scripts/set-env.sh <profile>   e.g. x30 (experiment scale) or real.
# No default on purpose: deploying the wrong lifetimes must not go unnoticed.
PROFILES_DIR="${PARENT_DIR}/profiles"
PROFILE_NAME="${1:-}"
if [ -z "${PROFILE_NAME}" ] || [ ! -f "${PROFILES_DIR}/${PROFILE_NAME}.env" ]; then
    [ -n "${PROFILE_NAME}" ] && echo "unknown profile: ${PROFILE_NAME}" >&2
    echo "usage: $0 <profile>" >&2
    echo "available profiles (${PROFILES_DIR}):" >&2
    for f in "${PROFILES_DIR}"/*.env; do
        [ -e "$f" ] && echo "  $(basename "$f" .env)" >&2
    done
    exit 2
fi

# only one set-env.sh / clean-env.sh at a time: two concurrent runs regenerate
# the certificates under each other and root-agent attestation fails
exec 9>"${PARENT_DIR}/.env.lock"
if ! flock -n 9; then
    echo "another set-env.sh or clean-env.sh is running in ${PARENT_DIR}; wait for it to finish" >&2
    exit 1
fi

norm=$(tput sgr0) || true
green=$(tput setaf 2) || true
red=$(tput setaf 1) || true
bold=$(tput bold) || true


timestamp() {
    date -u "+[%Y-%m-%dT%H:%M:%SZ]"
}

log() {
    echo "${bold}$(timestamp) $*${norm}"
}

setup() {
    # Generates certs
    go run "${DIR}/gencerts.go" "$@"
}

fingerprint() {
	# calculate the SHA1 digest of the DER bytes of the certificate using the
	# "coreutils" output format (`-r`) to provide uniform output from
	# `openssl sha1` on macOS and linux.
	openssl x509 -in "$1" -outform DER | openssl sha1 -r | awk '{print $1}'
}

check-entry-is-propagated() {
  # Check at most 30 times that the agent has successfully synced down the workload entry.
  # Wait one second between checks.
  log "Checking registration entry is propagated..."
  for ((i=1;i<=30;i++)); do
      if docker compose -f "${PARENT_DIR}"/docker-compose.yaml logs $1 | grep -qe "$2"; then
          log "${green}Entry is propagated.${nn}"
          return 0
      fi
      sleep 1
  done

  log "${red}timed out waiting for the entry to be progagated to the agent${norm}"
  exit 1
}

check-server-is-ready() {
  # Check at most 30 times that the agent has successfully synced down the workload entry.
  # Wait one second between checks.
  log "Checking server is ready..."
  for ((i=1;i<=30;i++)); do
      # healthcheck instead of grepping docker logs: nestedA-server logs to a file
      if docker compose -f "${PARENT_DIR}"/docker-compose.yaml exec -T $1 /opt/spire/bin/spire-server healthcheck >/dev/null 2>&1; then
          log "${green}Server is ready.${nn}"
          return 0
      fi
      sleep 1
  done

  log "${red}timed out waiting for the entry to be progagated to the agent${norm}"
  exit 1
}

die() {
    echo "${red}$*${norm}" >&2
    exit 1
}

# duration ("168h", "96m", "30s" or plain seconds) -> seconds
seconds() {
    case "$1" in
        *h) echo $(( ${1%h} * 3600 )) ;;
        *m) echo $(( ${1%m} * 60 )) ;;
        *s) echo $(( ${1%s} )) ;;
        *)  echo $(( $1 )) ;;
    esac
}

PROFILE_VARS="ROOT_CA_TTL ROOT_AGENT_TTL NESTED_CA_TTL INTERMEDIATE_TTL WORKLOAD_SVID_TTL KEEPER_PROTECT TIME_SCALE"

# load the profile: every variable is exported (docker compose and
# create-workload-registration-entries.sh read them from the environment)
set -a
# shellcheck source=/dev/null
source "${PROFILES_DIR}/${PROFILE_NAME}.env"
set +a
for v in ${PROFILE_VARS}; do
    [ -n "${!v:-}" ] || die "profile ${PROFILE_NAME}: ${v} is not set"
    [[ "${!v}" =~ ^[0-9]+[hms]?$ ]] || die "profile ${PROFILE_NAME}: ${v}=${!v} is not a duration (number + h/m/s)"
done
# the two settings of the intermediate CA, and root-agent's lifetime and the
# keeper's protection, must describe the same time
[ "$(seconds "${INTERMEDIATE_TTL}")" -eq "$(seconds "${NESTED_CA_TTL}")" ] ||
    die "profile ${PROFILE_NAME}: INTERMEDIATE_TTL=${INTERMEDIATE_TTL}s and NESTED_CA_TTL=${NESTED_CA_TTL} differ"
[ "$(seconds "${KEEPER_PROTECT}")" -eq "$(seconds "${ROOT_AGENT_TTL}")" ] ||
    die "profile ${PROFILE_NAME}: KEEPER_PROTECT=${KEEPER_PROTECT} and ROOT_AGENT_TTL=${ROOT_AGENT_TTL} differ"

# guard: never deploy over an existing deployment, whatever its profile and
# even without a .env (e.g. one started by an older set-env.sh): new
# certificates on top of running containers would mix old and new ones and
# make the experiment results meaningless. KEEPER_PROTECT is set (from the
# profile) so compose itself does not fail on the missing .env.
ENV_FILE="${PARENT_DIR}/.env"
if [ -n "$(docker compose -f "${PARENT_DIR}"/docker-compose.yaml ps -a -q 2>/dev/null)" ]; then
    OLD_PROFILE=""
    [ -f "${ENV_FILE}" ] && OLD_PROFILE="$(sed -n 's/^PROFILE=//p' "${ENV_FILE}" | tail -1)"
    die "a deployment already exists here (profile ${OLD_PROFILE:-unknown: no .env}); run scripts/clean-env.sh first, then set-env.sh ${PROFILE_NAME}"
fi

# .env: read by docker compose automatically, and the record of what is
# deployed (profile, when, which commit)
{
    echo "# written by scripts/set-env.sh ${PROFILE_NAME}: the deployment currently running here"
    for v in ${PROFILE_VARS}; do echo "${v}=${!v}"; done
    echo "PROFILE=${PROFILE_NAME}"
    echo "DEPLOYED_AT=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
    echo "GIT_COMMIT=$(git -C "${PARENT_DIR}" rev-parse --short HEAD 2>/dev/null || echo unknown)"
} > "${ENV_FILE}"

# server.conf from the templates (sed, not envsubst: gettext may be missing)
render() {
    local tmpl="$1" out="$2" args=() v
    shift 2
    for v in "$@"; do args+=(-e "s|\\\${${v}}|${!v}|g"); done
    sed "${args[@]}" "${tmpl}" > "${out}"
    if grep -q '\${' "${out}"; then
        die "${out}: unreplaced placeholder: $(grep -o '\${[A-Za-z_]*}' "${out}" | sort -u | tr '\n' ' ')"
    fi
}
render "${PARENT_DIR}"/root/server/server.conf.tmpl "${PARENT_DIR}"/root/server/server.conf ROOT_CA_TTL ROOT_AGENT_TTL
render "${PARENT_DIR}"/nestedA/server/server.conf.tmpl "${PARENT_DIR}"/nestedA/server/server.conf NESTED_CA_TTL
log "profile ${PROFILE_NAME}: server.conf written from the templates, .env recorded"

# create a shared folder for root agent socket to be accessed by nestedA and nestedB servers
mkdir -p "${PARENT_DIR}"/sharedRootSocket


# Starts root SPIRE deployment
log "Generate certificates for the root SPIRE deployment"
setup "${PARENT_DIR}"/root/server "${PARENT_DIR}"/root/agent

# root-server admin socket, shared with root-ca-keeper (written by the server's uid 1000)
mkdir -p "${PARENT_DIR}"/root/server-api
chmod 777 "${PARENT_DIR}"/root/server-api

log "Start root server"
docker compose -f "${PARENT_DIR}"/docker-compose.yaml up -d root-server

check-server-is-ready root-server

log "bootstrapping root-agent."
docker compose -f "${PARENT_DIR}"/docker-compose.yaml exec -T root-server /opt/spire/bin/spire-server bundle show > "${PARENT_DIR}"/root/agent/bootstrap.crt

log "Start root agent"
docker compose -f "${PARENT_DIR}"/docker-compose.yaml up -d root-agent

# Creates registration entries for the nested servers
# The intermediate CA lifetime of nestedA is set here, on the root side:
# the root server signs nestedA's CA with this entry's X509-SVID TTL
# (default 1h). INTERMEDIATE_TTL comes from the profile (real 172800 s = 48 h,
# x30 5760 s = 96 min).
log "creating nestedA downstream registration entry (intermediate CA TTL ${INTERMEDIATE_TTL}s)..."
docker compose -f "${PARENT_DIR}"/docker-compose.yaml exec -T root-server \
    /opt/spire/bin/spire-server entry create \
    -parentID "spiffe://example.org/spire/agent/x509pop/$(fingerprint "${PARENT_DIR}"/root/agent/agent.crt.pem)" \
    -spiffeID "spiffe://example.org/nestedA" \
    -selector "docker:label:org.example.name:nestedA-server" \
    -x509SVIDTTL "${INTERMEDIATE_TTL}" \
    -downstream

check-entry-is-propagated root-agent spiffe://example.org/nestedA


# Starts nestedA SPIRE deployment
log "Generate certificates for the nestedA deployment"
setup "${PARENT_DIR}"/nestedA/server "${PARENT_DIR}"/nestedA/agent{1..7}

# admin socket + log file shared with smt-manager (written by the server's uid 1000)
mkdir -p "${PARENT_DIR}"/nestedA/server-api "${PARENT_DIR}"/nestedA/server-log
chmod 777 "${PARENT_DIR}"/nestedA/server-api "${PARENT_DIR}"/nestedA/server-log
rm -f "${PARENT_DIR}"/nestedA/server-log/server.log

log "Starting nestedA-server.."
docker compose -f "${PARENT_DIR}"/docker-compose.yaml up -d nestedA-server

check-server-is-ready nestedA-server

log "bootstrapping nestedA agent..."
docker compose -f "${PARENT_DIR}"/docker-compose.yaml exec -T nestedA-server /opt/spire/bin/spire-server bundle show > "${PARENT_DIR}"/nestedA/agent1/bootstrap.crt
for i in 2 3 4 5 6 7; do
  cp "${PARENT_DIR}"/nestedA/agent1/bootstrap.crt "${PARENT_DIR}"/nestedA/agent$i/
done

log "Starting nestedA-agent..."
  docker compose -f "${PARENT_DIR}"/docker-compose.yaml up -d nestedA-agent1 nestedA-agent2 nestedA-agent3 nestedA-agent4 nestedA-agent5 nestedA-agent6 nestedA-agent7


# nestedB deployment is disabled (compose profile "nestedB")


# Certs are regenerated above, so workload entries must be recreated every time
bash "${DIR}"/create-workload-registration-entries.sh

# SMT revocation: smt-manager on the Leader, satnode1..7 on the members
SAT_DIR="$(cd "${PARENT_DIR}/../../.." && pwd)/sat-revocation"
log "Building SMT revocation binaries (${SAT_DIR})"
( cd "${SAT_DIR}" && CGO_ENABLED=0 go build -o bin/ ./cmd/smt-manager ./cmd/satnode ./cmd/root-ca-keeper ./cmd/ground-ctl )
mkdir -p "${PARENT_DIR}"/smt "${PARENT_DIR}"/telemetry "${PARENT_DIR}"/smt-state "${PARENT_DIR}"/ground "${PARENT_DIR}"/ground-state
# one status directory per satellite, each mounted only into that satellite
# (telemetry/agentN -> satnodeN, telemetry/leader -> smt-manager): a member
# cannot write another satellite's report. 777: written by root (supervisor)
# and uid 1001 (workload role) inside the container.
chmod 755 "${PARENT_DIR}"/telemetry
for d in leader agent1 agent2 agent3 agent4 agent5 agent6 agent7; do
  mkdir -p "${PARENT_DIR}/telemetry/$d"
  chmod 777 "${PARENT_DIR}/telemetry/$d"
  rm -f "${PARENT_DIR}/telemetry/$d"/*.json
done
# status files of the old shared layout (telemetry/*.json) would be read as stale data
rm -f "${PARENT_DIR}"/telemetry/agent*.json "${PARENT_DIR}"/telemetry/leader.json
chmod 700 "${PARENT_DIR}"/smt-state
# new Leader key and CA: the saved tree of a previous deployment does not apply
# (smt-manager would ignore it anyway, it is bound to the Leader key)
rm -f "${PARENT_DIR}"/smt-state/*
"${SAT_DIR}"/bin/smt-manager keygen "${PARENT_DIR}"/smt
# trust bundle the Leader uses to verify registered SVIDs
cp "${PARENT_DIR}"/nestedA/agent1/bootstrap.crt "${PARENT_DIR}"/smt/bundle.pem
# ground-ctl (ground-issued revocation): ground key on the ground, its public
# key on the Leader; the Leader's public key on the ground (verifies receipts).
# The queue of a previous deployment belongs to the old Leader key.
chmod 700 "${PARENT_DIR}"/ground "${PARENT_DIR}"/ground-state
rm -f "${PARENT_DIR}"/ground-state/*
"${SAT_DIR}"/bin/ground-ctl keygen "${PARENT_DIR}"/ground
cp "${PARENT_DIR}"/ground/ground.pub "${PARENT_DIR}"/smt/ground.pub
cp "${PARENT_DIR}"/smt/leader.pub "${PARENT_DIR}"/ground/leader.pub

log "Starting root-ca-keeper (ground station: the root CA never cuts the intermediate CA short)..."
docker compose -f "${PARENT_DIR}"/docker-compose.yaml up -d root-ca-keeper

log "Starting ground-ctl (ground station: revocations ordered on the ground, sent up at each pass)..."
docker compose -f "${PARENT_DIR}"/docker-compose.yaml up -d ground-ctl

log "Starting smt-manager (Leader)..."
docker compose -f "${PARENT_DIR}"/docker-compose.yaml up -d smt-manager
log "Starting satnode1..7 (member satellites)..."
docker compose -f "${PARENT_DIR}"/docker-compose.yaml up -d satnode1 satnode2 satnode3 satnode4 satnode5 satnode6 satnode7

# the dashboard simulates the ground link with tc netem (sudo -n tc); without
# passwordless sudo the simulation has no effect: warn, do not fail the deployment
if ! sudo -n /usr/sbin/tc -V >/dev/null 2>&1; then
  log "${red}warning: tc 沒有免密碼 sudo，儀表板的星地鏈路模擬不會生效" \
      "（設定 /etc/sudoers.d/90-tc-netem，見 SPIFFE 開機手冊.md）${norm}"
fi

log "${green}deployed profile ${PROFILE_NAME}: root CA ${ROOT_CA_TTL}, root-agent ${ROOT_AGENT_TTL}," \
    "intermediate CA ${NESTED_CA_TTL} (${INTERMEDIATE_TTL}s), workload SVID ${WORKLOAD_SVID_TTL}s," \
    "root-ca-keeper -protect ${KEEPER_PROTECT}, time scale x${TIME_SCALE}${norm}"
