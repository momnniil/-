#!/bin/bash

set -e

PARENT_DIR="$(dirname "$( cd "$( dirname "${BASH_SOURCE[0]}" )" && pwd )")"

norm=$(tput sgr0) || true
green=$(tput setaf 2) || true

# same lock as set-env.sh: never clean while an environment is being built
exec 9>"${PARENT_DIR}/.env.lock"
if ! flock -n 9; then
    echo "set-env.sh or clean-env.sh is running in ${PARENT_DIR}; wait for it to finish" >&2
    exit 1
fi

ENV_FILE="${PARENT_DIR}/.env"
PROFILE_NAME=""
[ -f "${ENV_FILE}" ] && PROFILE_NAME="$(sed -n 's/^PROFILE=//p' "${ENV_FILE}" | tail -1)"
# docker-compose.yaml requires KEEPER_PROTECT (from .env); without a .env
# (nothing deployed with a profile) any value lets "down" run
[ -f "${ENV_FILE}" ] || export KEEPER_PROTECT="${KEEPER_PROTECT:-0s}"

# -v also removes the agents' data volumes: set-env.sh creates a new CA every
# time, so Agent-SVIDs from a previous run must not be reused
docker compose -f "${PARENT_DIR}"/docker-compose.yaml down -v
# the Leader's saved tree belongs to this deployment's key and CA
rm -f "${PARENT_DIR}"/smt-state/*
# so does the ground-ctl queue (commands signed for, receipts from, that Leader)
rm -f "${PARENT_DIR}"/ground-state/*

# keep the record of what was deployed (.env.last), so the next set-env.sh
# starts clean and the previous profile can still be looked up
if [ -f "${ENV_FILE}" ]; then
    mv -f "${ENV_FILE}" "${PARENT_DIR}/.env.last"
    echo "cleaned profile ${PROFILE_NAME:-unknown} (record kept in .env.last)"
fi

echo "${green}Cleaning completed.${norm}"
