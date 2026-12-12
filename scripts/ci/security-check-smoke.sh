#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
# BomLens Portal - upload a security check through the reverse proxy of a running
# production stack, wait for the worker, back it up, and report the worker's
# peak memory.
#
# Usage: scripts/ci/security-check-smoke.sh <state-file>
#   state-file: JSON with "project_id" (written by upgrade-smoke.sh seed).
# Environment: ADMIN_EMAIL, ADMIN_PASSWORD, DOMAIN, POSTGRES_USER, POSTGRES_DB, and
# what backup.sh needs.
set -euo pipefail

STATE_FILE="${1:?usage: security-check-smoke.sh <state-file>}"
: "${ADMIN_EMAIL:?}" "${ADMIN_PASSWORD:?}" "${DOMAIN:?}"

WORK_DIR="$(mktemp -d)"
trap 'rm -rf "$WORK_DIR"' EXIT

BASE_URL="https://${DOMAIN}"
# The runner has no certificate for the domain; Traefik serves its own.
CURL=(curl -sS --insecure --resolve "${DOMAIN}:443:127.0.0.1")

json_field() {
  python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))[sys.argv[2]])' "$1" "$2"
}

container() {
  docker ps -q --filter "label=com.docker.compose.service=$1"
}

project="$(json_field "$STATE_FILE" project_id)"

# upgrade.sh records the scan the previous release ran, once, however often the
# one-off step is repeated. This tells upgrade.sh's step apart from the success
# hook only while the previous release has no hook of its own (up to 0.24.x).
self_scan_runs() {
  docker exec "$(container postgres)" psql -U "${POSTGRES_USER}" -d "${POSTGRES_DB}" -tAc \
    "select check_type || ':' || count(*) from security_check_runs
     where project_id = '${project}' and source = 'self_scan' group by check_type"
}
for attempt in upgrade repeat; do
  found="$(self_scan_runs)"
  if [ "$found" != "sca:1" ]; then
    echo "::error::after ${attempt}, the earlier scan's records are '${found}', expected 'sca:1'"
    exit 1
  fi
  docker exec "$(container backend)" python -m scripts.backfill_self_scan_runs
done
"${CURL[@]}" -f -o "$WORK_DIR/login.json" -X POST "${BASE_URL}/auth/login" \
  -H "Content-Type: application/json" \
  -d "{\"email\":\"${ADMIN_EMAIL}\",\"password\":\"${ADMIN_PASSWORD}\"}"
TOKEN="$(json_field "$WORK_DIR/login.json" access_token)"
echo "::add-mask::${TOKEN}"

# A document just under the 10 MiB request limit, and two bodies above it: one
# the API has to refuse and one the proxy has to refuse before the API.
python3 - "$WORK_DIR" <<'PY'
import json, sys

work = sys.argv[1]
results = [
    {
        "ruleId": f"rule-{n % 200}",
        "level": "error",
        "message": {"text": "Untrusted data reaches a sensitive call " + "x" * 40},
        "locations": [
            {
                "physicalLocation": {
                    "artifactLocation": {"uri": f"src/pkg{n % 100}/module{n}.py"},
                    "region": {"startLine": n % 500 + 1},
                }
            }
        ],
    }
    for n in range(36000)
]
rules = [{"id": f"rule-{n}"} for n in range(200)]
document = json.dumps(
    {
        "version": "2.1.0",
        "runs": [{"tool": {"driver": {"name": "smoke", "rules": rules}}, "results": results}],
    },
    separators=(",", ":"),
)
assert 8 * 1024 * 1024 < len(document) < 10 * 1024 * 1024 - 4096, len(document)
open(f"{work}/large.sarif", "w").write(document)
open(f"{work}/over-api.sarif", "w").write(" " * (10 * 1024 * 1024 + 65536))
open(f"{work}/over-proxy.sarif", "w").write(" " * (12 * 1024 * 1024))
print(f"document bytes: {len(document)}")
PY

upload() {
  "${CURL[@]}" -o "$WORK_DIR/answer" -D "$WORK_DIR/headers" -w '%{http_code}' \
    -X POST "${BASE_URL}/v1/projects/${project}/security-checks/sarif" \
    -H "Authorization: Bearer ${TOKEN}" \
    -F "check_type=sast" \
    -F "sarif=@$1;type=application/sarif+json"
}

expect_413() {
  local status
  status="$(upload "$1")"
  if [ "$status" != "413" ]; then
    echo "::error::$(basename "$1") returned HTTP ${status}, expected 413"
    cat "$WORK_DIR/answer"
    exit 1
  fi
}

expect_413 "$WORK_DIR/over-api.sarif"
grep -qi '^content-type: application/problem+json' "$WORK_DIR/headers" \
  || { echo "::error::a body between the two limits did not reach the API"; exit 1; }
expect_413 "$WORK_DIR/over-proxy.sarif"
if grep -qi '^content-type: application/problem+json' "$WORK_DIR/headers"; then
  echo "::error::a body above the proxy limit reached the API"
  exit 1
fi

status="$(upload "$WORK_DIR/large.sarif")"
if [ "$status" != "202" ]; then
  echo "::error::upload returned HTTP ${status}, expected 202"
  cat "$WORK_DIR/answer"
  exit 1
fi
run="$(json_field "$WORK_DIR/answer" run_id)"

state=queued
for _ in $(seq 1 90); do
  "${CURL[@]}" -f -o "$WORK_DIR/run.json" "${BASE_URL}/v1/security-check-runs/${run}" \
    -H "Authorization: Bearer ${TOKEN}"
  state="$(json_field "$WORK_DIR/run.json" processing_status)"
  case "$state" in
    completed|failed) break ;;
  esac
  sleep 5
done
cat "$WORK_DIR/run.json"
echo
if [ "$state" != "completed" ]; then
  echo "::error::the run ended as ${state}, expected completed"
  docker logs --tail=200 "$(container worker-security-check)"
  exit 1
fi

worker="$(container worker-security-check)"
peak="$(docker exec "$worker" cat /sys/fs/cgroup/memory.peak 2>/dev/null || true)"
if [ -n "$peak" ]; then
  echo "::notice::worker-security-check memory.peak: $((peak / 1024 / 1024)) MiB after one document"
else
  echo "::warning::memory.peak is not readable here; worker memory is unmeasured"
fi

bash scripts/backup.sh
archive="$(ls -t backups/*/security-checks.tar.gz | head -1)"
tar -tzf "$archive" > "$WORK_DIR/members"
cat "$WORK_DIR/members"
grep -q "${project}/.*\.gz$" "$WORK_DIR/members" \
  || { echo "::error::the backup holds no cleaned copy"; exit 1; }
if grep -q "incoming" "$WORK_DIR/members"; then
  echo "::error::the backup holds unprocessed uploads"
  exit 1
fi
