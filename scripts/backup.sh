#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
# TrustedOSS Portal — point-in-time backup.
#
# Output: backups/YYYY-MM-DD-HHMMSS/
#   - postgres.sql.gz       (pg_dump --clean --if-exists | gzip)
#   - workspace.tar.gz      (tar.gz of the host workspace mount)
#   - security-checks.tar.gz (cleaned copies of uploaded security check
#                            documents; incoming/ is never included)
#   - manifest.json         (timestamp, alembic head, db size, workspace path,
#                            has_workspace — false when the workspace mount was
#                            absent and only the DB was captured)
#
# Retention: backups older than ${BACKUP_RETENTION_DAYS:-7} days are removed
# at the end (skipped if --no-prune is passed).

set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

GREEN='\033[0;32m'
RED='\033[0;31m'
BOLD='\033[1m'
RESET='\033[0m'

ok()    { printf "${GREEN}✓${RESET} %s\n" "$1"; }
warn()  { printf "${RED}WARNING:${RESET} %s\n" "$1" >&2; }
fail()  { printf "${RED}✗${RESET} %s\n" "$1" >&2; exit 1; }
title() { printf "\n${BOLD}%s${RESET}\n" "$1"; }

PRUNE=1
for arg in "$@"; do
  case "$arg" in
    --no-prune) PRUNE=0 ;;
  esac
done

command -v docker-compose >/dev/null 2>&1 || fail "docker-compose (V1) is required."

# Source .env so we know WORKSPACE_HOST_PATH.
[[ -f .env ]] || fail ".env not found — run scripts/install.sh first."
# shellcheck disable=SC1091
set -a; . ./.env; set +a

WORKSPACE_HOST_PATH=${WORKSPACE_HOST_PATH:-/opt/trustedoss/workspace}

stamp=$(date +%Y-%m-%d-%H%M%S)
# Allow Celery / programmatic callers to pin the destination via BACKUP_DIR.
# When unset we fall back to the legacy behaviour (`backups/<stamp>`).
out_dir="${BACKUP_DIR:-backups/$stamp}"
mkdir -p "$out_dir"

title "Backup → $out_dir"

# SHA-256 of a file, on either of the two names this is shipped under:
# coreutils calls it sha256sum, macOS and some BSDs ship shasum instead.
sha256_of() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print $1}'
  else
    shasum -a 256 "$1" | awk '{print $1}'
  fi
}

# ---------------------------------------------------------------------------
# 1. PostgreSQL dump
# ---------------------------------------------------------------------------
docker-compose -f docker-compose.yml exec -T postgres \
  pg_dump --clean --if-exists -U trustedoss trustedoss \
  | gzip > "$out_dir/postgres.sql.gz"
ok "wrote $out_dir/postgres.sql.gz ($(du -h "$out_dir/postgres.sql.gz" | cut -f1))"

# ---------------------------------------------------------------------------
# 2. Workspace tar
# ---------------------------------------------------------------------------
if [[ -d "$WORKSPACE_HOST_PATH" ]]; then
  tar -C "$(dirname "$WORKSPACE_HOST_PATH")" -czf "$out_dir/workspace.tar.gz" "$(basename "$WORKSPACE_HOST_PATH")"
  ok "wrote $out_dir/workspace.tar.gz ($(du -h "$out_dir/workspace.tar.gz" | cut -f1))"
  has_workspace=true
else
  has_workspace=false
  warn "workspace not present at $WORKSPACE_HOST_PATH — this backup is DB-only (no workspace.tar.gz). Restoring it will NOT recover scan workspaces. has_workspace=false is recorded in manifest.json."
fi

# ---------------------------------------------------------------------------
# 2b. Security check files
# ---------------------------------------------------------------------------
# They live in a named volume, so they are read through the backend container.
# incoming/ holds unprocessed uploads that may contain secrets: never archive
# it. The same list is in services/security_check_files.py.
SECURITY_CHECK_EXCLUDES=(--exclude=./incoming --exclude=./lost+found --exclude='*.tmp')
security_check_dir='${SECURITY_CHECK_STORAGE_PATH:-/var/lib/trustedoss/security-checks}'
has_security_checks=false
state=$(docker-compose -f docker-compose.yml exec -T backend \
  sh -c "if test -d \"$security_check_dir\"; then echo present; else echo absent; fi" 2>/dev/null \
  | tr -d '[:space:]') || state=unreachable
case "$state" in
  present)
    # tar exits 1 when a file changed while it was read; the archive is usable.
    tar_status=0
    docker-compose -f docker-compose.yml exec -T backend \
      sh -c "tar -C \"$security_check_dir\" \"\$@\" -czf - ." tar "${SECURITY_CHECK_EXCLUDES[@]}" \
      > "$out_dir/security-checks.tar.gz" || tar_status=$?
    [[ $tar_status -le 1 ]] || fail "could not archive the security check files (tar exit $tar_status)"
    # Exit 1 can also be a broken connection to the container.
    gzip -t "$out_dir/security-checks.tar.gz" || fail "the security check archive is incomplete"
    ok "wrote $out_dir/security-checks.tar.gz ($(du -h "$out_dir/security-checks.tar.gz" | cut -f1))"
    has_security_checks=true
    ;;
  absent)
    ok "no security check storage in this installation yet - nothing to archive"
    ;;
  *)
    warn "the backend is not running, so the security check files are NOT in this backup."
    ;;
esac

# ---------------------------------------------------------------------------
# 3. Manifest
# ---------------------------------------------------------------------------
alembic_head=$(docker-compose -f docker-compose.yml exec -T backend alembic current 2>/dev/null \
  | tail -1 | awk '{print $1}' || echo "unknown")
db_size=$(docker-compose -f docker-compose.yml exec -T postgres \
  psql -U trustedoss -d trustedoss -tAc \
  "SELECT pg_size_pretty(pg_database_size('trustedoss'));" 2>/dev/null \
  | tr -d '[:space:]' || echo "unknown")

# Checksums, in the same shape tasks/backup.py writes. A restore re-verifies
# these before it replaces anything; a manifest without them is accepted for
# compatibility but skips that check and says so in the log, and a path we
# support should not be producing a permanent warning nobody can act on.
pg_sha=$(sha256_of "$out_dir/postgres.sql.gz")
checksums="\"postgres.sql.gz\": \"$pg_sha\""
if [[ "$has_workspace" == "true" ]]; then
  checksums="$checksums,
    \"workspace.tar.gz\": \"$(sha256_of "$out_dir/workspace.tar.gz")\""
fi
if [[ "$has_security_checks" == "true" ]]; then
  checksums="$checksums,
    \"security-checks.tar.gz\": \"$(sha256_of "$out_dir/security-checks.tar.gz")\""
fi

cat > "$out_dir/manifest.json" <<JSON
{
  "timestamp": "$stamp",
  "alembic_head": "$alembic_head",
  "db_size": "$db_size",
  "workspace_path": "$WORKSPACE_HOST_PATH",
  "has_workspace": $has_workspace,
  "has_security_checks": $has_security_checks,
  "checksums": {
    $checksums
  }
}
JSON
ok "wrote $out_dir/manifest.json (alembic head = $alembic_head)"

# ---------------------------------------------------------------------------
# 4. Retention
# ---------------------------------------------------------------------------
if [[ $PRUNE -eq 1 ]]; then
  retention=${BACKUP_RETENTION_DAYS:-7}
  removed=$(find backups -mindepth 1 -maxdepth 1 -type d -mtime "+$retention" -print -exec rm -rf {} + | wc -l)
  if [[ $removed -gt 0 ]]; then
    ok "pruned $removed backup(s) older than $retention days"
  fi
fi

title "Backup complete"
printf "  %s\n" "$out_dir"
