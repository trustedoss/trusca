#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
# TrustedOSS Portal — restore from a backup directory.
#
# Usage:
#   bash scripts/restore.sh backups/2026-05-08-143000
#
# Steps:
#   1. Stop application services (backend, frontend, the workers and beat).
#      Postgres + Redis stay up — we restore in place.
#   2. Restore PostgreSQL via pg_dump's clean-and-load output.
#   3. Restore the workspace tar and the security check files (if present).
#   4. Restart application services.
#   5. Verify alembic head matches the manifest.

set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

GREEN='\033[0;32m'
YELLOW='\033[0;33m'
RED='\033[0;31m'
BOLD='\033[1m'
RESET='\033[0m'

ok()    { printf "${GREEN}✓${RESET} %s\n" "$1"; }
warn()  { printf "${YELLOW}!${RESET} %s\n" "$1"; }
fail()  { printf "${RED}✗${RESET} %s\n" "$1" >&2; exit 1; }
title() { printf "\n${BOLD}%s${RESET}\n" "$1"; }

# Marathon bundle 4 (R / M5) — accept ``--confirm`` flag to skip the
# interactive prompt. Programmatic callers (CI / install-uat workflow)
# pass ``--confirm`` instead of ``BACKUP_RESTORE_CONFIRM=yes`` so the
# intent is visible in argv (``ps`` output) rather than buried in env.
# The legacy env var is no longer honoured — operators who automated
# against it now see a WARNING (below) and fall through to the
# interactive prompt unless they pass ``--confirm``.
CONFIRM=0
BACKUP_DIR=""
for arg in "$@"; do
  case "$arg" in
    --confirm)
      CONFIRM=1
      ;;
    --help|-h)
      printf 'Usage: bash scripts/restore.sh [--confirm] <backup-dir>\n'
      exit 0
      ;;
    -*)
      fail "unknown flag: $arg (only --confirm / --help supported)"
      ;;
    *)
      [[ -z "$BACKUP_DIR" ]] || fail "more than one backup-dir given"
      BACKUP_DIR="$arg"
      ;;
  esac
done
[[ -n "$BACKUP_DIR" ]] || fail "usage: bash scripts/restore.sh [--confirm] <backup-dir>"
[[ -d "$BACKUP_DIR" ]] || fail "no such directory: $BACKUP_DIR"
[[ -f "$BACKUP_DIR/postgres.sql.gz" ]] || fail "missing $BACKUP_DIR/postgres.sql.gz"

if [[ -f "$BACKUP_DIR/security-checks.tar.gz" ]]; then
  # Read in full before any service stops or any file is removed.
  security_check_members=$(tar -tzf "$BACKUP_DIR/security-checks.tar.gz") \
    || fail "security-checks.tar.gz is damaged"
  if grep -qE '^/|(^|/)\.\.(/|$)|^(\./)?(incoming|lost\+found)(/|$)' <<<"$security_check_members"; then
    fail "security-checks.tar.gz holds entries a backup does not write"
  fi
fi

command -v docker-compose >/dev/null 2>&1 || fail "docker-compose (V1) is required."

# Migration warning for operators still wired against the legacy env var.
if [[ -n "${BACKUP_RESTORE_CONFIRM:-}" ]]; then
  warn "BACKUP_RESTORE_CONFIRM env var is no longer honoured (Marathon bundle 4)."
  warn "Pass --confirm as an argv flag instead: bash scripts/restore.sh --confirm <dir>"
fi

[[ -f .env ]] || fail ".env not found — restore requires the same env that took the backup."
# shellcheck disable=SC1091
set -a; . ./.env; set +a
WORKSPACE_HOST_PATH=${WORKSPACE_HOST_PATH:-/opt/trustedoss/workspace}

# Confirm with the operator before destructive ops. The ``--confirm``
# flag skips the interactive prompt for automated callers (CI / Celery
# wrapper); direct CLI use without the flag still pauses for [y/N].
title "About to restore from $BACKUP_DIR"
warn "This will:"
warn "  - REPLACE the current database content"
warn "  - REPLACE $WORKSPACE_HOST_PATH (if workspace.tar.gz present)"
if [[ $CONFIRM -eq 1 ]]; then
  ok "--confirm flag passed — skipping interactive prompt"
else
  read -r -p "Continue? [y/N] " reply
  [[ "$reply" =~ ^[Yy]$ ]] || fail "aborted"
fi

# ---------------------------------------------------------------------------
# 1. Stop application services (DB + Redis remain up)
# ---------------------------------------------------------------------------
title "Stopping application containers"
# S3: worker split into worker-scan / worker-default (concurrency-scaling-plan-2026-08-22.md §3.2/§4).
docker-compose -f docker-compose.yml stop backend frontend worker-scan worker-default worker-security-check beat worker-engine 2>/dev/null || true
# Removed too, so the `up -d` below creates them fresh: docker-compose 1.29
# cannot recreate a container on Docker Engine 26 or later. Volumes stay.
docker-compose -f docker-compose.yml rm -f backend frontend worker-scan worker-default worker-security-check beat worker-engine 2>/dev/null || true
ok "application stopped"

# ---------------------------------------------------------------------------
# 2. PostgreSQL restore
# ---------------------------------------------------------------------------
title "Restoring PostgreSQL"
gunzip -c "$BACKUP_DIR/postgres.sql.gz" \
  | docker-compose -f docker-compose.yml exec -T postgres psql -U trustedoss -d trustedoss
ok "database restored"

# ---------------------------------------------------------------------------
# 3. Workspace restore (optional)
# ---------------------------------------------------------------------------
if [[ -f "$BACKUP_DIR/workspace.tar.gz" ]]; then
  title "Restoring workspace"
  rm -rf "${WORKSPACE_HOST_PATH:?must-be-set}"
  mkdir -p "$(dirname "$WORKSPACE_HOST_PATH")"
  tar -C "$(dirname "$WORKSPACE_HOST_PATH")" -xzf "$BACKUP_DIR/workspace.tar.gz"
  ok "workspace restored"
else
  warn "no workspace.tar.gz in backup — skipping workspace restore"
fi

# ---------------------------------------------------------------------------
# 3b. Security check files (optional)
# ---------------------------------------------------------------------------
# A named volume, replaced through a one-off backend container, which every
# compose file has. --entrypoint skips the start-up migration. incoming/ is left
# as it is: it is never part of a backup.
if [[ -f "$BACKUP_DIR/security-checks.tar.gz" ]]; then
  title "Restoring security check files"
  docker-compose -f docker-compose.yml run --rm --no-deps -T --entrypoint sh backend -ec '
    cd "${SECURITY_CHECK_STORAGE_PATH:-/var/lib/trustedoss/security-checks}"
    find . -mindepth 1 -maxdepth 1 ! -name incoming ! -name lost+found -exec rm -rf {} +
    tar --no-overwrite-dir --no-same-owner -xzf -
  ' < "$BACKUP_DIR/security-checks.tar.gz"
  ok "security check files restored"
  warn "uploads that were still waiting when the backup was taken have no original;"
  warn "they end as failed, and their CI jobs have to upload again."
else
  warn "no security-checks.tar.gz in backup - leaving the security check files as they are"
fi

# ---------------------------------------------------------------------------
# 4. Restart application
# ---------------------------------------------------------------------------
title "Restarting application"
docker-compose -f docker-compose.yml up -d
ok "application restarted"

# ---------------------------------------------------------------------------
# 5. Manifest validation
# ---------------------------------------------------------------------------
if [[ -f "$BACKUP_DIR/manifest.json" ]]; then
  expected=$(grep -oE '"alembic_head"[[:space:]]*:[[:space:]]*"[^"]+"' "$BACKUP_DIR/manifest.json" \
    | sed -E 's/.*"([^"]+)"$/\1/')
  # Wait for backend to be up before asking it.
  for _ in $(seq 1 30); do
    if docker-compose -f docker-compose.yml exec -T backend curl -fsS http://localhost:8000/health >/dev/null 2>&1; then
      break
    fi
    sleep 2
  done
  current=$(docker-compose -f docker-compose.yml exec -T backend alembic current 2>/dev/null \
    | tail -1 | awk '{print $1}' || echo "unknown")
  if [[ "$expected" == "$current" ]]; then
    ok "alembic head matches manifest ($current)"
  else
    warn "alembic head mismatch. expected=$expected current=$current"
    warn "Run: docker-compose -f docker-compose.yml exec backend alembic upgrade head"
  fi
fi

# ---------------------------------------------------------------------------
# 6. Encrypted columns open with the keys this deployment has
# ---------------------------------------------------------------------------
# A backup carries ciphertext written under whatever key was current when it
# was taken. If the encryption key has been rotated since, and the old one has
# been removed from GITHUB_APP_ENCRYPTION_KEY, those columns cannot be read.
#
# Nothing about that is visible otherwise. The restore succeeds, every row is
# there, the app starts, and the failure arrives later as a webhook that stops
# being accepted or a private registry that stops authenticating. This asks
# the question here, while the person who did the restore is still watching.
title "Checking encrypted columns against the configured keys"
if unreadable=$(docker-compose -f docker-compose.yml exec -T backend \
      env MODE=count python scripts/reencrypt_secrets.py 2>&1); then
  ok "every encrypted column opens with a configured key"
else
  if grep -q "could not be opened by any configured key" <<<"$unreadable"; then
    warn "some encrypted values cannot be read with the keys this deployment has."
    warn "This backup predates a key rotation. Add the key that was current when"
    warn "it was taken back to GITHUB_APP_ENCRYPTION_KEY, then re-run:"
    warn "  MODE=rewrite python scripts/reencrypt_secrets.py"
    printf '%s\n' "$unreadable" | sed 's/^/    /'
  else
    # A non-zero exit that is not the unreadable case means rows are merely on
    # an older key, which is a rotation left unfinished rather than a loss.
    warn "some values are still on an older encryption key:"
    printf '%s\n' "$unreadable" | sed 's/^/    /'
  fi
fi

title "Restore complete"
