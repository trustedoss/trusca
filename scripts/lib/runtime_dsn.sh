#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
# BomLens Portal - give the runtime database DSN a value docker-compose 1.29 can read.
#
# docker-compose.yml passes `${DATABASE_URL_APP:-$DATABASE_URL}` to the
# containers. docker-compose 1.29 does not expand the variable inside the
# default: with DATABASE_URL_APP unset, the containers receive the text
# "$DATABASE_URL" and the backend never reaches the database. So a single-role
# install names the runtime DSN too.
#
# Usage (from the directory holding .env):
#   source "$ROOT_DIR/scripts/lib/runtime_dsn.sh"
#   runtime_dsn_prepare
#
# Writes only when DATABASE_URL_APP is missing or empty and .env has a
# DATABASE_URL to copy. A separate app role's DSN is never touched.

runtime_dsn_prepare() {
  [ -f .env ] || return 0
  if grep -qE '^DATABASE_URL_APP=.+' .env; then
    return 0
  fi
  local line
  line="$(grep -E '^DATABASE_URL=.+' .env | tail -1 || true)"
  [ -n "$line" ] || return 0
  local tmp
  tmp="$(mktemp)"
  grep -vE '^DATABASE_URL_APP=' .env >"$tmp" || true
  cat "$tmp" >.env
  rm -f "$tmp"
  # The leading newline covers a file whose last line has none.
  printf '\n# Runtime DSN, the same as DATABASE_URL (docker-compose 1.29 needs it set).\nDATABASE_URL_APP=%s\n' \
    "${line#DATABASE_URL=}" >>.env
  printf '  set DATABASE_URL_APP from DATABASE_URL in .env\n'
}
