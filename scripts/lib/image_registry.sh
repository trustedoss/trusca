#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
# Image registry move for upgrade.sh: ghcr.io/trustedoss -> ghcr.io/bomlens.
#
# The repository moved to bomlens/bomlens-portal, and releases after the move
# publish ghcr.io/bomlens/bomlens-portal-{backend,backend-worker,frontend}.
# Every install made before the move has IMAGE_REGISTRY=ghcr.io/trustedoss
# written into its .env (install.sh copies .env.example), and
# env_append_only_sync never rewrites a key that exists. Left alone, the next
# upgrade would ask the old registry for the new image names and fail at pull.
#
# Exposes:
#   image_registry_migrate <env_file>
#       If the file sets IMAGE_REGISTRY to exactly the old default, rewrite it
#       to the new default and say so. This is the one deliberate exception to
#       the append-only rule. Any other value (a private mirror, the registry
#       an offline bundle was built from) is the operator's and stays.
#       Sets IMAGE_REGISTRY_STATE to one of: absent, migrated, current, custom.
#
#   image_registry_effective <env_file>
#       Prints the registry docker-compose will use: the process environment
#       wins over .env, and .env over the compose default.
#
#   image_registry_check <registry> <tag>
#       Returns 0 when all three portal images resolve, locally or in the
#       registry. Otherwise prints what is missing and what to mirror, and
#       returns 1. Meant for a registry other than the default, before
#       upgrade.sh takes a backup or pulls.

# IMAGE_REGISTRY_STATE is set for the caller to read, not read here.
# shellcheck disable=SC2034

set -euo pipefail

IMAGE_REGISTRY_OLD_DEFAULT="ghcr.io/trustedoss"
IMAGE_REGISTRY_NEW_DEFAULT="ghcr.io/bomlens"
IMAGE_REGISTRY_IMAGES=(bomlens-portal-backend bomlens-portal-backend-worker bomlens-portal-frontend)
IMAGE_REGISTRY_STATE=""

# The value of the last uncommented IMAGE_REGISTRY= line, with one pair of
# surrounding quotes, trailing whitespace and a CR removed. Empty output with
# status 1 when the key is not set at all.
_image_registry_read() {
  local file="$1" line
  line="$(grep -E '^[[:space:]]*IMAGE_REGISTRY=' "$file" 2>/dev/null | tail -n 1 || true)"
  [[ -n "$line" ]] || return 1
  local value="${line#*=}"
  value="${value%$'\r'}"
  value="$(printf '%s' "$value" | sed -E 's/[[:space:]]+$//')"
  case "$value" in
    \"*\") value="${value#\"}"; value="${value%\"}" ;;
    \'*\') value="${value#\'}"; value="${value%\'}" ;;
  esac
  printf '%s\n' "$value"
}

image_registry_migrate() {
  local env_file="$1" value
  if [[ ! -f "$env_file" ]] || ! value="$(_image_registry_read "$env_file")"; then
    IMAGE_REGISTRY_STATE="absent"
    printf '  .env does not set IMAGE_REGISTRY; the default %s applies.\n' "$IMAGE_REGISTRY_NEW_DEFAULT"
    return 0
  fi
  if [[ "$value" == "$IMAGE_REGISTRY_OLD_DEFAULT" ]]; then
    local tmp
    tmp="$(mktemp "${env_file}.XXXXXX")"
    # Rewrites every uncommented IMAGE_REGISTRY line, so a duplicate earlier
    # line cannot come back as the value docker-compose reads.
    awk -v new="IMAGE_REGISTRY=${IMAGE_REGISTRY_NEW_DEFAULT}" \
      '/^[[:space:]]*IMAGE_REGISTRY=/ { print new; next } { print }' \
      "$env_file" > "$tmp"
    # Keep the operator's file mode (it usually holds secrets).
    chmod "$(stat -c '%a' "$env_file" 2>/dev/null || stat -f '%Lp' "$env_file")" "$tmp"
    mv "$tmp" "$env_file"
    IMAGE_REGISTRY_STATE="migrated"
    printf '  rewrote IMAGE_REGISTRY=%s to IMAGE_REGISTRY=%s in %s\n' \
      "$IMAGE_REGISTRY_OLD_DEFAULT" "$IMAGE_REGISTRY_NEW_DEFAULT" "$env_file"
    printf '  (the project moved; releases after the move are published there).\n'
    printf '  To go back to a release made before the move, set it back to %s.\n' \
      "$IMAGE_REGISTRY_OLD_DEFAULT"
    return 0
  fi
  if [[ "$value" == "$IMAGE_REGISTRY_NEW_DEFAULT" ]]; then
    IMAGE_REGISTRY_STATE="current"
    printf '  IMAGE_REGISTRY=%s\n' "$value"
    return 0
  fi
  IMAGE_REGISTRY_STATE="custom"
  printf '  IMAGE_REGISTRY=%s is not a default, so it is kept as it is.\n' "$value"
  return 0
}

image_registry_effective() {
  local env_file="$1" value
  if [[ -n "${IMAGE_REGISTRY:-}" ]]; then
    printf '%s\n' "$IMAGE_REGISTRY"
  elif [[ -f "$env_file" ]] && value="$(_image_registry_read "$env_file")" && [[ -n "$value" ]]; then
    printf '%s\n' "$value"
  else
    printf '%s\n' "$IMAGE_REGISTRY_NEW_DEFAULT"
  fi
}

# 0 when <ref> is present locally or its manifest is in the registry.
_image_registry_resolves() {
  local ref="$1"
  docker image inspect "$ref" >/dev/null 2>&1 && return 0
  DOCKER_CLI_EXPERIMENTAL=enabled docker manifest inspect "$ref" >/dev/null 2>&1
}

image_registry_check() {
  local registry="$1" tag="$2" name missing=()
  for name in "${IMAGE_REGISTRY_IMAGES[@]}"; do
    if _image_registry_resolves "${registry}/${name}:${tag}"; then
      printf '  found %s/%s:%s\n' "$registry" "$name" "$tag"
    else
      missing+=("${registry}/${name}:${tag}")
    fi
  done
  if [[ ${#missing[@]} -eq 0 ]]; then
    return 0
  fi
  printf '  not found, locally or in the registry:\n' >&2
  for name in "${missing[@]}"; do
    printf '    %s\n' "$name" >&2
  done
  printf '  Releases after the move publish the portal images as\n' >&2
  printf '  %s/{bomlens-portal-backend,bomlens-portal-backend-worker,bomlens-portal-frontend}.\n' \
    "$IMAGE_REGISTRY_NEW_DEFAULT" >&2
  # former-name-allow: names the images that releases before the move published
  printf '  The old trusca-* names stop at the last release before the move. Mirror the\n' >&2
  printf '  bomlens-portal-* images for tag %s into %s, then re-run.\n' "$tag" "$registry" >&2
  return 1
}
