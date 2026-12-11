# Uploads each $TRUSTEDOSS_SARIF_DIR/<check_type>.sarif to BomLens Portal. The GitHub
# Actions, GitLab CI and Jenkins templates carry a copy of this block, so change
# them together. It never fails the job, and the API key reaches curl on stdin,
# not on its command line.
(
  set +ex
  warn() { echo "WARNING: BomLens Portal upload: $*"; }
  dir="${TRUSTEDOSS_SARIF_DIR:-trustedoss-sarif}"
  key="${TRUSTEDOSS_API_KEY:-}"
  baseline=false
  if [ "${TRUSTEDOSS_BASELINE_JOB:-}" = "true" ] && [ "${TRUSTEDOSS_TRIGGER:-}" != "pull_request" ]; then
    if [ -n "${TRUSTEDOSS_BASELINE_API_KEY:-}" ]; then
      key="$TRUSTEDOSS_BASELINE_API_KEY"
      baseline=true
    else
      warn "TRUSTEDOSS_BASELINE_API_KEY is not set, so these runs are not evidence"
    fi
  fi
  if [ -z "${TRUSTEDOSS_API_URL:-}" ] || [ -z "${TRUSTEDOSS_PROJECT_ID:-}" ] || [ -z "$key" ]; then
    echo "BomLens Portal upload skipped: set TRUSTEDOSS_API_URL, TRUSTEDOSS_PROJECT_ID and an API key"
    exit 0
  fi
  case "$key" in
    *[!A-Za-z0-9._-]*) warn "the API key has unexpected characters"; exit 0 ;;
  esac
  url="${TRUSTEDOSS_API_URL%/}/v1/projects/$TRUSTEDOSS_PROJECT_ID/security-checks/sarif"
  case "$TRUSTEDOSS_API_URL" in
    http://*) warn "TRUSTEDOSS_API_URL is http, so the API key travels unencrypted" ;;
  esac
  # The server refuses a run link that is not https.
  run_url="${TRUSTEDOSS_CI_RUN_URL:-}"
  case "$run_url" in https://*) ;; *) run_url="" ;; esac
  target="${TRUSTEDOSS_SCAN_TARGET:-}"
  work="$(mktemp -d)" || { warn "no temporary directory"; exit 0; }
  trap 'rm -rf "$work"' EXIT
  found=false
  # Requests and retry waits together, for all files, stay within this.
  deadline=$(($(date +%s) + ${TRUSTEDOSS_UPLOAD_TIME_LIMIT:-600}))
  for check in secret_detection sast sca container iac dast; do
    [ -f "$dir/$check.sarif" ] || continue
    found=true
    if [ "$(date +%s)" -ge "$deadline" ]; then
      warn "time limit reached, $check was not sent"
      continue
    fi
    gzip -c "$dir/$check.sarif" > "$work/body.gz" || { warn "cannot compress $check"; continue; }
    outcome=unknown
    if [ -f "$dir/$check.exit" ]; then
      code=""
      read -r code < "$dir/$check.exit"
      case "$code" in 0) outcome=passed ;; ?*) outcome=failed ;; esac
    fi
    run_key=""
    if [ -n "${TRUSTEDOSS_UPLOAD_RUN:-}" ]; then
      run_key="$TRUSTEDOSS_UPLOAD_RUN-${target:-all}-$check"
    fi
    attempt=0
    while :; do
      attempt=$((attempt + 1))
      : > "$work/headers"
      : > "$work/answer"
      left=$((deadline - $(date +%s)))
      [ "$left" -le 180 ] || left=180
      [ "$left" -ge 1 ] || left=1
      status="$(printf 'header = "Authorization: Bearer %s"\n' "$key" |
        curl -q -K - -sS --connect-timeout 20 --max-time "$left" -X POST "$url" -D "$work/headers" -o "$work/answer" -w '%{http_code}' --form-string "check_type=$check" --form-string "scan_target=$target" --form-string "commit_sha=${TRUSTEDOSS_COMMIT_SHA:-}" --form-string "executed_at=${TRUSTEDOSS_EXECUTED_AT:-}" --form-string "trigger=${TRUSTEDOSS_TRIGGER:-other}" --form-string "run_key=$run_key" --form-string "ref=${TRUSTEDOSS_UPLOAD_REF:-}" --form-string "ci_run_url=$run_url" --form-string "reported_outcome=$outcome" -F "sarif=@$work/body.gz;type=application/gzip")"
      case "$status" in
        408 | 429 | 503)
          delay="$(grep -i '^retry-after:' "$work/headers" | tail -n 1 | tr -cd '0-9')"
          delay="${delay:-10}"
          if [ "$attempt" -le 3 ] && [ $(($(date +%s) + delay)) -lt "$deadline" ]; then
            echo "BomLens Portal upload: $check got HTTP $status, retrying in ${delay}s"
            sleep "$delay"
            continue
          fi
          ;;
      esac
      break
    done
    case "$status" in
      200 | 202)
        echo "BomLens Portal upload: $check accepted (HTTP $status) $(cat "$work/answer")"
        if [ "$baseline" = true ] && grep -q '"baseline_designated": *false' "$work/answer"; then
          warn "this key is not a baseline upload key for $check"
        fi
        ;;
      *)
        warn "$check was not accepted (HTTP $status) $(head -c 2000 "$work/answer")"
        ;;
    esac
  done
  [ "$found" = true ] || warn "no <check_type>.sarif file in $dir"
  exit 0
)
