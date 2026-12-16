#!/usr/bin/env bash
set -euo pipefail

base="http://127.0.0.1:18080"

# The normal path must still reach the internal backend.
root="$(curl -fsS -H 'Host: demo.localhost' "${base}/")"
printf '%s\n' "${root}" | grep -q 'Hostname:' || {
  echo 'The normal route did not reach the internal backend.' >&2
  exit 1
}

body="$(curl -fsS -H 'Host: demo.localhost' "${base}/.env")"
printf '%s\n' "${body}"

token="$(
  printf '%s\n' "${body}" |
    sed -n 's|.*http://canary.localhost:18080/hit/||p' |
    head -n 1
)"
if [[ -z "${token}" ]]; then
  echo "No canary token found in the decoy response." >&2
  exit 1
fi

curl -fsS --resolve canary.localhost:18080:127.0.0.1 \
  -o /dev/null -w 'callback: HTTP %{http_code}\n' \
  "http://canary.localhost:18080/hit/${token}"

printf 'collector events: '
curl -fsS -H 'Authorization: Bearer local-admin-token' \
  'http://127.0.0.1:18790/admin/events'
printf '\n'
