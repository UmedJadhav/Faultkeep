#!/usr/bin/env bash
set -euo pipefail

if [ "$#" -lt 2 ]; then
  echo "usage: $0 <step-title> <command> [args...]" >&2
  exit 2
fi

title="$1"
shift

tmp_log="$(mktemp)"
cleanup() {
  rm -f "$tmp_log"
}
trap cleanup EXIT

encode_gha_data() {
  awk '
    BEGIN { ORS = "" }
    {
      gsub(/%/, "%25")
      gsub(/\r/, "%0D")
      if (NR > 1) {
        printf "%s", "%0A"
      }
      printf "%s", $0
    }
  '
}

encode_gha_property() {
  awk '
    BEGIN { ORS = "" }
    {
      gsub(/%/, "%25")
      gsub(/\r/, "%0D")
      gsub(/:/, "%3A")
      gsub(/,/, "%2C")
      if (NR > 1) {
        printf "%s", "%0A"
      }
      printf "%s", $0
    }
  '
}

set +e
"$@" 2>&1 | tee "$tmp_log"
status="${PIPESTATUS[0]}"
set -e

if [ "$status" -eq 0 ]; then
  exit 0
fi

highlights="$(grep -nE 'FAILED|panicked at|^error(\[|:)|make: \*\*\*' "$tmp_log" | tail -n 40 || true)"
tail_output="$(tail -n 60 "$tmp_log" || true)"

summary="Command exited with status ${status}."
if [ -n "$highlights" ]; then
  summary="${summary}

Matched failure lines (line:text):
${highlights}"
fi
if [ -n "$tail_output" ]; then
  summary="${summary}

Last 60 lines of output:
${tail_output}"
fi

encoded_title="$(printf '%s\n' "$title" | encode_gha_property)"
encoded_summary="$(printf '%s\n' "$summary" | encode_gha_data)"

printf '::error title=%s::%s\n' "$encoded_title" "$encoded_summary"
exit "$status"
