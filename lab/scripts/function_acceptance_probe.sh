#!/usr/bin/env bash
set -euo pipefail

mode=${1:?probe mode is required}
function_id=${2:?function identity is required}
run_id=${3:?run identity is required}

for identity in "${function_id}" "${run_id}"; do
  [[ ${identity} =~ ^[A-Za-z0-9._-]{1,128}$ ]] || {
    echo "invalid function acceptance identity" >&2
    exit 2
  }
done

gateway=https://192.168.56.43:8443
curl_tls=(
  --silent
  --show-error
  --fail
  --cacert /etc/faultkeep/ca.pem
  --cert /etc/faultkeep/node.pem
  --key /etc/faultkeep/node.key
)

post_json() {
  local path=$1 body=$2
  curl "${curl_tls[@]}" --header content-type:application/json \
    --data-binary "${body}" "${gateway}${path}"
}

async_status() {
  local invocation_id=$1
  curl "${curl_tls[@]}" "${gateway}/v1/async/invocations/${invocation_id}" 2>/dev/null || true
}

wait_for_async_state() {
  local invocation_id=$1 expected=$2 maximum_seconds=$3 output
  for _ in $(seq 1 "${maximum_seconds}"); do
    output=$(async_status "${invocation_id}")
    if grep -q "\"state\":\"${expected}\"" <<<"${output}"; then
      return 0
    fi
    sleep 1
  done
  return 1
}

case ${mode} in
  async)
    since=$(date '+%Y-%m-%d %H:%M:%S')
    now_ms=$(( $(date +%s) * 1000 ))
    deadline_ms=$((now_ms + 180000))
    submit_body=$(printf '{"function_id":"%s","deadline_ms":%s,"body":[112,111,105,115,111,110]}' \
      "${function_id}" "${deadline_ms}")
    submit_response=$(post_json /v1/async/invocations "${submit_body}")
    invocation_id=$(sed -n 's/.*"invocation_id":"\([^"]*\)".*/\1/p' <<<"${submit_response}")
    [[ ${invocation_id} =~ ^[A-Za-z0-9._-]{1,128}$ ]] || {
      echo "async submission returned no valid invocation identity" >&2
      exit 1
    }
    wait_for_async_state "${invocation_id}" dead_lettered 180 || {
      echo "async invocation did not reach dead letter" >&2
      exit 1
    }
    failure_logs=$(journalctl -u faultkeep-gateway.service --since "${since}" --no-pager |
      grep -F "\"invocation_id\":\"${invocation_id}\"" |
      grep -F '"message":"asynchronous invocation delivery failed"' || true)
    test "$(wc -l <<<"${failure_logs}" | tr -d ' ')" = 3
    for attempt in 1 2 3; do
      test "$(grep -c "\"attempt\":${attempt}" <<<"${failure_logs}" || true)" = 1
    done
    dead_letters=$(curl "${curl_tls[@]}" "${gateway}/v1/async/dead-letters")
    grep -q "\"${invocation_id}\"" <<<"${dead_letters}"
    replay_response=$(post_json "/v1/async/dead-letters/${invocation_id}/replay" '')
    grep -q '"accepted":true' <<<"${replay_response}"
    wait_for_async_state "${invocation_id}" dead_lettered 180 || {
      echo "replayed invocation did not return to dead letter" >&2
      exit 1
    }
    purge_response=$(curl "${curl_tls[@]}" --request DELETE \
      "${gateway}/v1/async/dead-letters/${invocation_id}")
    grep -q '"purged":true' <<<"${purge_response}"
    replay_after_purge_code=$(curl --silent --show-error --output /dev/null \
      --write-out '%{http_code}' \
      --cacert /etc/faultkeep/ca.pem \
      --cert /etc/faultkeep/node.pem \
      --key /etc/faultkeep/node.key \
      --header content-type:application/json \
      --data-binary '' \
      "${gateway}/v1/async/dead-letters/${invocation_id}/replay")
    test "${replay_after_purge_code}" = 409
    printf '{"attempts":3,"dead_lettered":true,"replayed":true,"purged":true}\n'
    ;;
  *)
    echo "probe mode must be async" >&2
    exit 2
    ;;
esac
