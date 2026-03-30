#!/usr/bin/env bash
set -euo pipefail

lab_root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
project_id=${1:?project identity is required}
function_id=${2:?function identity is required}
service_id=${3:?backing service identity is required}
run_id=${4:?run identity is required}

for identity in "${project_id}" "${function_id}" "${service_id}" "${run_id}"; do
  [[ ${identity} =~ ^[A-Za-z0-9._-]{1,128}$ ]] || {
    echo "invalid synchronous function acceptance identity" >&2
    exit 2
  }
done

vm() {
  local node=$1
  shift
  (cd "${lab_root}" && vagrant ssh --no-tty "${node}" -c "$*")
}

ctl='/opt/faultkeep/bin/faultkeepctl --endpoint https://192.168.56.10:7443 --tls-ca /etc/faultkeep/ca.pem --tls-cert /etc/faultkeep/node.pem --tls-key /etc/faultkeep/node.key --deadline-ms 300000'

wait_for_service() {
  local expected=$1 maximum_seconds=$2 output
  for _ in $(seq 1 "${maximum_seconds}"); do
    output=$(vm controller-1 "sudo ${ctl} get --project '${project_id}' --service '${service_id}'" 2>/dev/null || true)
    if grep -q "\"desired_replicas\":${expected}" <<<"${output}" &&
       grep -q "\"assigned_replicas\":${expected}" <<<"${output}" &&
       grep -q "\"ready_replicas\":${expected}" <<<"${output}"; then
      return 0
    fi
    sleep 1
  done
  return 1
}

invoke_function() {
  local body=$1
  vm router "sudo curl --silent --show-error --fail --cacert /etc/faultkeep/ca.pem --cert /etc/faultkeep/node.pem --key /etc/faultkeep/node.key --header content-type:application/json --data-binary '${body}' https://192.168.56.43:8443/v1/invoke"
}

wait_for_service 0 180 || {
  echo "backing service did not begin at zero" >&2
  exit 1
}
now_ms=$(( $(date +%s) * 1000 ))
deadline_ms=$((now_ms + 180000))
cold_body=$(printf '{"function_id":"%s","invocation_id":"%s-cold","deadline_ms":%s,"body":[99,114,105,116,101,114,105,111,110,45,49,51,45,119,97,114,109]}' \
  "${function_id}" "${run_id}" "${deadline_ms}")
cold_response=$(invoke_function "${cold_body}")
grep -q '"status":"cold_start"' <<<"${cold_response}" || {
  echo "zero-warm invocation did not enter cold start" >&2
  exit 1
}
wait_for_service 1 90 || {
  echo "backing service did not become ready within 90 seconds" >&2
  exit 1
}
warm_body=$(printf '{"function_id":"%s","invocation_id":"%s-warm","deadline_ms":%s,"body":[99,114,105,116,101,114,105,111,110,45,49,51,45,119,97,114,109]}' \
  "${function_id}" "${run_id}" "${deadline_ms}")
warm_response=$(invoke_function "${warm_body}")
test "${warm_response}" = criterion-13-warm || {
  echo "warm invocation did not return the admitted request body" >&2
  exit 1
}
wait_for_service 0 180 || {
  echo "backing service did not return to zero" >&2
  exit 1
}
function_state=$(vm controller-1 "sudo ${ctl} get --resource function --project '${project_id}' --function '${function_id}'")
grep -q '"condition":"scaled_to_zero"' <<<"${function_state}"
grep -q '"desired_instances":0' <<<"${function_state}"
printf '{"cold_start":true,"warm_body_forwarded":true,"scaled_to_zero":true}\n'
