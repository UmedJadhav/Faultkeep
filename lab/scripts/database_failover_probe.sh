#!/usr/bin/env bash
set -euo pipefail

run_id=${1:?run identity is required}
service_ids=${2:?service identities are required}
store_target=${3:?store target is required}

[[ "${run_id}" =~ ^[A-Za-z0-9._-]{1,128}$ ]] || { echo "invalid run identity" >&2; exit 2; }
[[ "${store_target}" =~ ^[A-Za-z0-9._-]{1,128}$ ]] || { echo "invalid store target" >&2; exit 2; }
[[ "${service_ids}" =~ ^[A-Za-z0-9._-]+(,[A-Za-z0-9._-]+)*$ ]] || {
  echo "invalid service identity list" >&2
  exit 2
}

endpoint=192.168.56.10
password=$(tr -d '\n' </etc/faultkeep/database.password)
[[ "${password}" =~ ^[0-9a-f]{64}$ ]] || { echo "invalid database credential" >&2; exit 2; }

ctl=(
  /opt/faultkeep/bin/faultkeepctl
  --endpoint "https://${endpoint}:7443"
  --tls-ca /etc/faultkeep/ca.pem
  --tls-cert /etc/faultkeep/node.pem
  --tls-key /etc/faultkeep/node.key
  --deadline-ms 5000
)
database=(
  psql
  "host=${endpoint} port=5432 dbname=faultkeep user=faultkeep sslmode=verify-full sslrootcert=/etc/faultkeep/ca.pem connect_timeout=2"
  -X -A -t -q
  -v ON_ERROR_STOP=1
)

primary=
for _ in $(seq 1 60); do
  primary=$(PGPASSWORD="${password}" "${database[@]}" -c \
    "SELECT host(inet_server_addr()) || '|' || (NOT pg_is_in_recovery())::text || '|' || (current_setting('transaction_read_only') = 'off')::text" \
    2>/dev/null || true)
  if test "${primary}" = "192.168.56.12|true|true"; then
    break
  fi
  sleep 1
done
test "${primary}" = "192.168.56.12|true|true" || {
  echo "load balancer did not select the promoted writable primary" >&2
  exit 1
}

ready=false
for _ in $(seq 1 60); do
  if "${ctl[@]}" ready >/dev/null 2>&1; then
    ready=true
    break
  fi
  sleep 1
done
test "${ready}" = true || { echo "elected controller did not become ready through the load balancer" >&2; exit 1; }

response=$("${ctl[@]}" acceptance \
  --name bootstrap \
  --parameter controller-members=controller-1,controller-2,controller-3 \
  --parameter node-members=worker-1,worker-2,worker-3 \
  --parameter "service-ids=${service_ids}" \
  --parameter "store-target=${store_target}")
request_id=$(jq -er '.request_id | select(test("^[A-Za-z0-9._-]{1,128}$"))' <<<"${response}")

durable=
for _ in $(seq 1 30); do
  durable=$(PGPASSWORD="${password}" "${database[@]}" -c \
    "SELECT request_id || '|' || resource_version::text || '|' || state FROM control_commands WHERE request_id='${request_id}' AND command->>'operation'='acceptance' AND command->>'name'='bootstrap' AND resource_version > 0 AND state IN ('accepted','reconciling','succeeded')" \
    2>/dev/null || true)
  if [[ "${durable}" =~ ^${request_id}\|[1-9][0-9]*\|(accepted|reconciling|succeeded)$ ]]; then
    break
  fi
  sleep 1
done
[[ "${durable}" =~ ^${request_id}\|([1-9][0-9]*)\|(accepted|reconciling|succeeded)$ ]] || {
  echo "durable control operation was not readable after failover" >&2
  exit 1
}

jq -cn \
  --arg database_primary "${primary%%|*}" \
  --arg request_id "${request_id}" \
  --argjson resource_version "${BASH_REMATCH[1]}" \
  --arg command_state "${BASH_REMATCH[2]}" \
  '{database_primary:$database_primary,controller_ready:true,request_id:$request_id,resource_version:$resource_version,command_state:$command_state}'
