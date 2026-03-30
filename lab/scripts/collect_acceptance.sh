#!/usr/bin/env bash
set -euo pipefail

lab_root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
repo_root=$(cd "${lab_root}/.." && pwd)
state_root="${lab_root}/.state"
evidence_root="${state_root}/evidence"
trust_file="${state_root}/trust.json"
test -f "${trust_file}" || { echo "prepared trust input is absent" >&2; exit 2; }
rm -rf "${evidence_root}"
install -d -m 0700 "${evidence_root}"
rm -f "${state_root}/evidence.json"
run_id="lab-$(date -u +%Y%m%dT%H%M%SZ)"
started=$(date -u +%s)

: "${FAULTKEEP_ACCEPTANCE_SERVICE_IDS:?provisioned service identities are required}"
: "${FAULTKEEP_ACCEPTANCE_ROLLOUT_SERVICE:?provisioned rollout service identity is required}"
: "${FAULTKEEP_ACCEPTANCE_TARGET_REVISION:?provisioned target revision is required}"
: "${FAULTKEEP_ACCEPTANCE_ROLLBACK_REVISION:?provisioned rollback revision is required}"
: "${FAULTKEEP_ACCEPTANCE_FROM_SECRET:?provisioned source secret identity is required}"
: "${FAULTKEEP_ACCEPTANCE_TO_SECRET:?provisioned target secret identity is required}"
: "${FAULTKEEP_ACCEPTANCE_CURRENT_VERSION:?current platform version is required}"
: "${FAULTKEEP_ACCEPTANCE_TARGET_VERSION:?target platform version is required}"
: "${FAULTKEEP_ACCEPTANCE_STORE_TARGET:?provisioned store target identity is required}"
: "${FAULTKEEP_ACCEPTANCE_PROJECT_ID:?provisioned function project identity is required}"
: "${FAULTKEEP_ACCEPTANCE_FUNCTION_ID:?provisioned function identity is required}"
: "${FAULTKEEP_ACCEPTANCE_FUNCTION_SERVICE:?provisioned function backing service identity is required}"

validate_identity() {
  local value=$1
  [[ ${value} =~ ^[A-Za-z0-9._-]{1,128}$ ]] || {
    echo "invalid acceptance identity" >&2
    exit 2
  }
}

validate_identity_list() {
  local list=$1 item
  IFS=',' read -r -a items <<<"${list}"
  test "${#items[@]}" -gt 0 || { echo "empty acceptance identity list" >&2; exit 2; }
  for item in "${items[@]}"; do validate_identity "${item}"; done
}

validate_identity_list "${FAULTKEEP_ACCEPTANCE_SERVICE_IDS}"
for identity in \
  "${FAULTKEEP_ACCEPTANCE_ROLLOUT_SERVICE}" \
  "${FAULTKEEP_ACCEPTANCE_TARGET_REVISION}" \
  "${FAULTKEEP_ACCEPTANCE_ROLLBACK_REVISION}" \
  "${FAULTKEEP_ACCEPTANCE_FROM_SECRET}" \
  "${FAULTKEEP_ACCEPTANCE_TO_SECRET}" \
  "${FAULTKEEP_ACCEPTANCE_CURRENT_VERSION}" \
  "${FAULTKEEP_ACCEPTANCE_TARGET_VERSION}" \
  "${FAULTKEEP_ACCEPTANCE_STORE_TARGET}" \
  "${FAULTKEEP_ACCEPTANCE_PROJECT_ID}" \
  "${FAULTKEEP_ACCEPTANCE_FUNCTION_ID}" \
  "${FAULTKEEP_ACCEPTANCE_FUNCTION_SERVICE}"; do
  validate_identity "${identity}"
done

vm() {
  local node=$1
  shift
  (cd "${lab_root}" && vagrant ssh --no-tty "${node}" -c "$*")
}

observe() {
  local node=$1
  local case_id=$2
  local probe_command=$3
  local source=${4:-${node}}
  local temporary="${evidence_root}/${case_id}.tmp"
  local final="${evidence_root}/${case_id}.json"
  local probe_result="${evidence_root}/${case_id}.probe.json"
  local probe_output="${evidence_root}/${case_id}.probe.out"
  local begin_ns end_ns elapsed_ms passed digest output_bytes
  begin_ns=$(ruby -e 'puts Process.clock_gettime(Process::CLOCK_MONOTONIC, :nanosecond)')
  if vm "${node}" "${probe_command}" >"${probe_output}" 2>&1; then passed=true; else passed=false; fi
  end_ns=$(ruby -e 'puts Process.clock_gettime(Process::CLOCK_MONOTONIC, :nanosecond)')
  elapsed_ms=$(((end_ns - begin_ns) / 1000000))
  output_bytes=$(wc -c <"${probe_output}")
  test "${output_bytes}" -le 65536 || { echo "probe output exceeded bound for ${case_id}" >&2; exit 2; }
  digest=$(openssl dgst -sha256 -r "${probe_output}" | awk '{print $1}')
  CASE_ID="${case_id}" PASSED="${passed}" ELAPSED="${elapsed_ms}" DIGEST="${digest}" ruby -rjson -e '
    criterion = ENV.fetch("CASE_ID")
    elapsed = Integer(ENV.fetch("ELAPSED"))
    puts JSON.generate({schema_version: 1, passed: ENV.fetch("PASSED") == "true",
      elapsed_millis: elapsed, rpo_millis: criterion == "criterion-11" ? elapsed : nil,
      rto_millis: criterion == "criterion-11" ? elapsed : nil,
      endpoint_withdrawal_millis: criterion == "criterion-05" ? elapsed : nil,
      artifact_digest: ENV.fetch("DIGEST")})
  ' >"${probe_result}"
  vm "${source}" "sudo /opt/faultkeep/bin/faultkeep-lab-evidence observe --case '${case_id}' --run-id '${run_id}' --source '${source}' --key-id '${source}-key' --key /var/lib/faultkeep/evidence.key --probe-result /dev/stdin" <"${probe_result}" >"${temporary}"
  test -s "${temporary}" || { echo "evidence collector returned no data for ${case_id}" >&2; exit 2; }
  mv "${temporary}" "${final}"
  rm -f "${probe_result}" "${probe_output}"
}

observe_local() {
  local node=$1
  local case_id=$2
  shift 2
  local temporary="${evidence_root}/${case_id}.tmp"
  local final="${evidence_root}/${case_id}.json"
  local probe_result="${evidence_root}/${case_id}.probe.json"
  local probe_output="${evidence_root}/${case_id}.probe.out"
  local begin_ns end_ns elapsed_ms passed digest output_bytes
  begin_ns=$(ruby -e 'puts Process.clock_gettime(Process::CLOCK_MONOTONIC, :nanosecond)')
  if "$@" >"${probe_output}" 2>&1; then passed=true; else passed=false; fi
  end_ns=$(ruby -e 'puts Process.clock_gettime(Process::CLOCK_MONOTONIC, :nanosecond)')
  elapsed_ms=$(((end_ns - begin_ns) / 1000000))
  output_bytes=$(wc -c <"${probe_output}")
  test "${output_bytes}" -le 65536 || { echo "probe output exceeded bound for ${case_id}" >&2; exit 2; }
  digest=$(openssl dgst -sha256 -r "${probe_output}" | awk '{print $1}')
  CASE_ID="${case_id}" PASSED="${passed}" ELAPSED="${elapsed_ms}" DIGEST="${digest}" ruby -rjson -e '
    criterion = ENV.fetch("CASE_ID")
    elapsed = Integer(ENV.fetch("ELAPSED"))
    puts JSON.generate({schema_version: 1, passed: ENV.fetch("PASSED") == "true",
      elapsed_millis: elapsed, rpo_millis: criterion == "criterion-11" ? elapsed : nil,
      rto_millis: criterion == "criterion-11" ? elapsed : nil,
      endpoint_withdrawal_millis: criterion == "criterion-05" ? elapsed : nil,
      artifact_digest: ENV.fetch("DIGEST")})
  ' >"${probe_result}"
  vm "${node}" "sudo /opt/faultkeep/bin/faultkeep-lab-evidence observe --case '${case_id}' --run-id '${run_id}' --source '${node}' --key-id '${node}-key' --key /var/lib/faultkeep/evidence.key --probe-result /dev/stdin" <"${probe_result}" >"${temporary}"
  test -s "${temporary}" || { echo "evidence collector returned no data for ${case_id}" >&2; exit 2; }
  mv "${temporary}" "${final}"
  rm -f "${probe_result}" "${probe_output}"
}

active_probe='for attempt in $(seq 1 60); do systemctl is-active --quiet "$1" && exit 0; sleep 1; done; exit 1'
ctl='/opt/faultkeep/bin/faultkeepctl --endpoint https://192.168.56.10:7443 --tls-ca /etc/faultkeep/ca.pem --tls-cert /etc/faultkeep/node.pem --tls-key /etc/faultkeep/node.key --deadline-ms 300000'

for node in load-balancer database-1 database-2 controller-1 controller-2 controller-3 worker-1 worker-2 worker-3 object-provider secret-provider router observability; do
  vm "${node}" "test -x /opt/faultkeep/bin/faultkeep-lab-evidence"
done
for worker in worker-1 worker-2 worker-3; do
  vm "${worker}" "systemctl is-active --quiet faultkeep-syncer.service"
done
vm observability "systemctl is-active --quiet faultkeep-observability-sink.service"

vm controller-1 "sudo ${ctl} acceptance --name bootstrap --parameter controller-members=controller-1,controller-2,controller-3 --parameter node-members=worker-1,worker-2,worker-3 --parameter service-ids=${FAULTKEEP_ACCEPTANCE_SERVICE_IDS} --parameter store-target=${FAULTKEEP_ACCEPTANCE_STORE_TARGET}"
vm router "systemctl is-active --quiet faultkeep-gateway.service"
observe load-balancer criterion-01 "timeout 5 bash -c '</dev/tcp/192.168.56.10/7443'"
observe controller-2 criterion-02 "systemctl is-active --quiet faultkeep-controller.service"
observe router criterion-03 "systemctl is-active --quiet faultkeep-router.service"

vm worker-1 "sudo systemctl kill -s SIGKILL sample-http.service"
observe worker-1 criterion-04 "bash -c '${active_probe}' _ sample-http.service"

(cd "${lab_root}" && vagrant halt -f worker-1)
observe worker-2 criterion-05 "systemctl is-active --quiet sample-background.service"
(cd "${lab_root}" && vagrant up worker-1)

vm controller-1 "sudo ${ctl} acceptance --name rollout --parameter service=${FAULTKEEP_ACCEPTANCE_ROLLOUT_SERVICE} --parameter target-revision=${FAULTKEEP_ACCEPTANCE_TARGET_REVISION} --parameter rollback-revision=${FAULTKEEP_ACCEPTANCE_ROLLBACK_REVISION} --parameter inject-readiness-failure=true --parameter expect-rollback=true"
observe controller-1 criterion-06 "systemctl is-active --quiet faultkeep-controller.service"
vm controller-2 "sudo ${ctl} acceptance --name drain --parameter node=worker-3 --parameter respect-disruption-budget=true"
observe worker-3 criterion-07 "systemctl is-active --quiet sample-plugin.service"
observe object-provider criterion-08 "systemctl is-active --quiet faultkeep-object-provider.service"
vm controller-2 "sudo ${ctl} acceptance --name rotate-secret --parameter service-ids=${FAULTKEEP_ACCEPTANCE_SERVICE_IDS} --parameter from-secret=${FAULTKEEP_ACCEPTANCE_FROM_SECRET} --parameter to-secret=${FAULTKEEP_ACCEPTANCE_TO_SECRET} --parameter replicas=3 --parameter redact=true"
observe secret-provider criterion-09 "systemctl is-active --quiet faultkeep-secret-provider.service"

vm controller-1 "sudo systemctl kill -s SIGKILL faultkeep-controller.service"
observe controller-2 criterion-10 "bash -c '${active_probe}' _ faultkeep-controller.service"
vm database-1 "sudo -u postgres rm -f /var/lib/postgresql/control.backup"
vm database-1 "sudo -u postgres /opt/faultkeep/bin/faultkeep-lab-evidence database-backup --output /var/lib/postgresql/control.backup"
vm database-1 "sudo -u postgres /opt/faultkeep/bin/faultkeep-lab-evidence database-restore --input /var/lib/postgresql/control.backup"
observe database-1 criterion-11 "sudo -u postgres test -s /var/lib/postgresql/control.backup" database-2
vm controller-2 "sudo ${ctl} acceptance --name platform-upgrade-rollback --parameter current-version=${FAULTKEEP_ACCEPTANCE_CURRENT_VERSION} --parameter target-version=${FAULTKEEP_ACCEPTANCE_TARGET_VERSION} --parameter ordered-nodes=worker-1,worker-2,worker-3"
observe controller-2 criterion-12 "systemctl is-active --quiet faultkeep-controller.service"

observe_local router criterion-13 "${lab_root}/scripts/function_sync_acceptance_probe.sh" \
  "${FAULTKEEP_ACCEPTANCE_PROJECT_ID}" "${FAULTKEEP_ACCEPTANCE_FUNCTION_ID}" \
  "${FAULTKEEP_ACCEPTANCE_FUNCTION_SERVICE}" "${run_id}"
observe router criterion-14 "sudo /usr/local/libexec/faultkeep-function-acceptance-probe async '${FAULTKEEP_ACCEPTANCE_FUNCTION_ID}' '${run_id}'"

observe worker-1 criterion-15 "sudo /opt/faultkeep/bin/faultkeep-kernel-conformance"

vm database-1 "sudo systemctl stop postgresql"
vm database-2 "sudo pg_ctlcluster 15 main promote"
observe database-1 failure-db-primary "sudo timeout --signal=KILL 180s /usr/local/libexec/faultkeep-database-failover-probe '${run_id}' '${FAULTKEEP_ACCEPTANCE_SERVICE_IDS}' '${FAULTKEEP_ACCEPTANCE_STORE_TARGET}'"

vm controller-3 "sudo /opt/faultkeep/bin/faultkeep-lab-evidence inject-network-partition --peer 192.168.56.21 --duration 20"
observe controller-3 failure-network-partition "systemctl is-active --quiet faultkeep-controller.service"

vm object-provider "sudo systemctl stop faultkeep-object-provider.service"
observe object-provider failure-object-provider "! systemctl is-active --quiet faultkeep-object-provider.service"
vm object-provider "sudo systemctl start faultkeep-object-provider.service"
vm secret-provider "sudo systemctl stop faultkeep-secret-provider.service"
observe secret-provider failure-secret-provider "! systemctl is-active --quiet faultkeep-secret-provider.service"
vm secret-provider "sudo systemctl start faultkeep-secret-provider.service"

vm router "sudo systemctl kill -s SIGKILL faultkeep-router.service"
observe router failure-router-restart "bash -c '${active_probe}' _ faultkeep-router.service"

for controller in controller-1 controller-2 controller-3; do
  vm "${controller}" "sudo systemctl stop faultkeep-controller.service"
done
observe load-balancer failure-control-outage "! sudo timeout --signal=KILL 5s ${ctl} ready"
for controller in controller-1 controller-2 controller-3; do
  vm "${controller}" "sudo systemctl start faultkeep-controller.service"
done

vm controller-1 "sudo ${ctl} acceptance --name controller-upgrade-one-at-a-time --parameter current-version=${FAULTKEEP_ACCEPTANCE_CURRENT_VERSION} --parameter target-version=${FAULTKEEP_ACCEPTANCE_TARGET_VERSION} --parameter ordered-controllers=controller-1,controller-2,controller-3"
observe controller-1 failure-controller-upgrade "systemctl is-active --quiet faultkeep-controller.service"
observe worker-1 failure-stale-assignment "sudo /opt/faultkeep/bin/faultkeep-lab-evidence inject-expired-assignment"

finished=$(date -u +%s)
(
  cd "${repo_root}"
  cargo run --locked --quiet --package faultkeep-lab --bin faultkeep-lab-evidence -- \
    merge --run-id "${run_id}" --started "${started}" --finished "${finished}" \
    --topology "${lab_root}/topology.json" --inputs "${evidence_root}" \
    --trust "${trust_file}" --output "${state_root}/evidence.json"
)
test -s "${state_root}/evidence.json" || { echo "evidence merge produced no bundle" >&2; exit 2; }

(cd "${repo_root}" && cargo run --quiet --package faultkeep-acceptance --bin faultkeep-acceptance -- \
  --lab-evidence "${state_root}/evidence.json" --trust "${trust_file}" --require-full --json)
