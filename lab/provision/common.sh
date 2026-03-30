#!/usr/bin/env bash
set -euo pipefail

source_id=${1:?source identity is required}
for input in /tmp/faultkeep-bundle.tar /tmp/faultkeep-bundle.sig /tmp/faultkeep-bundle.pub /tmp/faultkeep-binaries.list /tmp/faultkeep-artifact-signing.pub /tmp/faultkeep-database-failover-probe /tmp/faultkeep-evidence.key /tmp/faultkeep-database.password /tmp/faultkeep-replication.password /tmp/faultkeep-secret-authorizations.json /tmp/faultkeep-gateway-callers.json /tmp/faultkeep-operator-authorizations.json /tmp/faultkeep-control-authorizations.json /tmp/faultkeep-edge-authorizations.json /tmp/faultkeep-ca.pem /tmp/faultkeep-node.pem /tmp/faultkeep-node.key /tmp/faultkeep-gateway-spki.sha256; do
  test -f "${input}" || { echo "missing provision input: ${input}" >&2; exit 2; }
done
openssl dgst -sha256 -verify /tmp/faultkeep-bundle.pub \
  -signature /tmp/faultkeep-bundle.sig /tmp/faultkeep-bundle.tar >/dev/null
openssl pkey -pubin -in /tmp/faultkeep-artifact-signing.pub -noout >/dev/null
while IFS= read -r entry; do
  case "${entry}" in
    /*|../*|*/../*|*/..) echo "unsafe bundle path: ${entry}" >&2; exit 2 ;;
  esac
done < <(tar -tf /tmp/faultkeep-bundle.tar)

inventory=/tmp/faultkeep-binaries.list
test -s "${inventory}" || { echo "lab binary inventory is absent" >&2; exit 2; }
mapfile -t required <"${inventory}"
test "${#required[@]}" -gt 0 || { echo "lab binary inventory is empty" >&2; exit 2; }
archive_entries=$(tar -tf /tmp/faultkeep-bundle.tar)
for binary in "${required[@]}"; do
  [[ "${binary}" =~ ^[a-z0-9][a-z0-9-]{0,127}$ ]] || { echo "invalid binary inventory entry" >&2; exit 2; }
  grep -Fxq "bin/${binary}" <<<"${archive_entries}" || {
    echo "signed bundle missing bin/${binary}" >&2
    exit 2
  }
done

getent group faultkeep >/dev/null || groupadd --system faultkeep
id faultkeep >/dev/null 2>&1 || useradd --system --gid faultkeep --home-dir /var/lib/faultkeep --shell /usr/sbin/nologin faultkeep
id faultkeep-sync >/dev/null 2>&1 || useradd --system --gid faultkeep --home-dir /var/lib/faultkeep/artifacts --shell /usr/sbin/nologin faultkeep-sync
install -d -o root -g root -m 0755 /opt/faultkeep/bin /usr/libexec /usr/local/libexec
install -d -o faultkeep -g faultkeep -m 0750 /etc/faultkeep /var/log/faultkeep
install -d -o root -g faultkeep -m 0550 /var/lib/faultkeep
install -d -o faultkeep-sync -g faultkeep -m 0750 \
  /var/lib/faultkeep/artifacts /var/lib/faultkeep/plugins
chown -R faultkeep-sync:faultkeep /var/lib/faultkeep/artifacts /var/lib/faultkeep/plugins
install -d -o root -g faultkeep -m 0750 \
  /var/lib/faultkeep/agent /var/lib/faultkeep/agent-progress /var/lib/faultkeep/controller \
  /var/lib/faultkeep/handoff /var/lib/faultkeep/runtime
install -o root -g root -m 0755 /tmp/faultkeep-database-failover-probe /usr/local/libexec/faultkeep-database-failover-probe
staging=$(mktemp -d /tmp/faultkeep-bundle.XXXXXX)
trap 'rm -rf "${staging}"' EXIT
install -d -m 0755 "${staging}/bin"
members=()
for binary in "${required[@]}"; do members+=("bin/${binary}"); done
tar --extract --file /tmp/faultkeep-bundle.tar --directory "${staging}" \
  --no-same-owner --no-same-permissions -- "${members[@]}"
for binary in "${required[@]}"; do
  test -f "${staging}/bin/${binary}" && test ! -L "${staging}/bin/${binary}" || {
    echo "bundle member is not a regular binary: ${binary}" >&2
    exit 2
  }
  if test "${binary}" = faultkeep-launcher; then
    install -o root -g root -m 0755 "${staging}/bin/faultkeep-launcher" /usr/libexec/faultkeep-launcher
  else
    install -o root -g root -m 0755 "${staging}/bin/${binary}" "/opt/faultkeep/bin/${binary}"
  fi
done
install -o root -g root -m 0400 /tmp/faultkeep-evidence.key /var/lib/faultkeep/evidence.key
install -o faultkeep -g faultkeep -m 0400 /tmp/faultkeep-database.password /etc/faultkeep/database.password
install -o root -g root -m 0400 /tmp/faultkeep-replication.password /etc/faultkeep/replication.password
install -o faultkeep -g faultkeep -m 0400 /tmp/faultkeep-secret-authorizations.json /etc/faultkeep/secret-authorizations.json
install -o faultkeep -g faultkeep -m 0400 /tmp/faultkeep-gateway-callers.json /etc/faultkeep/gateway-callers.json
install -o faultkeep -g faultkeep -m 0400 /tmp/faultkeep-operator-authorizations.json /etc/faultkeep/operator-authorizations.json
install -o faultkeep -g faultkeep -m 0400 /tmp/faultkeep-control-authorizations.json /etc/faultkeep/control-authorizations.json
install -o faultkeep -g faultkeep -m 0400 /tmp/faultkeep-edge-authorizations.json /etc/faultkeep/edge-authorizations.json
install -o root -g root -m 0444 /tmp/faultkeep-ca.pem /etc/faultkeep/ca.pem
install -o root -g faultkeep -m 0440 /tmp/faultkeep-node.pem /etc/faultkeep/node.pem
install -o root -g faultkeep -m 0440 /tmp/faultkeep-node.key /etc/faultkeep/node.key
gateway_spki=$(tr -d '\n' </tmp/faultkeep-gateway-spki.sha256)
[[ "${gateway_spki}" =~ ^[0-9a-f]{64}$ ]] || { echo "invalid gateway SPKI trust" >&2; exit 2; }
install -o root -g faultkeep -m 0440 /tmp/faultkeep-gateway-spki.sha256 /etc/faultkeep/gateway-spki.sha256
install -d -o root -g faultkeep -m 0750 /etc/faultkeep/artifact-trust
install -o root -g faultkeep -m 0440 /tmp/faultkeep-artifact-signing.pub \
  /etc/faultkeep/artifact-trust/platform-artifacts-v1.pub
printf '%s\n' "${source_id}" | \
  install -o faultkeep -g faultkeep -m 0400 /dev/stdin /etc/faultkeep/source-id

test "$(uname -s)" = Linux || { echo "lab requires Linux" >&2; exit 2; }
test -d /run/systemd/system || { echo "lab requires systemd" >&2; exit 2; }
test -f /sys/fs/cgroup/cgroup.controllers || { echo "lab requires cgroup v2" >&2; exit 2; }
test -x /opt/faultkeep/bin/faultkeep-lab-evidence || {
  echo "signed evidence collector is absent" >&2
  exit 2
}

rm -f /tmp/faultkeep-bundle.tar /tmp/faultkeep-bundle.sig /tmp/faultkeep-bundle.pub /tmp/faultkeep-binaries.list /tmp/faultkeep-artifact-signing.pub /tmp/faultkeep-database-failover-probe /tmp/faultkeep-evidence.key /tmp/faultkeep-database.password /tmp/faultkeep-replication.password /tmp/faultkeep-secret-authorizations.json /tmp/faultkeep-gateway-callers.json /tmp/faultkeep-operator-authorizations.json /tmp/faultkeep-control-authorizations.json /tmp/faultkeep-edge-authorizations.json /tmp/faultkeep-ca.pem /tmp/faultkeep-node.pem /tmp/faultkeep-node.key /tmp/faultkeep-gateway-spki.sha256
