#!/usr/bin/env bash
set -euo pipefail

archive=/tmp/faultkeep-bundle.tar
signature=/tmp/faultkeep-bundle.sig
public_key=/tmp/faultkeep-bundle.pub
inventory=/tmp/faultkeep-binaries.list
artifact_public_key=/tmp/faultkeep-artifact-signing.pub
for input in "${archive}" "${signature}" "${public_key}" "${inventory}" "${artifact_public_key}"; do
  test -f "${input}" || { echo "missing binary provision input: ${input}" >&2; exit 2; }
done

openssl dgst -sha256 -verify "${public_key}" -signature "${signature}" "${archive}" >/dev/null
openssl pkey -pubin -in "${artifact_public_key}" -noout >/dev/null
test "$(uname -s)" = Linux || { echo "binary provision requires Linux" >&2; exit 2; }
case "$(uname -m)" in
  x86_64)
    file_arch=x86-64
    elf_machine='3e 00'
    ;;
  aarch64|arm64)
    file_arch='ARM aarch64'
    elf_machine='b7 00'
    ;;
  *)
    echo "binary provision does not support guest architecture: $(uname -m)" >&2
    exit 2
    ;;
esac
test -s "${inventory}" || { echo "binary inventory is empty" >&2; exit 2; }
mapfile -t required <"${inventory}"
test "${#required[@]}" -gt 0 || { echo "binary inventory is empty" >&2; exit 2; }

archive_entries=$(tar -tf "${archive}")
for entry in ${archive_entries}; do
  case "${entry}" in
    bin|bin/) ;;
    bin/[a-z0-9-]*) ;;
    *) echo "unsafe or unexpected bundle path: ${entry}" >&2; exit 2 ;;
  esac
done
for binary in "${required[@]}"; do
  [[ "${binary}" =~ ^[a-z0-9][a-z0-9-]{0,127}$ ]] || { echo "invalid binary inventory entry" >&2; exit 2; }
  grep -Fxq "bin/${binary}" <<<"${archive_entries}" || {
    echo "signed bundle missing bin/${binary}" >&2
    exit 2
  }
done

staging=$(mktemp -d /tmp/faultkeep-binaries.XXXXXX)
trap 'rm -rf "${staging}"' EXIT
install -d -m 0755 "${staging}/bin"
members=()
for binary in "${required[@]}"; do members+=("bin/${binary}"); done
tar --extract --file "${archive}" --directory "${staging}" \
  --no-same-owner --no-same-permissions -- "${members[@]}"

for binary in "${required[@]}"; do
  candidate="${staging}/bin/${binary}"
  test -f "${candidate}" && test ! -L "${candidate}" || {
    echo "bundle member is not a regular binary: ${binary}" >&2
    exit 2
  }
  description=$(file -b "${candidate}")
  [[ "${description}" == *"ELF 64-bit LSB"*"${file_arch}"* ]] || {
    echo "bundle member does not match guest architecture: ${binary} (${description})" >&2
    exit 2
  }
  machine=$(od -An -tx1 -j18 -N2 "${candidate}" | xargs)
  test "${machine}" = "${elf_machine}" || {
    echo "bundle member has the wrong ELF machine: ${binary} (${machine})" >&2
    exit 2
  }
done

mapfile -t restart_services < <(
  {
    systemctl list-units --type=service --state=active 'faultkeep-*' 'sample-*' \
      --no-legend --plain | awk '{print $1}'
    systemctl list-unit-files --type=service --state=enabled 'faultkeep-*' 'sample-*' \
      --no-legend --plain | awk '{print $1}'
  } | sort -u
)
for binary in "${required[@]}"; do
  if test "${binary}" = faultkeep-launcher; then
    destination=/usr/libexec/faultkeep-launcher
  else
    destination="/opt/faultkeep/bin/${binary}"
  fi
  install -d -o root -g root -m 0755 "$(dirname "${destination}")"
  temporary="${destination}.new"
  install -o root -g root -m 0755 "${staging}/bin/${binary}" "${temporary}"
  mv -f "${temporary}" "${destination}"
done
install -d -o root -g faultkeep -m 0750 /etc/faultkeep/artifact-trust
install -o root -g faultkeep -m 0440 "${artifact_public_key}" \
  /etc/faultkeep/artifact-trust/platform-artifacts-v1.pub
systemctl reset-failed 'faultkeep-*' 'sample-*' || true
for service in "${restart_services[@]}"; do
  systemctl restart "${service}"
  systemctl is-active --quiet "${service}"
done

rm -f "${archive}" "${signature}" "${public_key}" "${inventory}" "${artifact_public_key}"
