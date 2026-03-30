#!/usr/bin/env bash
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
bundle=${FAULTKEEP_BUNDLE:?FAULTKEEP_BUNDLE is required}
signature=${FAULTKEEP_BUNDLE_SIGNATURE:?FAULTKEEP_BUNDLE_SIGNATURE is required}
public_key=${FAULTKEEP_BUNDLE_PUBLIC_KEY:?FAULTKEEP_BUNDLE_PUBLIC_KEY is required}
command -v ssh >/dev/null 2>&1 || { echo "ssh is required" >&2; exit 2; }
command -v scp >/dev/null 2>&1 || { echo "scp is required" >&2; exit 2; }
for input in "${bundle}" "${signature}" "${public_key}"; do
  test -f "${input}" || { echo "signed bundle input is absent: ${input}" >&2; exit 2; }
done
openssl dgst -sha256 -verify "${public_key}" -signature "${signature}" "${bundle}" >/dev/null
ruby "${root}/scripts/validate_inventory.rb"

cd "${root}"
export FAULTKEEP_LAB_BINARY_ONLY=1
ssh_config=$(mktemp /tmp/faultkeep-lab-ssh.XXXXXX)
trap 'rm -f "${ssh_config}"' EXIT
vagrant ssh-config >"${ssh_config}"
ssh_options=(-F "${ssh_config}" -o BatchMode=yes -o ConnectTimeout=60)

while IFS=$'\t' read -r node address; do
  ssh "${ssh_options[@]}" "${node}" sudo bash -s -- "${address}" \
    <"${root}/provision/private-network.sh"
  scp "${ssh_options[@]}" \
    "${bundle}" "${node}:/tmp/faultkeep-bundle.tar"
  scp "${ssh_options[@]}" \
    "${signature}" "${node}:/tmp/faultkeep-bundle.sig"
  scp "${ssh_options[@]}" \
    "${public_key}" "${node}:/tmp/faultkeep-bundle.pub"
  scp "${ssh_options[@]}" \
    "${root}/binaries.list" "${node}:/tmp/faultkeep-binaries.list"
  scp "${ssh_options[@]}" \
    "${root}/.state/artifact-signing.pub" \
    "${node}:/tmp/faultkeep-artifact-signing.pub"
  ssh "${ssh_options[@]}" "${node}" sudo bash -s \
    <"${root}/provision/binaries.sh"
  echo "reprovisioned ${node}"
done < <(
  ruby -rjson -e \
    'JSON.parse(File.read(ARGV.fetch(0))).fetch("nodes").each { |node| puts "#{node.fetch("name")}\t#{node.fetch("ip")}" }' \
    "${root}/topology.json"
)
