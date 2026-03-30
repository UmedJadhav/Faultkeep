#!/usr/bin/env bash
set -euo pipefail

address=${1:?private address is required}
[[ "${address}" =~ ^192\.168\.56\.([1-9]|[1-9][0-9]|1[0-9][0-9]|2[0-4][0-9]|25[0-4])$ ]] || {
  echo "private address is outside the Faultkeep lab subnet" >&2
  exit 2
}

interface=eth0
test -d "/sys/class/net/${interface}" || {
  echo "Faultkeep lab private interface is absent" >&2
  exit 2
}

if ! ip -4 -o address show dev "${interface}" | awk '{print $4}' | grep -Fxq "${address}/24"; then
  ip address add "${address}/24" dev "${interface}"
fi
ip link set "${interface}" up
ip route replace 192.168.56.0/24 dev "${interface}" src "${address}"
