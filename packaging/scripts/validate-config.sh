#!/bin/sh
set -eu

config_root=${1:-packaging/config}
release_root=${2:-packaging/sample-release}
command -v faultkeepctl >/dev/null 2>&1 || { echo "faultkeepctl is required" >&2; exit 2; }

for config in controller agent syncer router gateway backup operator-connection migrate-connection; do
    faultkeepctl check --config "$config_root/$config.toml"
done
faultkeepctl check --manifest "$config_root/plugin-manifest.toml" --root "$release_root"
