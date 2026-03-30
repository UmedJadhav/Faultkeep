#!/usr/bin/env bash
set -euo pipefail

lab_root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
ruby -c "${lab_root}/Vagrantfile" >/dev/null
ruby -c "${lab_root}/scripts/prepare_inputs.rb" >/dev/null
ruby -c "${lab_root}/scripts/validate_plan.rb" >/dev/null
ruby -c "${lab_root}/scripts/validate_inventory.rb" >/dev/null
ruby "${lab_root}/scripts/validate_plan.rb"
ruby "${lab_root}/scripts/validate_inventory.rb"
while IFS= read -r script; do
  bash -n "${script}"
done < <(find "${lab_root}" -type f -name '*.sh' -print | sort)
if command -v vagrant >/dev/null 2>&1; then
  (cd "${lab_root}" && FAULTKEEP_LAB_VALIDATE_ONLY=1 vagrant validate --ignore-provider)
else
  echo "vagrant unavailable; syntax and topology validated without VM execution"
fi
