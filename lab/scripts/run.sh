#!/usr/bin/env bash
set -euo pipefail

lab_root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
command -v vagrant >/dev/null 2>&1 || { echo "vagrant is required for lab-run" >&2; exit 2; }
command -v openssl >/dev/null 2>&1 || { echo "openssl is required for bundle verification" >&2; exit 2; }
command -v tar >/dev/null 2>&1 || { echo "tar is required for bundle inspection" >&2; exit 2; }
: "${FAULTKEEP_BUNDLE:?FAULTKEEP_BUNDLE is required}"
: "${FAULTKEEP_BUNDLE_SIGNATURE:?FAULTKEEP_BUNDLE_SIGNATURE is required}"
: "${FAULTKEEP_BUNDLE_PUBLIC_KEY:?FAULTKEEP_BUNDLE_PUBLIC_KEY is required}"
for variable in \
  FAULTKEEP_ACCEPTANCE_SERVICE_IDS \
  FAULTKEEP_ACCEPTANCE_ROLLOUT_SERVICE \
  FAULTKEEP_ACCEPTANCE_TARGET_REVISION \
  FAULTKEEP_ACCEPTANCE_ROLLBACK_REVISION \
  FAULTKEEP_ACCEPTANCE_FROM_SECRET \
  FAULTKEEP_ACCEPTANCE_TO_SECRET \
  FAULTKEEP_ACCEPTANCE_CURRENT_VERSION \
  FAULTKEEP_ACCEPTANCE_TARGET_VERSION \
  FAULTKEEP_ACCEPTANCE_STORE_TARGET \
  FAULTKEEP_ACCEPTANCE_PROJECT_ID \
  FAULTKEEP_ACCEPTANCE_FUNCTION_ID \
  FAULTKEEP_ACCEPTANCE_FUNCTION_SERVICE; do
  test -n "${!variable:-}" || { echo "${variable} is required" >&2; exit 2; }
done
"${lab_root}/scripts/validate.sh"
ruby "${lab_root}/scripts/prepare_inputs.rb"
vagrant_arguments=(up --provision)
if [[ -n "${FAULTKEEP_VAGRANT_PROVIDER:-}" ]]; then
  vagrant_arguments+=(--provider "${FAULTKEEP_VAGRANT_PROVIDER}")
fi
(cd "${lab_root}" && vagrant "${vagrant_arguments[@]}")
"${lab_root}/scripts/collect_acceptance.sh"
