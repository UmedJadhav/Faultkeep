#!/bin/sh
set -eu

preserve=${1:-data}
systemctl disable --now faultkeep-gateway faultkeep-router faultkeep-agent faultkeep-syncer faultkeep-controller faultkeep-backup.timer || true
if test "$preserve" = purge; then
    test -d /var/lib/faultkeep || { echo "state directory is already absent"; exit 0; }
    find /var/lib/faultkeep -xdev -depth -delete
fi
