#!/bin/sh
set -eu

staging=${1:?staging root is required}
test "$staging" != / || { echo "refusing root staging path" >&2; exit 2; }

install -d -m 0755 "$staging/usr/bin" "$staging/usr/libexec" "$staging/usr/lib/sysusers.d" "$staging/usr/lib/tmpfiles.d" "$staging/usr/lib/systemd/system" "$staging/usr/share/faultkeep"
install -d -m 0750 "$staging/etc/faultkeep"
install -m 0755 dist/faultkeep-launcher "$staging/usr/libexec/faultkeep-launcher"
install -m 0755 packaging/scripts/faultkeep-backup "$staging/usr/libexec/faultkeep-backup"
install -m 0755 packaging/scripts/faultkeep-verify-backup "$staging/usr/libexec/faultkeep-verify-backup"
install -m 0755 packaging/scripts/restore.sh "$staging/usr/libexec/faultkeep-restore"
install -m 0755 packaging/scripts/faultkeep-verify-release "$staging/usr/libexec/faultkeep-verify-release"
install -m 0755 packaging/scripts/upgrade.sh "$staging/usr/libexec/faultkeep-upgrade"
install -m 0755 packaging/scripts/rollback.sh "$staging/usr/libexec/faultkeep-rollback"
install -m 0644 packaging/runtime-binaries.list "$staging/usr/share/faultkeep/runtime-binaries.list"

release_root="$staging/usr/lib/faultkeep"
package_staging="$release_root/releases/.package"
install -d -m 0755 "$package_staging/bin"
while IFS= read -r binary; do
    install -m 0555 "dist/$binary" "$package_staging/bin/$binary"
done < packaging/runtime-binaries.list
(
    cd "$package_staging/bin"
    sha256sum $(sed -n '/^[a-z0-9][a-z0-9-]*$/p' "$staging/usr/share/faultkeep/runtime-binaries.list") > ../files.sha256
)
package_digest=$(sha256sum "$package_staging/files.sha256")
release_id=${package_digest%% *}
case "$release_id" in *[!0-9A-Fa-f]*|'') echo "package release identity is invalid" >&2; exit 1 ;; esac
test "${#release_id}" -eq 64 || { echo "package release identity is invalid" >&2; exit 1; }
{
    printf 'format_version=1\n'
    printf 'release_id=%s\n' "$release_id"
    printf 'authentication=package-manager\n'
    printf 'manifest_sha256=%s\n' "$release_id"
    printf 'provenance_sha256=%064d\n' 0
} > "$package_staging/release.receipt"
chmod 0444 "$package_staging/files.sha256" "$package_staging/release.receipt"
chmod 0555 "$package_staging/bin" "$package_staging"
mv "$package_staging" "$release_root/releases/$release_id"
ln -s "releases/$release_id" "$release_root/current"
while IFS= read -r binary; do
    ln -s "../lib/faultkeep/current/bin/$binary" "$staging/usr/bin/$binary"
done < packaging/runtime-binaries.list
install -m 0644 packaging/sysusers/faultkeep.conf "$staging/usr/lib/sysusers.d/faultkeep.conf"
install -m 0644 packaging/tmpfiles/faultkeep.conf "$staging/usr/lib/tmpfiles.d/faultkeep.conf"
install -m 0644 packaging/systemd/*.service packaging/systemd/*.timer "$staging/usr/lib/systemd/system/"
install -m 0644 packaging/config/*.toml "$staging/etc/faultkeep/"
