#!/bin/sh
# Dev43 review 5: run tools/dev/claimed_paths_check.py under a REAL systemd as PID 1 in a throwaway Ubuntu 24.04
# container (used where no KVM is available). Needs root, debootstrap and systemd-nspawn; the container is created
# from the Ubuntu archive and can be deleted afterwards. The host's root block device is bound in read-only so
# the job runner can set its write-rate limit (it refuses to start jobs without one).
# Usage: claimed-paths-nspawn.sh MACHINE_DIR BLOCK_DEVICE   e.g. /var/lib/machines/noble /dev/vda
set -eu
root=$1; disk=$2
src=$(cd "$(dirname "$0")/../.." && pwd)
if [ ! -x "$root/usr/bin/python3" ]; then
    debootstrap --variant=minbase --include=systemd,systemd-sysv,dbus,python3,python3-cryptography,acl \
        noble "$root" http://archive.ubuntu.com/ubuntu
fi
rm -rf "$root/root/src" && mkdir -p "$root/root/src" && cp -r "$src/src/stynpilot" "$root/root/src/"
cp "$src/tools/dev/claimed_paths_check.py" "$root/root/claimed_paths_check.py"
cat > "$root/etc/systemd/system/claimed-check.service" <<'UNIT'
[Unit]
After=multi-user.target
[Service]
Type=oneshot
ExecStart=/bin/sh -c '/usr/bin/python3 -I /root/claimed_paths_check.py /root/src > /root/claimed.out 2>&1; echo exit=$? >> /root/claimed.out; systemctl poweroff'
[Install]
WantedBy=multi-user.target
UNIT
ln -sf /etc/systemd/system/claimed-check.service "$root/etc/systemd/system/multi-user.target.wants/claimed-check.service"
rm -f "$root/root/claimed.out"
systemd-nspawn -D "$root" --register=no --keep-unit -q -b --bind="$disk" >/dev/null 2>&1 || true
cat "$root/root/claimed.out"
grep -qx STYNPILOT_CLAIMED_PATHS_OK "$root/root/claimed.out"
