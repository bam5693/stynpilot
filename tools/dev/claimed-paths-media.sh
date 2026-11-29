#!/bin/sh
# Dev43 review 5: media for the disposable KVM guest that proves claimed-path confinement and coding-job exclusion
# with the candidate's own code under the guest's real systemd (tools/dev/claimed_paths_check.py).
# Usage: claimed-paths-media.sh /absolute/seed.iso /absolute/payload.iso [SOURCE_CHECKOUT]
# Then:   python3 tools/dev/guest.py --seed SEED --payload PAYLOAD --marker STYNPILOT_CLAIMED_PATHS_OK
set -eu
umask 077
test "$#" -ge 2
src=${3:-$(cd "$(dirname "$0")/../.." && pwd)}
stage=$(mktemp -d)
trap 'rm -rf -- "$stage"' EXIT
mkdir "$stage/seed" "$stage/payload"
tar -C "$src/src" -cf "$stage/payload/source.tar" stynpilot
cp "$src/tools/dev/claimed_paths_check.py" "$stage/payload/check.py"
(cd "$stage/payload" && sha256sum source.tar check.py > sha256sums)
git -C "$src" rev-parse HEAD > "$stage/payload/commit" 2>/dev/null || echo unknown > "$stage/payload/commit"
cat > "$stage/seed/meta-data" <<'YAML'
instance-id: stynpilot-claimed-paths
local-hostname: stynpilot-guest
YAML
cat > "$stage/seed/user-data" <<'YAML'
#cloud-config
bootcmd:
  - [systemctl, stop, --no-block, systemd-networkd-wait-online.service]
runcmd:
  - |
    set -eu
    trap 'systemctl poweroff --no-block' EXIT
    test "$(cat /sys/class/dmi/id/product_name)" = STYNPILOT-DISPOSABLE
    test "$(ls /sys/class/net)" = lo
    mkdir -p /mnt/stynpilot-lab /root/claimed
    mount -o ro,nosuid,nodev,noexec /dev/sr1 /mnt/stynpilot-lab
    cd /mnt/stynpilot-lab
    sha256sum --strict -c sha256sums >/dev/ttyS0
    echo "candidate $(cat commit)" >/dev/ttyS0
    tar -C /root/claimed -xf source.tar
    /usr/bin/python3 -I check.py /root/claimed >/dev/ttyS0 2>&1
YAML
genisoimage -quiet -output "$1" -volid cidata -joliet -rock "$stage/seed"
genisoimage -quiet -output "$2" -volid SPARTIFACT -joliet -rock "$stage/payload"
