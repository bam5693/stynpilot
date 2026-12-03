"""Dev66 real-workload qualification in a disposable offline KVM guest.

The candidate's own ``tests/test_dev66_performance_real.py`` runs as root inside the guest, where PID 1 is a real systemd:
real job units with the production sandbox argv, CPU-heavy, light, cancelled and concurrent jobs, quiescence, systemd's
whole-lifetime accounting and the sampler's monitoring overhead. Nothing runs on the owner's desktop and the guest has
no network. Media are built like the Forgejo drill's: the digest-verified source archive plus the two verified Python
packages the tests import, installed only if the image lacks them. The check must report all five tests with no skip.
"""
from __future__ import annotations

import hashlib
import shutil
import subprocess

from .. import dev_lab_policy

PERFORMANCE_SCENARIO = "guest_job_performance"
# Both layers (RealUnits 6 + ProductionRunner 2). Unlike guest_release_rollback, whose guest only gets the package's
# own dependency closure (no setfacl; an upgrade may not add dependencies), this scenario carries the verified acl
# package and an owner account, so the production runner layer runs too. Needs the Dev66 scenario allowlist.
EXPECTED_TESTS = 8
PACKAGES = ("python3-cryptography", "python3-cffi-backend", "acl")
USER_DATA = """#cloud-config
bootcmd:
  - [systemctl, stop, --no-block, systemd-networkd-wait-online.service]
runcmd:
  - |
    set -u
    trap 'systemctl poweroff --no-block' EXIT
    test "$(cat /sys/class/dmi/id/product_name)" = STYNPILOT-DISPOSABLE || exit 1
    test "$(ls /sys/class/net)" = lo || exit 1
    systemctl mask --runtime --now serial-getty@ttyS0.service || exit 1
    mkdir -p /mnt/stynpilot-lab /srv/drill/candidate
    mount -o ro,nosuid,nodev,noexec /dev/sr1 /mnt/stynpilot-lab || exit 1
    cd /mnt/stynpilot-lab
    test "$(cat commit)" = {commit} || exit 1
    test "$(sed -n '1p' sha256sums)" = '{digest}  source.tar' || exit 1
    sha256sum --strict -c sha256sums >/dev/ttyS0 || exit 1
    echo "STYNPILOT_GUEST_CANDIDATE {commit} JOB_PERFORMANCE" >/dev/ttyS0
    python3 -c 'import cryptography' 2>/dev/null || /usr/bin/dpkg --install ./python3-*.deb >/dev/ttyS0 2>&1 || exit 1
    command -v setfacl >/dev/null || /usr/bin/dpkg --install ./acl.deb >/dev/ttyS0 2>&1 || exit 1
    useradd --create-home --uid 1500 --shell /bin/bash labowner || exit 1
    tar -C /srv/drill/candidate -xf source.tar || exit 1
    check_status=0
    env -i HOME=/root PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C.UTF-8 STYNPILOT_PERF_OWNER=labowner PYTHONPATH=/srv/drill/candidate/src:/srv/drill/candidate/tests python3 -m unittest -v test_dev66_performance_real >/root/stynpilot-guest-check.log 2>&1 || check_status=$?
    cat /root/stynpilot-guest-check.log >/dev/ttyS0 || exit 1
    grep -q '^Ran {expected} tests' /root/stynpilot-guest-check.log || check_status=1
    grep -q 'skipped' /root/stynpilot-guest-check.log && check_status=1
    test "$check_status" -eq 0 && echo "{marker}" >/dev/ttyS0
    exit "$check_status"
"""


def media(source, commit, digest, folder, *, iso_tool, run, fetch_archive, cache_dir):
    from .lab_guest import GuestError, _write_isos
    dev_lab_policy.scenario_request(commit, PERFORMANCE_SCENARIO)
    if type(digest) is not str or len(digest) != 64 or any(c not in "0123456789abcdef" for c in digest):
        raise GuestError("lab_source_digest_required")
    if hashlib.sha256(source).hexdigest() != digest:
        raise GuestError("lab_source_digest_mismatch")
    work = folder / "media"
    shutil.rmtree(work, ignore_errors=True)
    (work / "seed").mkdir(parents=True, mode=0o700)
    (work / "payload").mkdir(mode=0o700)
    sums = ["%s  source.tar" % digest]
    try:
        prereq = work / "downloads"
        prereq.mkdir(mode=0o700)
        options = {} if cache_dir is None else {"cache_dir": cache_dir}
        for name in PACKAGES:
            data = fetch_archive(name, prereq, max_bytes=8 << 20, **options)
            (work / "payload" / (name + ".deb")).write_bytes(data)
            sums.append("%s  %s.deb" % (hashlib.sha256(data).hexdigest(), name))
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError):
        raise GuestError("lab_guest_drill_prerequisites_unverified") from None
    newline = chr(10)
    (work / "payload" / "source.tar").write_bytes(source)
    (work / "payload" / "sha256sums").write_text(newline.join(sums) + newline)
    (work / "payload" / "commit").write_text(commit + newline)
    (work / "seed" / "meta-data").write_text(
        "instance-id: stynpilot-%s%slocal-hostname: stynpilot-guest%s" % (commit[:12], newline, newline))
    (work / "seed" / "user-data").write_text(USER_DATA.format(
        commit=commit, digest=digest, expected=EXPECTED_TESTS,
        marker=dev_lab_policy.SCENARIOS[PERFORMANCE_SCENARIO][2]))
    return _write_isos(work, folder, iso_tool, run)
