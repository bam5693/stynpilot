#!/usr/bin/env python3
"""Boot a trusted Ubuntu image with a fresh copy-on-write disk and no network."""
import argparse
import fcntl
import os
from pathlib import Path
import resource
import shutil
import signal
import subprocess
import sys
import tempfile
import time

# The CLI also runs with -I from a source checkout.
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "src"))
from stynpilot.dev_lab_guest import boot, boot_command, verify_base_image

GIB = 1 << 30
DEFAULT = Path.home() / ".local/share/stynpilot-dev"


def _terminate(signum, _frame):
    raise SystemExit(128 + signum)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--directory", type=Path, default=DEFAULT)
    parser.add_argument("--seed", type=Path, required=True, help="NoCloud ISO with synthetic guest configuration")
    parser.add_argument("--payload", type=Path, help="Optional read-only artifact ISO")
    parser.add_argument("--power-cycle-marker", help="Kill the emulator at this serial marker and reboot its overlay once")
    parser.add_argument("--marker", required=True, help="Expected serial output on successful shutdown")
    parser.add_argument("--timeout", type=int, default=900, metavar="60..3600")
    parser.add_argument("--memory-mib", choices=(3072, 5120), type=int, default=3072,
                        help="Use 5120 for the guest that tests the offline lab executor")
    args = parser.parse_args()
    for marker in (args.marker, args.power_cycle_marker):
        if marker is not None and (not marker.isascii() or not marker.isidentifier() or len(marker) > 128):
            parser.error("markers must be ASCII identifiers of up to 128 characters")
    if not 60 <= args.timeout <= 3600:
        parser.error("timeout must be 60 to 3600 seconds")
    if os.geteuid() == 0:
        parser.error("run the guest as a normal user")
    directory = args.directory.resolve()
    cache, work = directory / "cache", directory / "work"
    work.mkdir(mode=0o700, parents=True, exist_ok=True)
    image_dir = cache / "ubuntu-resolute"
    prepared = cache / "qemu/usr"
    image = image_dir / "ubuntu-26.04-server-cloudimg-amd64.img"
    env = {"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8", "LD_LIBRARY_PATH": str(prepared / "lib/x86_64-linux-gnu")}
    with (work / "guest.lock").open("a") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            parser.error("another guest is running in this development directory")
        available = int(next(line.split()[1] for line in Path("/proc/meminfo").read_text().splitlines()
                             if line.startswith("MemAvailable:"))) * 1024
        ram_headroom = (args.memory_mib + 3072) << 20
        if available < ram_headroom or shutil.disk_usage(work).free < 22 * GIB:
            parser.error("guest requires %d GiB available RAM and 22 GiB free disk" % (ram_headroom // GIB))
        with open("/dev/kvm", "r+b", buffering=0) as kvm:
            if fcntl.ioctl(kvm, 0xAE00, 0) != 12:
                parser.error("KVM is unavailable")
        try:
            verify_base_image(image)
        except (OSError, ValueError, subprocess.SubprocessError) as error:
            parser.error(f"guest image could not be verified: {error}")
        result = Path(tempfile.mkdtemp(prefix="result-", dir=work))
        print(result, flush=True)
        with tempfile.TemporaryDirectory(prefix="disk-", dir=work) as disk:
            overlay = Path(disk) / "overlay.qcow2"
            subprocess.run([prepared / "bin/qemu-img", "create", "-q", "-f", "qcow2", "-F", "qcow2",
                            "-b", image, overlay], env=env, check=True)
            subprocess.run([prepared / "bin/qemu-img", "resize", "-q", overlay, "16G"], env=env, check=True)
            try:
                command = boot_command(prepared, overlay, args.seed, args.payload, memory_mib=args.memory_mib)
            except ValueError as error:
                parser.error(str(error))
            deadline = time.monotonic() + args.timeout
            with (result / "qemu.log").open("wb") as log:
                if args.power_cycle_marker:
                    status = boot(command, env, result / "before-power-cut.log", log,
                                  args.power_cycle_marker, deadline, cut_power=True)
                    if status:
                        return status
                return boot(command, env, result / "serial.log", log, args.marker, deadline)


if __name__ == "__main__":
    signal.signal(signal.SIGTERM, _terminate)
    resource.setrlimit(resource.RLIMIT_FSIZE, (18 * GIB, 18 * GIB))
    raise SystemExit(main())
