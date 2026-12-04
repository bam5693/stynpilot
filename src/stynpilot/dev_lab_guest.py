"""Fixed, NIC-free QEMU boot primitives for disposable lab guests."""

import hashlib
import os
from pathlib import Path
import selectors
import signal
import shutil
import stat
import subprocess
import time

from . import dev_lab_policy, dev_lab_source

LOG_LIMIT = 8 << 20


def verify_base_image(image):
    manifest = image.with_name("SHA256SUMS")
    signature = image.with_name("SHA256SUMS.gpg")
    with manifest.open("rb") as stream:
        contents = stream.read(65537)
    if len(contents) > 65536:
        raise ValueError("guest image manifest exceeds its size bound")
    # Pass the exact bytes that will be parsed to the signature verifier.
    subprocess.run(
        ["/usr/bin/gpgv", "--keyring", "/usr/share/keyrings/ubuntu-cloudimage-keyring.gpg",
         signature, "-"],
        input=contents, env={"LC_ALL": "C"}, check=True, timeout=15,
    )
    suffix = b" *" + image.name.encode("ascii")
    matches = [line[:-len(suffix)] for line in contents.splitlines() if line.endswith(suffix)]
    if len(matches) != 1 or len(matches[0]) != 64:
        raise ValueError("signed manifest does not uniquely identify the guest image")
    with image.open("rb") as stream:
        actual = hashlib.file_digest(stream, "sha256").hexdigest().encode("ascii")
    if matches[0] != actual:
        raise ValueError("guest image does not match its signed digest")


def smoke_media(source, commit, digest, work):
    """Build fixed read-only KVM media for a verified source artifact."""
    scenario = dev_lab_policy.scenario_request(commit, "guest_boot_smoke")
    if type(digest) is not str or not dev_lab_source.SHA256.fullmatch(digest):
        raise dev_lab_policy.LabError("lab_source_digest_required")
    work = Path(work)
    info = work.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
        raise dev_lab_policy.LabError("lab_scratch_not_private")
    source_media = work / "source-media"
    source_media.mkdir(mode=0o700)
    copied = source_media / "source.tar"
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
    with os.fdopen(os.open(source, flags), "rb") as stream, copied.open("xb") as target:
        size = os.fstat(stream.fileno())
        if not stat.S_ISREG(size.st_mode) or not 0 < size.st_size <= dev_lab_source.MAX_ARCHIVE:
            raise dev_lab_policy.LabError("lab_source_archive_invalid")
        remaining = size.st_size
        while remaining and (block := stream.read(min(65536, remaining))):
            target.write(block)
            remaining -= len(block)
        if remaining or stream.read(1):
            raise dev_lab_policy.LabError("lab_source_archive_invalid")
    verified = work / "verified"
    verified.mkdir(mode=0o700)
    dev_lab_source.stage(copied, verified, commit, digest)
    shutil.rmtree(verified)
    (source_media / "sha256sums").write_text(f"{digest}  source.tar\n", encoding="ascii")
    (source_media / "commit").write_text(commit + "\n", encoding="ascii")
    seed = work / "seed"
    seed.mkdir(mode=0o700)
    (seed / "meta-data").write_text("instance-id: stynpilot-guest-source-smoke\nlocal-hostname: stynpilot-guest\n",
                                    encoding="ascii")
    (seed / "user-data").write_text(
        "#cloud-config\n"
        "bootcmd:\n"
        "  - [systemctl, stop, --no-block, systemd-networkd-wait-online.service]\n"
        "runcmd:\n"
        "  - |\n"
        "    set -eu\n"
        "    trap 'systemctl poweroff --no-block' EXIT\n"
        "    test \"$(cat /sys/class/dmi/id/product_name)\" = STYNPILOT-DISPOSABLE\n"
        "    test \"$(ls /sys/class/net)\" = lo\n"
        "    mkdir -p /mnt/stynpilot-lab\n"
        "    mount -o ro,nosuid,nodev,noexec /dev/sr1 /mnt/stynpilot-lab\n"
        "    cd /mnt/stynpilot-lab\n"
        f"    test \"$(cat commit)\" = {commit}\n"
        f"    test \"$(cat sha256sums)\" = '{digest}  source.tar'\n"
        "    sha256sum --strict -c sha256sums >/dev/ttyS0\n"
        "    echo STYNPILOT_GUEST_BOOT_OK >/dev/ttyS0\n",
        encoding="ascii")
    seed_iso, payload_iso = work / "seed.iso", work / "payload.iso"
    for volume, directory, iso in (("cidata", seed, seed_iso), ("SPARTIFACT", source_media, payload_iso)):
        subprocess.run(["/usr/bin/genisoimage", "-quiet", "-output", iso, "-volid", volume,
                        "-joliet", "-rock", directory], env={"LC_ALL": "C"},
                       timeout=20, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    return seed_iso, payload_iso, scenario


GUEST_MEMORY_RANGE = (2048, 65536)      # Dev67: hard bounds; the broker sizes guests from runtime policy inside them
GUEST_VCPU_RANGE = (1, 64)


def boot_command(prepared, overlay, seed, payload=None, *, memory_mib=3072, vcpus=2):
    # Only trusted launchers may call this. Resolve and restrict drive paths
    # before constructing QEMU's comma-separated drive options.
    if (type(memory_mib) is not int or not GUEST_MEMORY_RANGE[0] <= memory_mib <= GUEST_MEMORY_RANGE[1]
            or memory_mib % 256):
        raise ValueError("unsupported guest memory limit")
    if type(vcpus) is not int or not GUEST_VCPU_RANGE[0] <= vcpus <= GUEST_VCPU_RANGE[1]:
        raise ValueError("unsupported guest vcpu count")

    def drive(path):
        path = path.resolve(strict=True)
        if "," in str(path) or not path.is_file():
            raise ValueError("guest drive must be a regular file with a comma-free path")
        return path

    command = [
        prepared / "bin/qemu-system-x86_64", "-L", prepared / "share/qemu",
        "-no-user-config", "-nodefaults", "-enable-kvm", "-cpu", "host",
        "-smbios", "type=1,product=STYNPILOT-DISPOSABLE",
        "-smp", str(vcpus), "-m", str(memory_mib), "-machine", "q35",
        "-bios", prepared / "share/ovmf/OVMF.fd",
        "-nic", "none", "-display", "none", "-vga", "none",
        "-serial", "stdio", "-monitor", "none", "-no-reboot",
        "-drive", f"file={drive(overlay)},if=virtio,format=qcow2",
    ]
    command.extend(("-drive", f"file={drive(seed)},media=cdrom,format=raw,readonly=on"))
    if payload is not None:
        command.extend(("-drive", f"file={drive(payload)},media=cdrom,format=raw,readonly=on"))
    return command


def boot(command, env, serial_path, log, marker, deadline, *, cut_power=False):
    marker_line = marker.encode("ascii")
    if time.monotonic() >= deadline:
        return 124
    with (serial_path.open("wb") as serial,
          selectors.DefaultSelector() as selector,
          subprocess.Popen(command, env=env, stdin=subprocess.DEVNULL,
                           stdout=subprocess.PIPE, stderr=subprocess.PIPE) as process):
        selector.register(process.stdout, selectors.EVENT_READ, serial)
        selector.register(process.stderr, selectors.EVENT_READ, log)
        saw_marker = False
        line = b""
        overlong_line = False
        try:
            while selector.get_map():
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    return 124
                for key, _ in selector.select(remaining):
                    chunk = os.read(key.fd, 65536)
                    if not chunk:
                        selector.unregister(key.fd)
                        continue
                    output = key.data
                    room = LOG_LIMIT - output.tell()
                    output.write(chunk[:room])
                    if len(chunk) > room:
                        return 125
                    if output is log:
                        continue
                    parts = chunk.split(b"\n")
                    for part in parts[:-1]:
                        if not overlong_line and line + part in (marker_line, marker_line + b"\r"):
                            saw_marker = True
                            if cut_power:
                                if process.poll() is not None:
                                    return 1
                                process.kill()
                                return 0 if process.wait() == -signal.SIGKILL else 1
                        line = b""
                        overlong_line = False
                    if not overlong_line:
                        line += parts[-1]
                        if len(line) > len(marker_line) + 1:
                            line = b""
                            overlong_line = True
            exit_code = process.wait(timeout=max(0, deadline - time.monotonic()))
            return exit_code or (0 if saw_marker and not cut_power else 1)
        except subprocess.TimeoutExpired:
            return 124
        finally:
            if process.poll() is None:
                process.kill()
