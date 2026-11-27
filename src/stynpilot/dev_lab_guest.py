"""Fixed, NIC-free QEMU boot primitives for disposable lab guests."""

import hashlib
import os
import selectors
import signal
import subprocess
import time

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


def boot_command(prepared, overlay, seed, payload=None, *, memory_mib=3072):
    # Only trusted launchers may call this. Resolve and restrict drive paths
    # before constructing QEMU's comma-separated drive options.
    if memory_mib not in (3072, 5120):
        raise ValueError("unsupported guest memory limit")

    def drive(path):
        path = path.resolve(strict=True)
        if "," in str(path) or not path.is_file():
            raise ValueError("guest drive must be a regular file with a comma-free path")
        return path

    command = [
        prepared / "bin/qemu-system-x86_64", "-L", prepared / "share/qemu",
        "-no-user-config", "-nodefaults", "-enable-kvm", "-cpu", "host",
        "-smbios", "type=1,product=STYNPILOT-DISPOSABLE",
        "-smp", "2", "-m", str(memory_mib), "-machine", "q35",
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
