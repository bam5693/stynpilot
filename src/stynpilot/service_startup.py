"""Toggle just an owner-managed default-target link under the owner's identity."""
from __future__ import annotations

import json
import os
from pathlib import Path
import re
import stat
import sys
from contextlib import ExitStack


def change(home, action, unit, fragment):
    if (action not in ("enable", "disable") or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,95}\.service", unit)
            or not os.path.isabs(fragment) or Path(fragment).name != unit
            or not stat.S_ISREG(os.stat(fragment).st_mode)):
        raise ValueError("invalid startup scope")
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    with ExitStack() as opened:
        fd = os.open(home, flags)
        opened.callback(os.close, fd)
        for part in (".config", "systemd", "user", "default.target.wants"):
            if action == "enable":
                try:
                    os.mkdir(part, mode=0o700, dir_fd=fd)
                except FileExistsError:
                    pass
            fd = os.open(part, flags, dir_fd=fd)
            opened.callback(os.close, fd)
            info = os.fstat(fd)
            if info.st_uid != os.geteuid() or info.st_mode & 0o022:
                raise ValueError("startup directory is not private")
        marker = ".stynpilot-" + unit + ".json"

        def evidence():
            link = os.stat(unit, dir_fd=fd, follow_symlinks=False)
            if not stat.S_ISLNK(link.st_mode) or link.st_uid != os.geteuid() or os.readlink(unit, dir_fd=fd) != fragment:
                raise ValueError("startup link changed")
            return [link.st_dev, link.st_ino, link.st_ctime_ns, fragment]

        if action == "enable":
            os.symlink(fragment, unit, dir_fd=fd)
            record = evidence()
            try:
                handle = os.open(marker, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=fd)
                with os.fdopen(handle, "w") as out:
                    json.dump(record, out)
                    out.flush()
                    os.fsync(out.fileno())
            except BaseException:
                if evidence() == record:
                    os.unlink(unit, dir_fd=fd)
                raise
        else:
            handle = os.open(marker, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=fd)
            with os.fdopen(handle, "r") as source:
                info = os.fstat(source.fileno())
                if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077
                        or json.loads(source.read(4096)) != evidence()):
                    raise ValueError("startup link belongs to the owner")
            os.unlink(unit, dir_fd=fd)
            os.unlink(marker, dir_fd=fd)
        os.fsync(fd)


if __name__ == "__main__":
    try:
        change(os.environ["HOME"], *sys.argv[1:])
    except (OSError, ValueError, TypeError, KeyError):
        raise SystemExit(41) from None
