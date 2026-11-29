"""Root-held, digest-pinned developer tools (Dev43; review Dev41 B3).

OpenCode is installed by the INSTALLER, after one owner approval, from the exact official npm tarball pinned here
(sha512 from the registry), fetched by the confined fetch unit and verified in root. Only ``package/bin/opencode`` is
taken, written root-owned 0755 under ``/var/lib/stynpilot-tools`` (never in a workspace an AI can edit), and its
sha256 is recorded. Before every coding job the installer re-hashes the file and binds it read-only.
"""
from __future__ import annotations

import gzip
import hashlib
import io
import json
import os
import shutil
import tarfile
from pathlib import Path

from . import npm_plans

ROOT = Path("/var/lib/stynpilot-tools")
OPENCODE_VERSION = "1.19.6"
OPENCODE_URL = "https://registry.npmjs.org/opencode-linux-x64/-/opencode-linux-x64-%s.tgz" % OPENCODE_VERSION
OPENCODE_SHA512 = ("494412d36deee3afb6fb03147a3d429bc5521691d477673a70ee26dabeecb916"
                   "8282b7488d1d625ebede6e5df5c5bfe01f36984bae719e3d5fc51a87a73854d4")
MEMBER = "package/bin/opencode"
MAX_BINARY = 400 << 20


class ToolError(Exception):
    def __init__(self, code):
        super().__init__(code)
        self.code = code


def folder(root=ROOT):
    return Path(root) / ("opencode-" + OPENCODE_VERSION)


def _sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def binary_from_tarball(data):
    """The one executable member of the verified package tarball (regular file, bounded)."""
    try:
        with tarfile.open(fileobj=io.BytesIO(gzip.decompress(data)), mode="r:") as archive:
            member = archive.getmember(MEMBER)
            if not member.isreg() or member.size > MAX_BINARY:
                raise ToolError("opencode_package_unexpected")
            return archive.extractfile(member).read()
    except (KeyError, tarfile.TarError, OSError, EOFError):
        raise ToolError("opencode_package_unexpected") from None


def install_opencode(root=ROOT, *, fetch=npm_plans.fetch_verified):
    root = Path(root)
    root.mkdir(mode=0o755, exist_ok=True)
    os.chmod(root, 0o755)
    scratch = root / ".tmp-opencode"
    shutil.rmtree(scratch, ignore_errors=True)
    scratch.mkdir(mode=0o700)
    try:
        try:
            fetch({OPENCODE_URL: OPENCODE_SHA512}, scratch)
        except npm_plans.PlanRefused as error:
            raise ToolError(error.code) from None
        d = OPENCODE_SHA512
        tarball = (scratch / "_cacache" / "content-v2" / "sha512" / d[:2] / d[2:4] / d[4:]).read_bytes()
        if hashlib.sha512(tarball).hexdigest() != OPENCODE_SHA512:
            raise ToolError("opencode_package_integrity_mismatch")
        binary = binary_from_tarball(tarball)
        staged = scratch / "opencode"
        fd = os.open(staged, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o755)
        with os.fdopen(fd, "wb") as out:
            out.write(binary)
        os.chmod(staged, 0o755)
        digest = hashlib.sha256(binary).hexdigest()
        (scratch / "tool.json").write_text(json.dumps({"version": OPENCODE_VERSION, "sha256": digest,
                                                       "package_sha512": OPENCODE_SHA512}))
        shutil.rmtree(scratch / "_cacache")
        os.chmod(scratch, 0o755)
        target = folder(root)
        old = root / ".old-opencode"
        shutil.rmtree(old, ignore_errors=True)
        if target.exists():
            os.rename(target, old)
        os.rename(scratch, target)                                # atomic publication
        shutil.rmtree(old, ignore_errors=True)
        return {"version": OPENCODE_VERSION, "sha256": digest}
    finally:
        shutil.rmtree(scratch, ignore_errors=True)


def verified_opencode(root=ROOT):
    """Path of the installed binary after re-hashing it against its record; root-owned, not writable by others."""
    base = folder(root)
    try:
        record = json.loads((base / "tool.json").read_text())
        path = base / "opencode"
        info = os.lstat(path)
    except (OSError, ValueError):
        raise ToolError("opencode_not_installed") from None
    for p in (Path(root), base, path):
        st = os.lstat(p)
        if st.st_uid != 0 or st.st_mode & 0o022 or os.path.islink(p):
            raise ToolError("opencode_storage_unsafe")
    if not os.path.isfile(path) or info.st_nlink != 1 or record.get("version") != OPENCODE_VERSION \
            or _sha256(path) != record.get("sha256"):
        raise ToolError("opencode_binary_changed")
    return str(path)


# ---------------------------------------------------------------------------------------------- browser (Dev43 #3)
# Playwright's automation library and a matching Chromium build, both from the official npm registry at pinned
# versions and sha512 fingerprints (no install scripts are run; Playwright's own browser download is never used).
# playwright-core 1.65.0 drives Chromium 158; @sparticuz/chromium 158.0.0 ships that browser as brotli files, which
# the harness inflates into each job's private /tmp. Stored root-owned, re-hashed file by file before every job.
PLAYWRIGHT_VERSION = "1.65.0"
PLAYWRIGHT_URL = "https://registry.npmjs.org/playwright-core/-/playwright-core-%s.tgz" % PLAYWRIGHT_VERSION
PLAYWRIGHT_SHA512 = ("bcd48a807e98aad37b71d4ff2f7df8ce8d1af98c24ae989ccab1c995658f226f"
                     "d0f8d9f64962278a5d35a13d266eef7a5381a0a11b426100fd0b3250823bbe94")
CHROMIUM_VERSION = "158.0.0"
CHROMIUM_URL = "https://registry.npmjs.org/@sparticuz/chromium/-/chromium-%s.tgz" % CHROMIUM_VERSION
CHROMIUM_SHA512 = ("466fc9836bbb495600cff193a8083822a1a86b5543644baa5bc38f21ef764ffb"
                   "d46b7dabf98e6720cecc9e41485e68e4041123ff839ece852753eaec2f1633fe")
CHROMIUM_FILES = ("chromium.br", "al2023.tar.br", "swiftshader.tar.br")
BROWSER_LIMITS = {"files": 400, "file": 128 << 20, "total": 256 << 20}


def browser_folder(root=ROOT):
    return Path(root) / ("browser-%s-%s" % (PLAYWRIGHT_VERSION, CHROMIUM_VERSION))


def _cached(scratch, digest):
    data = (scratch / "_cacache" / "content-v2" / "sha512" / digest[:2] / digest[2:4] / digest[4:]).read_bytes()
    if hashlib.sha512(data).hexdigest() != digest:
        raise ToolError("browser_package_integrity_mismatch")
    return data


def browser_files(playwright_tgz, chromium_tgz):
    """{relative path: bytes} of exactly what is kept: every regular file of playwright-core (no links, no other
    types, nothing outside ``package/``) and the three browser files. Bounded in count and size."""
    out, total = {}, 0
    try:
        for tgz, pick in ((playwright_tgz, None), (chromium_tgz, CHROMIUM_FILES)):
            with tarfile.open(fileobj=io.BytesIO(gzip.decompress(tgz)), mode="r:") as archive:
                for member in archive.getmembers():
                    if member.isdir():
                        continue
                    name = member.name
                    parts = name.split("/")
                    if (not member.isreg() or parts[0] != "package" or len(parts) < 2
                            or any(p in ("", ".", "..") for p in parts) or "\\" in name or len(name) > 200):
                        raise ToolError("browser_package_unexpected")
                    if pick is None:
                        rel = "playwright-core/" + "/".join(parts[1:])
                    elif len(parts) == 3 and parts[1] == "bin" and parts[2] in pick:
                        rel = parts[2]
                    else:
                        continue
                    if member.size > BROWSER_LIMITS["file"] or rel in out:
                        raise ToolError("browser_package_unexpected")
                    total += member.size
                    out[rel] = archive.extractfile(member).read()
    except (KeyError, tarfile.TarError, OSError, EOFError):
        raise ToolError("browser_package_unexpected") from None
    if (len(out) > BROWSER_LIMITS["files"] or total > BROWSER_LIMITS["total"]
            or any(f not in out for f in CHROMIUM_FILES) or "playwright-core/index.js" not in out):
        raise ToolError("browser_package_unexpected")
    return out


def install_browser(root=ROOT, *, fetch=npm_plans.fetch_verified):
    root = Path(root)
    root.mkdir(mode=0o755, exist_ok=True)
    os.chmod(root, 0o755)
    scratch = root / ".tmp-browser"
    shutil.rmtree(scratch, ignore_errors=True)
    scratch.mkdir(mode=0o700)
    try:
        try:
            fetch({PLAYWRIGHT_URL: PLAYWRIGHT_SHA512, CHROMIUM_URL: CHROMIUM_SHA512}, scratch)
        except npm_plans.PlanRefused as error:
            raise ToolError(error.code) from None
        files = browser_files(_cached(scratch, PLAYWRIGHT_SHA512), _cached(scratch, CHROMIUM_SHA512))
        shutil.rmtree(scratch / "_cacache")
        manifest = {}
        for rel, data in sorted(files.items()):
            target = scratch / rel
            target.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
            fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o644)
            with os.fdopen(fd, "wb") as out:
                out.write(data)
            os.chmod(target, 0o644)
            manifest[rel] = hashlib.sha256(data).hexdigest()
        for dirpath, dirnames, _ in os.walk(scratch):
            for d in dirnames:
                os.chmod(os.path.join(dirpath, d), 0o755)
        (scratch / "tool.json").write_text(json.dumps({"playwright": PLAYWRIGHT_VERSION, "chromium": CHROMIUM_VERSION,
                                                       "files": manifest}, sort_keys=True))
        os.chmod(scratch / "tool.json", 0o644)
        os.chmod(scratch, 0o755)
        target = browser_folder(root)
        old = root / ".old-browser"
        shutil.rmtree(old, ignore_errors=True)
        if target.exists():
            os.rename(target, old)
        os.rename(scratch, target)                                # atomic publication
        shutil.rmtree(old, ignore_errors=True)
        return {"playwright": PLAYWRIGHT_VERSION, "chromium": CHROMIUM_VERSION, "files": len(manifest)}
    finally:
        shutil.rmtree(scratch, ignore_errors=True)


def verified_browser(root=ROOT):
    """The browser tool folder after checking EVERY entry: root-owned, not writable by others, no links, single-linked
    files, nothing missing and nothing extra, each file re-hashed against the record written at install."""
    base = browser_folder(root)
    try:
        record = json.loads((base / "tool.json").read_text())
        manifest = record["files"]
    except (OSError, ValueError, KeyError, TypeError):
        raise ToolError("browser_not_installed") from None
    if (record.get("playwright"), record.get("chromium")) != (PLAYWRIGHT_VERSION, CHROMIUM_VERSION) \
            or type(manifest) is not dict:
        raise ToolError("browser_tool_changed")
    seen = set()
    for p in (Path(root), base):
        st = os.lstat(p)
        if st.st_uid != 0 or st.st_mode & 0o022 or os.path.islink(p):
            raise ToolError("browser_storage_unsafe")
    for dirpath, dirnames, filenames in os.walk(base):
        for name in dirnames + filenames:
            full = os.path.join(dirpath, name)
            st = os.lstat(full)
            if st.st_uid != 0 or st.st_mode & 0o022 or os.path.islink(full):
                raise ToolError("browser_storage_unsafe")
            if name in filenames:
                rel = os.path.relpath(full, base)
                if rel == "tool.json":
                    continue
                if st.st_nlink != 1 or manifest.get(rel) is None or _sha256(full) != manifest[rel]:
                    raise ToolError("browser_tool_changed")
                seen.add(rel)
    if seen != set(manifest):
        raise ToolError("browser_tool_changed")
    return str(base)
