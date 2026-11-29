"""Strict npm lockfile policy for automatic dependency setup (Dev42, review Dev41 B2).

Only what the public npm registry serves as an integrity-pinned tarball is admitted. Everything else is refused:
git, file, link, workspace and custom-registry dependencies, missing or weak integrity, a project ``.npmrc``, npm
workspaces. The result is the exact, deduplicated list of tarball URLs the fetch sandbox may request.
"""
from __future__ import annotations

import base64
import json
import re

REGISTRY = "https://registry.npmjs.org/"
MAX_LOCK = 16 << 20
MAX_PACKAGES = 6000
_NAME = r"[a-z0-9][a-z0-9._~-]{0,213}"
TARBALL = re.compile(r"https://registry\.npmjs\.org/(?:@(?P<scope>%s)/)?(?P<name>%s)/-/(?P<file>%s)-"
                     r"(?P<version>[0-9][0-9A-Za-z.+-]{0,99})\.tgz\Z" % (_NAME, _NAME, _NAME))
INTEGRITY = re.compile(r"sha512-[A-Za-z0-9+/]{86}==\Z")


class LockRefused(Exception):
    def __init__(self, code):
        super().__init__(code)
        self.code = code


def tarballs(lock_bytes, package_json_bytes, *, has_npmrc):
    """The validated tarball URLs (sorted) for this exact lockfile, or LockRefused."""
    return sorted(integrities(lock_bytes, package_json_bytes, has_npmrc=has_npmrc))


def integrities(lock_bytes, package_json_bytes, *, has_npmrc):
    """{tarball URL: sha512 hex} for this exact lockfile. One URL never carries two different digests."""
    if has_npmrc:
        raise LockRefused("npm_project_config_not_allowed")
    if len(lock_bytes) > MAX_LOCK:
        raise LockRefused("npm_lock_too_large")
    try:
        lock, manifest = json.loads(lock_bytes), json.loads(package_json_bytes)
    except (ValueError, UnicodeError):
        raise LockRefused("npm_lock_invalid") from None
    if type(manifest) is not dict or "workspaces" in manifest:
        raise LockRefused("npm_workspaces_not_allowed")
    if type(lock) is not dict or lock.get("lockfileVersion") not in (2, 3) or type(lock.get("packages")) is not dict:
        raise LockRefused("npm_lock_invalid")
    packages = lock["packages"]
    if len(packages) > MAX_PACKAGES:
        raise LockRefused("npm_lock_too_large")
    urls = {}
    for path, entry in packages.items():
        if path == "":
            continue
        if type(path) is not str or not path.startswith("node_modules/") or type(entry) is not dict:
            raise LockRefused("npm_lock_invalid")
        if entry.get("link") is not None:
            raise LockRefused("npm_local_dependency_not_allowed")
        if entry.get("inBundle") is True and "resolved" not in entry:
            continue                                  # shipped inside another, integrity-checked tarball
        resolved, integrity = entry.get("resolved"), entry.get("integrity")
        if type(resolved) is not str or not resolved.startswith(REGISTRY):
            raise LockRefused("npm_dependency_source_not_allowed")    # git/file/http/other registries
        found = TARBALL.fullmatch(resolved)
        if found is None or ".." in resolved or "%" in resolved:
            raise LockRefused("npm_dependency_source_not_allowed")
        if found.group("file") != found.group("name"):
            raise LockRefused("npm_dependency_source_not_allowed")
        if type(integrity) is not str or not INTEGRITY.fullmatch(integrity):
            raise LockRefused("npm_integrity_required")
        digest = base64.b64decode(integrity[len("sha512-"):]).hex()
        if urls.setdefault(resolved, digest) != digest:
            raise LockRefused("npm_integrity_conflict")
    return urls
