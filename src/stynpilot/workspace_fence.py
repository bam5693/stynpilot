"""Cross-process edit/admission fence, using the existing root-owned lock primitives.

The owner holds the exclusive lock from before the broker idle check until the
edit ends. Job admission holds it until a durable job row and process exist.
No timeout unlock, no editable lockfile in an assistant workspace, no extra
authority. A crash releases only the process lock; the broker still requires
positive job quiescence before edits.
"""
from __future__ import annotations

from contextlib import contextmanager
import os
import pwd

from . import inference_fence
from .managed_activity import ActivityError

FOLDER = inference_fence.FOLDER / "workspace-edit"


def provision(uid):
    if os.geteuid() != 0 or type(uid) is not int or uid <= 0:
        raise ActivityError("workspace_fence_untrusted")
    inference_fence._provision(FOLDER, pwd.getpwuid(uid).pw_gid, 0, allow_create=True)


@contextmanager
def _hold(folder, gid, authority, attestation=None):
    try:
        with inference_fence._lease(folder, gid, authority, exclusive=True, attestation=attestation):
            yield
    except ActivityError as error:
        code = ("workspace_edit_or_admission_busy" if error.code == "inference_worker_busy"
                else "workspace_edit_fence_untrusted" if error.code == "inference_fence_untrusted"
                else "workspace_edit_fence_unavailable")
        raise ActivityError(code) from None


def attest(uid):
    """Root: the exact directory and lock inodes, as seen outside the owner service's namespaces (see owner())."""
    if os.geteuid() != 0 or type(uid) is not int or uid <= 0:
        raise ActivityError("workspace_fence_untrusted")
    return inference_fence._attest(FOLDER, pwd.getpwuid(uid).pw_gid, 0)


def owner(attestation):
    """Dev51 fix: the owner service is a sandboxed systemd USER service (ProtectSystem/PrivateTmp), which runs it in its
    own user namespace where root-owned files appear owned by the overflow uid (nobody). Checking ``st_uid == 0`` there
    always failed, so every workspace edit was refused with workspace_edit_fence_unavailable while root-side job
    admission worked. Like the inference worker lease, the owner now checks the exact directory and lock inodes that the
    root installer reports (``workspace_fence_identity``) instead of the uid. Group, mode, link count, size and the
    held-inode-equals-name checks are unchanged; there is no fallback without an attestation."""
    if os.geteuid() == 0:
        raise ActivityError("workspace_fence_untrusted")
    if (type(attestation) is not dict or attestation.keys() != {"directory", "worker_lock"}
            or any(type(pair) is not list or len(pair) != 2 or any(type(n) is not int or n <= 0 for n in pair)
                   for pair in attestation.values())):
        raise ActivityError("workspace_edit_fence_untrusted")
    return _hold(FOLDER, os.getegid(), 0, attestation)


def installer(uid):
    if os.geteuid() != 0 or type(uid) is not int or uid <= 0:
        raise ActivityError("workspace_fence_untrusted")
    return _hold(FOLDER, pwd.getpwuid(uid).pw_gid, 0)
