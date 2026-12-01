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
def _hold(folder, gid, authority):
    try:
        with inference_fence._lease(folder, gid, authority, exclusive=True):
            yield
    except ActivityError as error:
        code = ("workspace_edit_or_admission_busy" if error.code == "inference_worker_busy"
                else "workspace_edit_fence_unavailable")
        raise ActivityError(code) from None


def owner():
    if os.geteuid() == 0:
        raise ActivityError("workspace_fence_untrusted")
    return _hold(FOLDER, os.getegid(), 0)


def installer(uid):
    if os.geteuid() != 0 or type(uid) is not int or uid <= 0:
        raise ActivityError("workspace_fence_untrusted")
    return _hold(FOLDER, pwd.getpwuid(uid).pw_gid, 0)
