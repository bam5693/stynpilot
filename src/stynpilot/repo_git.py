"""Native, offline Git writes for the enrolled StyNpilot checkout."""
from __future__ import annotations

import hashlib
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile

from .workspace import WorkspaceError, parts_of
from . import project_workspaces

WORKSPACE = "stynpilot"
ORIGIN = "https://github.com/bam5693/stynpilot.git"
# Local-only recipes may use either explicitly named project. The release
# authority, network fetch and approved push remain StyNpilot-only.
DECKPLAY_WORKSPACE = "deckplay-hq"
DECKPLAY_ORIGIN = "https://github.com/bam5693/Deckplay-hq.git"
LOCAL_ORIGINS = {WORKSPACE: ORIGIN, DECKPLAY_WORKSPACE: DECKPLAY_ORIGIN}
CHECKOUT_PREFIX = "stynpilot-dev-"
_CHECKOUT = re.compile(r"stynpilot-dev-[0-9a-f]{32}\Z")
_CHECKOUT_CLIENT = re.compile(r"[A-Za-z0-9._:-]{1,128}\Z")


def checkout_name(client):
    """A private StyNpilot development folder for one exact enrolled client."""
    if type(client) is not str or not _CHECKOUT_CLIENT.fullmatch(client):
        raise WorkspaceError("checkout_client_invalid")
    return CHECKOUT_PREFIX + hashlib.sha256(client.encode("ascii")).hexdigest()[:32]


def reserved_checkout(name):
    # Dev56: never let a private namespace fall back to a broadly enrolled folder.
    return project_workspaces.reserved(name)


def checkout_allowed(name, client):
    return (type(name) is str and bool(_CHECKOUT.fullmatch(name))
            and type(client) is str and bool(_CHECKOUT_CLIENT.fullmatch(client))
            and name == checkout_name(client))


# Dev56: private folders of owner-granted generic projects get a LOCAL-ONLY Git repository. The origin is a marker,
# never a URL: there is no remote, every recipe runs with protocol.allow=never, and no export or push accepts it.
LOCAL_ONLY_PREFIX = "stynpilot-local:"


def generic_project(name):
    """The owner-granted generic project of a canonical private folder name, else None (built-in projects excluded)."""
    project = project_workspaces.project_for(name)
    return project if project is not None and project not in project_workspaces.PROJECTS else None


def local_origin(name):
    project = project_workspaces.project_for(name)
    if project is not None and project not in project_workspaces.PROJECTS:
        return LOCAL_ONLY_PREFIX + project
    return LOCAL_ORIGINS.get(project if project is not None else name)
BRANCH, COMMIT = "git-work-branch", "git-work-commit"
SWITCH, FAST_FORWARD = "git-work-switch", "git-work-fast-forward"
SHOW, MERGE_PREVIEW = "git-show-base", "git-merge-preview"
# Dev56: start the local-only repository of an empty generic project folder (one empty first commit on ``branch``).
INIT = "git-work-init"
READ_RECIPES = frozenset((SHOW, MERGE_PREVIEW))
RECIPES = frozenset((BRANCH, COMMIT, SWITCH, FAST_FORWARD, INIT)) | READ_RECIPES
FETCH, EXPORT = "git-verified-fetch", "git-approved-export"
# Dev55: promote one reviewed commit from an assistant's private checkout into the shared checkout. The export bundles
# only basis..commit (the basis must already exist in the shared repository); the import adds the objects and creates
# or fast-forwards ONE work/ or test/ branch ref. Neither touches HEAD, the index or the working tree.
PROMOTE_EXPORT, PROMOTE_IMPORT = "git-promote-export", "git-promote-import"
MUTATIONS = (RECIPES - READ_RECIPES) | {FETCH, PROMOTE_IMPORT}
# Dev55 read-all: the only recipes another developer may run in someone else's private checkout (read-only Git views).
PEER_RECIPES = frozenset(("git-status", "git-diff", "git-log", SHOW, MERGE_PREVIEW))
MAX_HISTORY_TEXT = 128 * 1024
MAX_COMMIT_FILES = 128
BUNDLE_LIMIT = 32 << 20
BUNDLE_REF = "refs/heads/stynpilot-import"
VERIFIED_REF_PREFIX = "refs/stynpilot/verified/"
_REF = re.compile(r"(?:work|test)/[a-z0-9][a-z0-9_-]{0,63}\Z")
_SHA = re.compile(r"[0-9a-f]{40}\Z")
_CONFIG = {
    "core.repositoryformatversion", "core.filemode", "core.bare", "core.logallrefupdates",
    "remote.origin.url", "remote.origin.fetch",
}
_IN_PROGRESS = ("MERGE_HEAD", "CHERRY_PICK_HEAD", "REVERT_HEAD", "rebase-apply", "rebase-merge", "sequencer")
_ENV = {
    "PATH": "/usr/bin:/bin", "HOME": "/tmp", "LC_ALL": "C.UTF-8", "GIT_CONFIG_NOSYSTEM": "1",
    "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_TERMINAL_PROMPT": "0", "GIT_NO_REPLACE_OBJECTS": "1",
}


def validate_push(branch, commit, expected):
    if (type(branch) is not str or not _REF.fullmatch(branch)
            or type(commit) is not str or not _SHA.fullmatch(commit) or commit == "0" * 40
            or type(expected) is not str or not _SHA.fullmatch(expected)):
        raise WorkspaceError("git_push_binding_invalid")


# Dev62: branches of other projects' own repositories (main, release/1.2, work/x ...). Owner-approved per push unless a
# routine work/ or test/ branch; never refs outside refs/heads/.
_PUBLISH_REF = re.compile(r"(?!.*\.\.)(?!.*\.lock(?:/|\Z))(?!.*\.(?:/|\Z))"
                          r"[A-Za-z0-9][A-Za-z0-9._-]{0,62}(?:/[A-Za-z0-9][A-Za-z0-9._-]{0,62}){0,3}\Z")


def validate_publish(branch, commit, expected):
    if (type(branch) is not str or not _PUBLISH_REF.fullmatch(branch) or branch == "HEAD"
            or type(commit) is not str or not _SHA.fullmatch(commit) or commit == "0" * 40
            or type(expected) is not str or not _SHA.fullmatch(expected)):
        raise WorkspaceError("git_push_binding_invalid")


def publish_folder(name):
    """Dev62: a folder whose history may be exported for publishing to its own registered destination: an
    assistant's private checkout of a generic project (where generic projects' Git history lives; never StyNpilot's or
    DeckPlay's, which keep their own release and publication flows)."""
    return generic_project(name) is not None


def read_bundle(commit, digest, stream):
    if not _SHA.fullmatch(commit) or not re.fullmatch(r"[a-f0-9]{64}", digest):
        raise WorkspaceError("checkout_binding_invalid")
    data = stream.read(BUNDLE_LIMIT + 1)
    if not 0 < len(data) <= BUNDLE_LIMIT or hashlib.sha256(data).hexdigest() != digest:
        raise WorkspaceError("checkout_bundle_digest_mismatch")
    return data


def validate(recipe, args, workspace):
    if recipe == INIT:
        if generic_project(Path(workspace).name) is None:
            raise WorkspaceError("git_workspace_not_bound")
        if len(args) != 1 or not _REF.fullmatch(args[0]):
            raise WorkspaceError("git_request_invalid")
        return
    if recipe in READ_RECIPES:
        if local_origin(Path(workspace).name) is None:
            raise WorkspaceError("git_workspace_not_bound")
        count = 2 if recipe == SHOW else 4
        if len(args) != count or any(not _SHA.fullmatch(sha) for sha in args[:-1]):
            raise WorkspaceError("git_request_invalid")
        path = args[-1]
        if (not (parts := parts_of(path)) or path != "/".join(parts)
                or "review_inputs" in parts):
            raise WorkspaceError("git_path_invalid")
        return
    fixed_count = {BRANCH: 2, SWITCH: 3, FAST_FORWARD: 3}
    valid_count = len(args) == fixed_count[recipe] if recipe in fixed_count else recipe == COMMIT and 4 <= len(args) <= MAX_COMMIT_FILES + 3
    if local_origin(Path(workspace).name) is None:
        raise WorkspaceError("git_workspace_not_bound")
    if not valid_count or not _REF.fullmatch(args[0]) or not _SHA.fullmatch(args[1]):
        raise WorkspaceError("git_request_invalid")
    if recipe in (SWITCH, FAST_FORWARD) and not _SHA.fullmatch(args[2]):
        raise WorkspaceError("git_request_invalid")
    if recipe == COMMIT:
        message, *paths = args[2:]
        if not message.strip() or message.startswith("-") or len(set(paths)) != len(paths):
            raise WorkspaceError("git_request_invalid")
        for path in paths:
            if (not (parts := parts_of(path)) or path != "/".join(parts)
                    or "review_inputs" in parts):
                raise WorkspaceError("git_path_invalid")


def _reference_guard(expected, ref, *, fast_forward):
    """The reference-transaction hook text: the transaction may update exactly ``ref`` from ``expected`` (plus Git's
    own AUTO_MERGE/ORIG_HEAD bookkeeping, and HEAD only as the identical update of that same branch)."""
    return (
        "#!/usr/bin/python3 -I\n"
        "import sys\n"
        "if sys.argv[1] != 'prepared':\n"
        "    raise SystemExit(0)\n"
        "entry = sys.stdin.read(4097).split()\n"
        "if entry == ['0' * 40, '0' * 40, 'AUTO_MERGE']:\n"
        "    raise SystemExit(0)\n"
        f"if {fast_forward!r} and len(entry) == 3 and "
        f"entry[1:] == [{expected!r}, 'ORIG_HEAD']:\n"
        "    raise SystemExit(0)\n"
        # Some Git versions (seen with 2.43) also list HEAD in the same transaction when they update the checked-out
        # branch through it. Accepted ONLY as the identical update of the same branch (same old and new commit), never alone.
        "if len(entry) == 6 and entry[3:5] == entry[0:2] and sorted([entry[2], entry[5]]) == "
        f"sorted(['HEAD', {ref!r}]):\n"
        "    entry = entry[0:2] + [" + repr(ref) + "]\n"
        "raise SystemExit(0 if len(entry) == 3 and "
        f"entry[0] == {expected!r} and entry[2] == {ref!r} else 1)\n"
    )


def _init_local(folder, branch):
    """Dev56: create the local-only repository of an EMPTY generic project folder: ``git init`` on ``branch``, the
    local-only origin marker, and one empty first commit so every later recipe has an exact HEAD to bind to."""
    if os.path.lexists(folder / ".git"):
        raise WorkspaceError("git_checkout_exists")
    if any(True for _ in os.scandir(folder)):
        raise WorkspaceError("git_init_requires_empty_folder")
    base = ["/usr/bin/git", "--no-pager", "-c", "safe.directory=" + str(folder), "-c", "core.hooksPath=/dev/null",
            "-c", "core.fsmonitor=false", "-c", "protocol.allow=never", "-c", "commit.gpgSign=false",
            "-c", "init.templateDir=", "-c", "user.name=StyNpilot workspace", "-c", "user.email=workspace@stynpilot.invalid"]

    def git(*argv):
        result = subprocess.run(base + list(argv), cwd=folder, env=_ENV, stdin=subprocess.DEVNULL,
                                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=20, check=False)
        if result.returncode != 0:
            raise WorkspaceError("git_operation_refused")
        return result.stdout
    git("init", "-q", "-b", branch, ".")
    git("config", "--local", "remote.origin.url", local_origin(folder.name))
    git("commit", "-q", "--allow-empty", "-m", "Start " + generic_project(folder.name) + " workspace")
    return git("rev-parse", "HEAD").strip().decode("ascii")


def run(recipe, args, folder):
    if recipe in (FETCH, EXPORT):
        # Network fetch stays StyNpilot-only. An approved export (a bundle of one exact local branch, no network) may
        # also come from the DeckPlay workspace, for the separately approved, ancestry-preserving DeckPlay publication.
        allowed = (WORKSPACE, DECKPLAY_WORKSPACE) if recipe == EXPORT else (WORKSPACE,)
        if (Path(folder).name not in allowed and not (recipe == EXPORT and publish_folder(Path(folder).name))
                or len(args) != 2):
            raise WorkspaceError("git_workspace_not_bound")
    elif recipe == PROMOTE_EXPORT:
        if project_workspaces.project_for(Path(folder).name) is None or len(args) != 3:
            raise WorkspaceError("git_workspace_not_bound")
        validate_push(args[0], args[1], args[2])
        # Built-in projects always send basis..commit onto history the shared checkout has. A generic project has no
        # shared checkout: a teammate starting from nothing may receive the whole history (basis = 40 zeros).
        if args[2] == "0" * 40 and generic_project(Path(folder).name) is None:
            raise WorkspaceError("git_promote_basis_required")
    elif recipe == PROMOTE_IMPORT:
        if (Path(folder).name not in (WORKSPACE, DECKPLAY_WORKSPACE) and generic_project(Path(folder).name) is None
                or len(args) != 4):
            raise WorkspaceError("git_workspace_not_bound")
        validate_push(args[0], args[2], args[1])
    elif recipe == INIT:
        validate(recipe, args, folder)
        return _init_local(Path(folder), args[0])
    else:
        validate(recipe, args, folder)
    branch, expected = args[:2]
    folder = Path(folder)
    metadata = folder / ".git"
    if not stat.S_ISDIR(metadata.lstat().st_mode):
        raise WorkspaceError("git_checkout_required")
    if not stat.S_ISREG((metadata / "config").lstat().st_mode):
        raise WorkspaceError("git_checkout_required")
    if any(os.path.lexists(metadata / name) for name in _IN_PROGRESS):
        raise WorkspaceError("git_operation_in_progress")

    command = [
        "/usr/bin/git", "--no-pager", "--literal-pathspecs",
        "-c", "safe.directory=" + str(folder), "-c", "core.hooksPath=/dev/null",
        "-c", "core.fsmonitor=false", "-c", "protocol.allow=never", "-c", "commit.gpgSign=false",
        "-c", "submodule.recurse=false",
        "-c", "user.name=StyNpilot workspace", "-c", "user.email=workspace@stynpilot.invalid",
        "--git-dir=.git", "--work-tree=.",
    ]

    def git(*argv, hooks=None, complete_history=False):
        config = ["-c", "core.hooksPath=" + str(hooks)] if hooks else []
        env = dict(_ENV, GIT_SHALLOW_FILE="/dev/null") if complete_history else _ENV
        result = subprocess.run(command + config + list(argv), cwd=folder, env=env, stdin=subprocess.DEVNULL,
                                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=20, check=False)
        if result.returncode != 0:
            raise WorkspaceError("git_operation_refused")
        return result.stdout

    config = git("config", "--local", "--no-includes", "--null", "--list").split(b"\0")
    origins = []
    for entry in config[:-1]:
        key, _, value = entry.decode("utf-8").partition("\n")
        if key not in _CONFIG:
            raise WorkspaceError("git_checkout_config_not_supported")
        if key == "remote.origin.url":
            origins.append(value)
    if origins != [local_origin(folder.name)]:
        raise WorkspaceError("git_workspace_origin_mismatch")
    if recipe in READ_RECIPES:
        path = args[-1]
        # An exact local commit must be reachable from an ordinary local branch,
        # not merely an arbitrary dangling object or a private archive.
        def history_text(commit):
            if git("rev-parse", "--verify", commit + "^{commit}").strip() != commit.encode("ascii"):
                raise WorkspaceError("git_target_not_commit")
            if not git("for-each-ref", "--contains", commit, "--format=%(refname)", "refs/heads/").strip():
                raise WorkspaceError("git_history_not_reachable")
            entry = git("ls-tree", "-z", "--full-tree", commit, "--", path)
            fields, sep, name = entry.partition(b"\t")
            bits = fields.split()
            if (not sep or name != path.encode() + b"\0" or len(bits) != 3
                    or bits[0] not in (b"100644", b"100755") or bits[1] != b"blob"):
                raise WorkspaceError("git_history_not_plain_file")
            oid = bits[2].decode("ascii")
            if int(git("cat-file", "-s", oid)) > MAX_HISTORY_TEXT:
                raise WorkspaceError("git_history_file_too_large")
            raw = git("cat-file", "blob", oid)
            if len(raw) > MAX_HISTORY_TEXT or b"\0" in raw:
                raise WorkspaceError("git_history_not_text")
            try:
                return raw.decode("utf-8")
            except UnicodeDecodeError:
                raise WorkspaceError("git_history_not_text") from None

        if recipe == SHOW:
            return history_text(args[0])
        base, ours, theirs = (history_text(sha) for sha in args[:3])
        # The preview uses private temporary files only; no index, ref,
        # workspace, merge state or tracked file is modified.
        with tempfile.TemporaryDirectory(prefix="stynpilot-merge-preview-") as scratch:
            files = [Path(scratch) / name for name in ("ours", "base", "theirs")]
            for target, content in zip(files, (ours, base, theirs)):
                target.write_bytes(content.encode("utf-8"))
            result = subprocess.run(command + ["merge-file", "-p", "-L", "ours", "-L", "base",
                                               "-L", "theirs", *map(str, files)],
                                    cwd=folder, env=_ENV, stdin=subprocess.DEVNULL,
                                    stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                    timeout=20, check=False)
            if not 0 <= result.returncode <= 127 or len(result.stdout) > 4 * MAX_HISTORY_TEXT:
                raise WorkspaceError("git_merge_preview_refused")
            return "conflicts: %d\n" % result.returncode + result.stdout.decode("utf-8")
    if recipe == FETCH:
        commit, digest = args
        data = read_bundle(commit, digest, sys.stdin.buffer)
        with tempfile.TemporaryDirectory(prefix="stynpilot-git-fetch-") as scratch:
            bundle = Path(scratch) / "checkout.bundle"
            bundle.write_bytes(data)
            if git("bundle", "list-heads", str(bundle)).splitlines() != [f"{commit} {BUNDLE_REF}".encode("ascii")]:
                raise WorkspaceError("checkout_commit_mismatch")
            git("bundle", "unbundle", str(bundle))
            if git("rev-parse", "--is-shallow-repository") == b"true\n":
                # Bundles can fill in history for existing shallow roots.
                # Clear Git's boundary only while holding its native lock
                # and only if every reachable object walks without it.
                lock = metadata / "shallow.lock"
                with lock.open("xb"):
                    try:
                        git("rev-list", "--objects", "--quiet", "--all", "HEAD", commit, complete_history=True)
                    except WorkspaceError:
                        pass  # Another shallow root still needs ancestry.
                    else:
                        (metadata / "shallow").unlink()
                    finally:
                        lock.unlink()
        if git("rev-parse", "--verify", commit + "^{commit}").strip() != commit.encode("ascii"):
            raise WorkspaceError("checkout_commit_mismatch")
        ref = VERIFIED_REF_PREFIX + commit
        # Accept a retry of the same immutable ref, and refuse an altered
        # ref without forcing either a protected ref or the current branch.
        found = git("for-each-ref", "--format=%(objectname) %(refname)", ref).splitlines()
        if found != [f"{commit} {ref}".encode("ascii")]:
            git("update-ref", "--no-deref", ref, commit, "0" * 40)
        return commit

    if recipe == PROMOTE_EXPORT:
        commit, basis = args[1], args[2]
        ref = "refs/heads/" + branch
        if git("show-ref", "--verify", "--hash", ref).strip().decode("ascii") != commit:
            raise WorkspaceError("git_promote_commit_mismatch")
        if basis != "0" * 40:
            try:
                git("merge-base", "--is-ancestor", basis, commit)
            except WorkspaceError:
                raise WorkspaceError("git_promote_basis_not_ancestor") from None
        with tempfile.TemporaryDirectory(prefix="stynpilot-git-promote-") as scratch:
            archive = Path(scratch) / "promote.bundle"
            # DeckPlay snapshots may have different root commit IDs even when their
            # reviewed trees are identical. Transfer the isolated history, not any
            # original archive ancestry. The shared worktree is never replaced.
            if project_workspaces.project_for(folder.name) == DECKPLAY_WORKSPACE:
                if git("rev-list", "--max-parents=0", commit).splitlines() != [basis.encode("ascii")]:
                    raise WorkspaceError("git_promote_snapshot_root_required")
                git("bundle", "create", str(archive), ref)
            elif basis == "0" * 40:                          # generic project, whole history (checked above)
                git("bundle", "create", str(archive), ref, complete_history=True)
            else:
                git("bundle", "create", str(archive), ref, "^" + basis)
            if git("bundle", "list-heads", str(archive)).splitlines() != [f"{commit} {ref}".encode("ascii")]:
                raise WorkspaceError("git_promote_commit_mismatch")
            if not 0 < archive.stat().st_size <= BUNDLE_LIMIT:
                raise WorkspaceError("git_promote_bundle_invalid")
            return archive.read_bytes()

    if recipe == PROMOTE_IMPORT:
        expected_old, commit, digest = args[1], args[2], args[3]
        data = read_bundle(commit, digest, sys.stdin.buffer)
        ref = "refs/heads/" + branch
        with tempfile.TemporaryDirectory(prefix="stynpilot-git-promote-") as scratch:
            bundle = Path(scratch) / "promote.bundle"
            bundle.write_bytes(data)
            heads = git("bundle", "list-heads", str(bundle)).splitlines()
            if len(heads) != 1 or not heads[0].startswith(commit.encode("ascii") + b" refs/heads/"):
                raise WorkspaceError("git_promote_commit_mismatch")
            try:
                git("bundle", "verify", "--quiet", str(bundle))
            except WorkspaceError:
                raise WorkspaceError("git_promote_basis_missing") from None
            git("bundle", "unbundle", str(bundle))
        if git("rev-parse", "--verify", commit + "^{commit}").strip() != commit.encode("ascii"):
            raise WorkspaceError("git_promote_commit_mismatch")
        if git("rev-parse", "--symbolic-full-name", "HEAD").strip() == ref.encode("ascii"):
            raise WorkspaceError("git_promote_target_checked_out")
        found = git("for-each-ref", "--format=%(objectname)", ref).strip().decode("ascii") or "0" * 40
        if found != expected_old:
            raise WorkspaceError("git_promote_target_changed")
        if found == commit:
            return commit                                       # an exact retry: nothing to change
        if expected_old != "0" * 40:
            try:
                git("merge-base", "--is-ancestor", expected_old, commit)
            except WorkspaceError:
                raise WorkspaceError("git_promote_not_fast_forward") from None
        git("update-ref", "--no-deref", ref, commit, expected_old)
        return commit

    if recipe == EXPORT:
        (validate_publish if publish_folder(folder.name) else validate_push)(branch, expected, "0" * 40)
        ref = "refs/heads/" + branch
        if git("show-ref", "--verify", "--hash", ref).strip().decode("ascii") != expected:
            raise WorkspaceError("git_push_commit_mismatch")
        if git("rev-parse", "--is-shallow-repository") != b"false\n":
            raise WorkspaceError("git_push_full_history_required")
        with tempfile.TemporaryDirectory(prefix="stynpilot-git-export-") as scratch:
            archive = Path(scratch) / "push.bundle"
            git("bundle", "create", str(archive), ref)
            if git("bundle", "list-heads", str(archive)).splitlines() != [f"{expected} {ref}".encode("ascii")]:
                raise WorkspaceError("git_push_commit_mismatch")
            if not 0 < archive.stat().st_size <= BUNDLE_LIMIT:
                raise WorkspaceError("git_push_bundle_invalid")
            return archive.read_bytes()

    if git("rev-parse", "--verify", "HEAD").strip().decode("ascii") != expected:
        raise WorkspaceError("git_head_changed")

    if recipe == BRANCH:
        git("switch", "--no-track", "--no-recurse-submodules", "--no-overwrite-ignore", "--create", branch, expected)
        return expected

    ref = "refs/heads/" + branch
    if recipe in (SWITCH, FAST_FORWARD):
        target = args[2]
        if git("status", "--porcelain=v1", "-z", "--untracked-files=normal", "--ignore-submodules=none"):
            raise WorkspaceError("git_workspace_dirty")
        if recipe == SWITCH:
            if git("show-ref", "--hash", "--verify", ref).strip().decode("ascii") != target:
                raise WorkspaceError("git_target_changed")
            git("switch", "--no-guess", "--no-recurse-submodules", "--no-overwrite-ignore", "--", branch)
            if git("rev-parse", "--verify", "HEAD").strip().decode("ascii") != target:
                raise WorkspaceError("git_target_changed")
            return target
        if git("symbolic-ref", "--quiet", "HEAD").strip().decode("ascii") != ref:
            raise WorkspaceError("git_work_branch_required")
        if git("rev-parse", "--verify", target + "^{commit}").strip().decode("ascii") != target:
            raise WorkspaceError("git_target_not_commit")
        git("merge-base", "--is-ancestor", expected, target)
        if target == expected:
            return expected
        operation = ("merge", "--ff-only", "--no-autostash", "--no-edit", "--no-overwrite-ignore", target)
    else:
        if git("symbolic-ref", "--quiet", "HEAD").strip().decode("ascii") != ref:
            raise WorkspaceError("git_work_branch_required")
        message, *paths = args[2:]
        added = []
        for path in paths:
            node = folder
            for part in parts_of(path):
                node /= part
                if node.is_symlink():
                    raise WorkspaceError("git_path_invalid")
            exists = node.exists()
            if exists:
                info = node.lstat()
                if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
                    raise WorkspaceError("git_path_invalid")
            indexed = git("ls-files", "--cached", "-z", "--", path)
            if not indexed and exists:
                added.append(path)
            elif indexed != path.encode() + b"\0":
                raise WorkspaceError("git_path_invalid")
        if added:
            # Intent-to-add is Git's recoverable placeholder for an untracked
            # file. It doesn't stage contents or alter unrelated index entries.
            git("add", "--intent-to-add", "--", *added)
        operation = ("commit", "--only", "--no-gpg-sign", "-m", message, "--", *paths)
    # Git invokes this guard while the ref transaction is locked. It
    # stops a native caller's concurrent branch switch or head advance
    # from redirecting the commit after the worker's initial validation.
    with tempfile.TemporaryDirectory(prefix="stynpilot-git-hooks-") as hooks:
        guard = Path(hooks) / "reference-transaction"
        guard.write_text(_reference_guard(expected, ref, fast_forward=recipe == FAST_FORWARD), encoding="ascii")
        guard.chmod(0o700)
        git(*operation, hooks=hooks)
    return git("rev-parse", "--verify", "HEAD").strip().decode("ascii")


def main():
    try:
        result = run(sys.argv[1], sys.argv[2:], Path.cwd())
        if sys.argv[1] in (EXPORT, PROMOTE_EXPORT):
            sys.stdout.buffer.write(result)
        elif sys.argv[1] in READ_RECIPES:
            sys.stdout.write(result)
        else:
            print(result)
    except WorkspaceError as error:
        print(error.code)
        return 1
    except (OSError, ValueError, subprocess.SubprocessError):
        print("git_checkout_unavailable")
        return 1
    return 0
