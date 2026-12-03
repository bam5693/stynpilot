"""Single exact ref update from a clean, separate Git transport workspace."""
from __future__ import annotations

import base64
from dataclasses import dataclass
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

from . import repo_archive, repo_git
from .broker import gitlab_service

ZERO = "0" * 40


@dataclass(frozen=True)
class DeckPlayPublication:
    """Exact reviewed transplant and an advertised ref containing its parent."""

    tree: str
    parent: str
    anchor_ref: str

    def validate(self, branch, destination):
        if (not re.fullmatch(r"(?:work|test)/stynpilot-[a-z0-9][a-z0-9_-]{0,47}", branch)
                or not all(type(value) is str and repo_archive.OID.fullmatch(value) and value != ZERO
                           for value in (self.tree, self.parent))
                or type(self.anchor_ref) is not str or not self.anchor_ref.startswith("refs/heads/")
                or not repo_archive._ref_name(self.anchor_ref) or self.anchor_ref == destination):
            raise repo_git.WorkspaceError("deckplay_publication_binding_invalid")

    def verify(self, git, commit, remote):
        parent, tree = self.parent.encode("ascii"), self.tree.encode("ascii")
        if (git("rev-list", "--parents", "-n", "1", commit).split() != [commit.encode("ascii"), parent]
                or git("rev-parse", commit + "^{tree}").strip() != tree):
            raise repo_git.WorkspaceError("deckplay_publication_provenance_changed")
        changed = git("diff-tree", "--no-commit-id", "--name-only", "-r", "-z", self.parent, commit).split(b"\0")
        if any(path.startswith((b".github/", b".gitlab/")) or path in (b".gitlab-ci.yml", b".gitmodules") for path in changed):
            raise repo_git.WorkspaceError("deckplay_publication_configuration_changed")
        anchor = git("ls-remote", "--refs", "--", remote, self.anchor_ref).splitlines()
        if anchor != [parent + b"\t" + self.anchor_ref.encode("ascii")]:
            raise repo_git.WorkspaceError("deckplay_publication_anchor_changed")


def push_bundle(bundle, branch, commit, expected, token, *, remote=repo_git.ORIGIN, deckplay=None, project=None):
    """Native Git validates ancestry and its receive-pack protocol checks old ref state.

    ``project``: Dev62, an owner-registered destination of another project: ``(provider, user)`` for the exact
    remote URL the installer re-validated (publishing.check_url) and passed on the command line."""
    (repo_git.validate_push if project is None else repo_git.validate_publish)(branch, commit, expected)
    if not 0 < len(bundle) <= repo_git.BUNDLE_LIMIT:
        raise repo_git.WorkspaceError("git_push_bundle_invalid")
    if project is not None:
        from .broker import publishing
        provider, user = project
        try:
            exact = publishing.check_url(provider, remote)
        except publishing.PublishRefused:
            exact = None
        if (provider not in publishing.PROVIDERS or user != publishing.PROVIDERS[provider][2] or exact != remote
                or remote in (repo_git.ORIGIN, repo_git.DECKPLAY_ORIGIN, gitlab_service.ORIGIN)
                or not re.fullmatch(publishing.PROVIDERS[provider][1], token) or deckplay is not None):
            raise repo_git.WorkspaceError("git_push_binding_invalid")
    github = remote in (repo_git.ORIGIN, repo_git.DECKPLAY_ORIGIN)
    if github and not re.fullmatch(r"[A-Za-z0-9_]{20,255}", token):
        raise repo_git.WorkspaceError("git_push_credential_unavailable")
    ref = "refs/heads/" + branch
    if remote in (gitlab_service.ORIGIN, repo_git.DECKPLAY_ORIGIN) and not isinstance(deckplay, DeckPlayPublication):
        raise repo_git.WorkspaceError("deckplay_publication_binding_invalid")      # DeckPlay only ever as a publication
    if remote == repo_git.ORIGIN and deckplay is not None:
        raise repo_git.WorkspaceError("deckplay_publication_binding_invalid")
    if remote == gitlab_service.ORIGIN:
        gitlab_service.digest(token)
    if deckplay is not None:
        deckplay.validate(branch, ref)
    with tempfile.TemporaryDirectory(prefix="stynpilot-push-") as scratch:
        folder = Path(scratch)
        archive = folder / "checkout.bundle"
        archive.write_bytes(bundle)
        hooks = folder / "hooks"
        hooks.mkdir()
        guard = hooks / "pre-push"
        guard.write_text(
            "#!/usr/bin/python3 -I\n"
            "import sys\n"
            "entry = sys.stdin.read(4097).split()\n"
            f"raise SystemExit(0 if entry == [{ref!r}, {commit!r}, {ref!r}, {expected!r}] else 1)\n",
            encoding="ascii",
        )
        guard.chmod(0o700)
        repository = folder / "transport.git"
        commands = [
            "/usr/bin/git", "-c", "core.hooksPath=/dev/null", "-c", "protocol.allow=never",
            "-c", "protocol.file.allow=always",
        ]

        def git(*args):
            return subprocess.run(commands + list(args), cwd=folder, env=repo_git._ENV,
                                  stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                  stderr=subprocess.DEVNULL, timeout=30, check=True).stdout

        git("init", "--bare", "--quiet", "--template=", str(repository))
        commands.extend(["--git-dir=" + str(repository)])
        if git("bundle", "list-heads", str(archive)).splitlines() != [f"{commit} {ref}".encode("ascii")]:
            raise repo_git.WorkspaceError("git_push_commit_mismatch")
        git("fetch", "--no-tags", "--no-recurse-submodules", "--no-auto-maintenance", "--",
            str(archive), ref + ":" + ref)
        # The transport always uses a full-history bundle and a fresh bare
        # repository. It has no workspace hooks, config, files or credentials.
        if git("rev-parse", "--verify", ref + "^{commit}").strip() != commit.encode("ascii"):
            raise repo_git.WorkspaceError("git_push_commit_mismatch")
        if remote in (repo_git.ORIGIN, repo_git.DECKPLAY_ORIGIN, gitlab_service.ORIGIN) or project is not None:
            username = project[1] if project is not None else "x-access-token" if github else "oauth2"
            auth = base64.b64encode((username + ":" + token).encode("ascii")).decode("ascii")
            auth_config = folder / "auth.conf"
            fd = os.open(auth_config, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
            with os.fdopen(fd, "w", encoding="ascii") as config:
                config.write('[http "' + remote + '"]\n\textraHeader = Authorization: Basic ' + auth + '\n')
            commands.extend(["-c", "protocol.https.allow=always", "-c", "protocol.file.allow=never",
                             "-c", "http.followRedirects=false", "-c", "credential.helper=",
                             "-c", "include.path=" + str(auth_config)])
            if project is not None and project[0] == publishing.LOCAL:
                commands.extend(["-c", "protocol.http.allow=always"])     # Dev64: loopback Forgejo only (checked above)
        def remote_head():
            entries = git("ls-remote", "--refs", "--", remote, ref).splitlines()
            if not entries:
                return ZERO
            if len(entries) != 1:
                raise repo_git.WorkspaceError("git_push_remote_changed")
            object_id, sep, remote_ref = entries[0].partition(b"\t")
            if not sep or remote_ref != ref.encode("ascii") or not re.fullmatch(rb"[0-9a-f]{40}", object_id):
                raise repo_git.WorkspaceError("git_push_remote_changed")
            return object_id.decode("ascii")

        current = remote_head()
        if deckplay is not None:
            deckplay.verify(git, commit, remote)
        if current == commit:
            return
        if current != expected:
            raise repo_git.WorkspaceError("git_push_remote_changed")
        # The pre-push hook checks the actual push advertisement. Native push
        # then enforces fast-forward and receive-pack performs old-OID CAS.
        push_options = ("--push-option=ci.skip",) if remote == gitlab_service.ORIGIN else ()
        git("-c", "core.hooksPath=" + str(hooks), "push", "--porcelain", *push_options,
            "--no-follow-tags", "--recurse-submodules=no", "--", remote, ref + ":" + ref)
        if remote_head() != commit:
            raise repo_git.WorkspaceError("git_push_outcome_unverified")


def fetch_bundle(provider, remote, branch, token):
    """Dev62: one branch of an owner-registered repository, as a full-history bundle (no workspace, no hooks, no
    config, no credentials kept). Returns (commit, bundle bytes)."""
    from .broker import publishing
    try:
        exact = publishing.check_url(provider, remote)
    except publishing.PublishRefused:
        exact = None
    if (exact != remote or not re.fullmatch(publishing.PROVIDERS[provider][1], token)
            or remote in (repo_git.ORIGIN, repo_git.DECKPLAY_ORIGIN, gitlab_service.ORIGIN)):
        raise repo_git.WorkspaceError("git_fetch_binding_invalid")
    repo_git.validate_publish(branch, "1" * 40, ZERO)
    ref = "refs/heads/" + branch
    with tempfile.TemporaryDirectory(prefix="stynpilot-fetch-") as scratch:
        folder = Path(scratch)
        repository = folder / "transport.git"
        auth = base64.b64encode((publishing.PROVIDERS[provider][2] + ":" + token).encode("ascii")).decode("ascii")
        auth_config = folder / "auth.conf"
        fd = os.open(auth_config, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "w", encoding="ascii") as config:
            config.write('[http "' + remote + '"]\n\textraHeader = Authorization: Basic ' + auth + '\n')
        commands = ["/usr/bin/git", "-c", "core.hooksPath=/dev/null", "-c", "protocol.allow=never",
                    "-c", "protocol.https.allow=always", "-c", "http.followRedirects=false", "-c", "credential.helper=",
                    "-c", "include.path=" + str(auth_config)]
        if provider == publishing.LOCAL:
            commands.extend(["-c", "protocol.http.allow=always"])         # Dev64: loopback Forgejo only (checked above)

        def git(*args, timeout=120):
            return subprocess.run(commands + list(args), cwd=folder, env=repo_git._ENV, stdin=subprocess.DEVNULL,
                                  stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=timeout,
                                  check=True).stdout

        git("init", "--bare", "--quiet", "--template=", str(repository))
        commands.append("--git-dir=" + str(repository))
        git("fetch", "--no-tags", "--no-recurse-submodules", "--no-auto-maintenance", "--", remote,
            ref + ":" + ref, timeout=600)
        commit = git("rev-parse", "--verify", ref + "^{commit}").strip().decode("ascii")
        if not re.fullmatch(r"[0-9a-f]{40}", commit):
            raise repo_git.WorkspaceError("git_fetch_outcome_unverified")
        archive = folder / "fetch.bundle"
        git("bundle", "create", str(archive), ref, timeout=600)
        if not 0 < archive.stat().st_size <= repo_git.BUNDLE_LIMIT:
            raise repo_git.WorkspaceError("git_fetch_too_large")
        return commit, archive.read_bytes()


def loopback_gate():
    """Dev64: runs FIRST in the forgejo-local sandbox, before its token is read. Fail closed unless (1) this computer's
    Forgejo accepts a TCP connection on 127.0.0.1:3000 and (2) a non-loopback send is DENIED: an empty UDP datagram to
    a documentation address (192.0.2.1, carries nothing) must fail with EPERM. That is evidence of the unit's address
    filter (systemd ignores IPAddressDeny silently without cgroup eBPF, and then the send succeeds or fails with a
    routing error, both refused here); it is not a proof of which mechanism denied it, and this unprivileged sandbox
    cannot inspect the attached programs. IPv6 must be denied the same way, or the IPv6 family must be unsupported in
    this kernel; "no IPv6 route right now" only describes current reachability and is accepted as such."""
    import errno
    import socket
    try:
        with socket.create_connection(("127.0.0.1", 3000), timeout=5):
            pass
    except OSError:
        raise repo_git.WorkspaceError("local_forgejo_unreachable") from None
    for family, address in ((socket.AF_INET, ("192.0.2.1", 9)), (socket.AF_INET6, ("2001:db8::1", 9, 0, 0))):
        try:
            probe = socket.socket(family, socket.SOCK_DGRAM)
        except OSError as error:
            if family == socket.AF_INET6 and error.errno in (errno.EAFNOSUPPORT, errno.EPROTONOSUPPORT):
                continue                                          # no IPv6 in this kernel: nothing to reach
            raise repo_git.WorkspaceError("local_forgejo_confinement_unverified") from None   # e.g. out of resources
        with probe:
            try:
                probe.sendto(b"", address)
            except OSError as error:
                if error.errno == errno.EPERM:
                    continue                                      # refused by the attached filter
                if family == socket.AF_INET6 and error.errno in (errno.ENETUNREACH, errno.EHOSTUNREACH,
                                                                 errno.EADDRNOTAVAIL, errno.EAFNOSUPPORT):
                    continue
                raise repo_git.WorkspaceError("local_forgejo_confinement_unverified") from None
            raise repo_git.WorkspaceError("local_forgejo_confinement_unverified")   # it left: not confined


def main():
    try:
        if sys.argv[1:] == ["probe"]:
            loopback_gate()                                       # Dev64 readiness: no credential in this unit
            return 0
        if sys.argv[1:2] == ["deckplay"]:
            # Owner-approved DeckPlay publication: exact reviewed tree/parent/anchor (DeckPlayPublication), to the
            # canonical GitHub repository or (other projects, mirroring) the GitLab project. Fixed remote per word.
            destination, branch, commit, expected, tree, parent, anchor = sys.argv[2:]
            remote, name = {"github": (repo_git.DECKPLAY_ORIGIN, "github-deckplay"),
                            "gitlab": (gitlab_service.ORIGIN, "gitlab")}[destination]
            token = (Path(os.environ["CREDENTIALS_DIRECTORY"]) / name).read_text("ascii").strip()
            push_bundle(sys.stdin.buffer.read(repo_git.BUNDLE_LIMIT + 1), branch, commit, expected, token,
                        remote=remote, deckplay=DeckPlayPublication(tree, parent, anchor))
            return 0
        if sys.argv[1:2] == ["fetch"]:
            # Dev62: read one branch of an owner-registered repository for a project import/sync.
            provider, remote, branch = sys.argv[2:]
            if provider == "forgejo-local":
                loopback_gate()
            token = (Path(os.environ["CREDENTIALS_DIRECTORY"]) / "publish").read_text("ascii").strip()
            commit, bundle = fetch_bundle(provider, remote, branch, token)
            sys.stdout.buffer.write(commit.encode("ascii") + b"\n" + bundle)
            sys.stdout.buffer.flush()
            return 0
        if sys.argv[1:2] == ["project"]:
            # Dev62: an owner-registered destination of another project (publishing.py), one exact push.
            from .broker import publishing
            provider, remote, branch, commit, expected = sys.argv[2:]
            if provider == publishing.LOCAL:
                loopback_gate()
            token = (Path(os.environ["CREDENTIALS_DIRECTORY"]) / "publish").read_text("ascii").strip()
            push_bundle(sys.stdin.buffer.read(repo_git.BUNDLE_LIMIT + 1), branch, commit, expected, token,
                        remote=remote, project=(provider, publishing.PROVIDERS[provider][2]))
            return 0
        branch, commit, expected = sys.argv[1:]
        token = (Path(os.environ["CREDENTIALS_DIRECTORY"]) / "github").read_text("ascii").strip()
        push_bundle(sys.stdin.buffer.read(repo_git.BUNDLE_LIMIT + 1), branch, commit, expected, token)
    except (KeyError, ValueError, OSError, subprocess.SubprocessError, repo_git.WorkspaceError):
        return 1
    return 0
