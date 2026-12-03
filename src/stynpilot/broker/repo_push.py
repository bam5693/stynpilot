"""Root admission and isolated native Git transport for an approved work ref."""
from __future__ import annotations

from pathlib import Path
import re
import secrets
import subprocess

from .. import repo_git, vault

_ENTRY = ("import sys;sys.pycache_prefix='/usr/lib/stynpilot/.source-only';"
          "sys.path.insert(0,'/usr/lib/stynpilot/lib');"
          "from stynpilot.repo_push import main;raise SystemExit(main())")
_ENV = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"}


# Also the approval page's browser-side check (valid JavaScript), so both sides accept exactly the same text.
TOKEN_PATTERN = r"^github_pat_[A-Za-z0-9_]{20,244}$"


def credential_digest(token):
    # Only the dedicated phone flow may add credentials, and it accepts
    # fine-grained GitHub PATs rather than broad classic tokens.
    if type(token) is not str or not re.fullmatch(TOKEN_PATTERN, token):
        raise repo_git.WorkspaceError("repository_credential_invalid")
    import hashlib
    return hashlib.sha256(token.encode("ascii")).hexdigest()


class Transport:
    def __init__(self, state, run=subprocess.run):
        self.credential = Path(state) / "repository-github-token"
        # Dev40: DeckPlay's canonical repository is GitHub; its fine-grained token (this one repository only) is a
        # separate file, so neither repository's credential can ever push to the other.
        self.deckplay_credential = Path(state) / "repository-github-deckplay-token"
        self.run = run

    def credential_for(self, name):
        return {"stynpilot": self.credential, "deckplay-hq": self.deckplay_credential}[name]

    def ready(self, name="stynpilot"):
        try:
            data = vault._read_private(self.credential_for(name), 256)
            return re.fullmatch(rb"[A-Za-z0-9_]{20,255}\n?", data) is not None
        except (OSError, vault.VaultError):
            return False

    def publish(self, bundle, branch, commit, expected):
        repo_git.validate_push(branch, commit, expected)
        if not self.ready():
            raise repo_git.WorkspaceError("git_push_credential_unavailable")
        self._sandboxed(bundle, "github", self.credential, [branch, commit, expected])

    def publish_deckplay(self, bundle, branch, commit, expected, tree, parent, anchor_ref, token=None, *,
                         destination="github"):
        """The owner-approved DeckPlay publication, in the same sandbox: one non-force fast-forward of an exact reviewed
        tree on its original parent (checked again inside by repo_push.DeckPlayPublication). ``github`` (canonical)
        uses the separate DeckPlay GitHub credential; ``gitlab`` (kept for other projects and mirroring) passes a
        live-validated token that exists on disk only as a root-private file for the life of this one push."""
        from . import gitlab_service
        repo_git.validate_push(branch, commit, expected)
        if destination == "github":
            if token is not None or not self.ready("deckplay-hq"):
                raise repo_git.WorkspaceError("git_push_credential_unavailable")
            self._sandboxed(bundle, "github-deckplay", self.deckplay_credential,
                            ["deckplay", "github", branch, commit, expected, tree, parent, anchor_ref])
            return
        if destination != "gitlab":
            raise repo_git.WorkspaceError("deckplay_publication_binding_invalid")
        gitlab_service.digest(token)
        state = self.credential.parent
        name = "deckplay-publish-" + secrets.token_hex(12)
        vault._write_atomic(state, name, token.encode("ascii") + b"\n")
        try:
            self._sandboxed(bundle, "gitlab", state / name,
                            ["deckplay", "gitlab", branch, commit, expected, tree, parent, anchor_ref])
        finally:
            try:
                (state / name).unlink()
            except FileNotFoundError:
                pass

    def publish_project(self, bundle, data, branch, commit, expected):
        """Dev62: one owner-approved push of another project to its registered destination. The token exists on disk
        only as a root-private file for the life of this one sandboxed push."""
        from . import publishing
        repo_git.validate_publish(branch, commit, expected)
        if publishing.check_url(data["provider"], data["url"]) != data["url"]:
            raise repo_git.WorkspaceError("git_push_binding_invalid")
        state = self.credential.parent
        name = "project-publish-" + secrets.token_hex(12)
        vault._write_atomic(state, name, data["token"].encode("ascii") + b"\n")
        try:
            self._sandboxed(bundle, "publish", state / name,
                            ["project", data["provider"], data["url"], branch, commit, expected],
                            loopback_only=data["provider"] == publishing.LOCAL)
        finally:
            try:
                (state / name).unlink()
            except FileNotFoundError:
                pass

    def fetch_project(self, data, branch):
        """Dev62: one branch of a project's registered repository as (commit, full-history bundle)."""
        from . import publishing
        repo_git.validate_publish(branch, "1" * 40, "0" * 40)
        if publishing.check_url(data["provider"], data["url"]) != data["url"]:
            raise repo_git.WorkspaceError("git_fetch_binding_invalid")
        state = self.credential.parent
        name = "project-fetch-" + secrets.token_hex(12)
        vault._write_atomic(state, name, data["token"].encode("ascii") + b"\n")
        try:
            out = self._sandboxed(bundle=b"", credential_name="publish", credential_path=state / name,
                                  arguments=["fetch", data["provider"], data["url"], branch], capture=True,
                                  seconds=660, loopback_only=data["provider"] == publishing.LOCAL)
        finally:
            try:
                (state / name).unlink()
            except FileNotFoundError:
                pass
        head, sep, bundle = out.partition(b"\n")
        if not sep or not re.fullmatch(rb"[0-9a-f]{40}", head) or not 0 < len(bundle) <= repo_git.BUNDLE_LIMIT:
            raise repo_git.WorkspaceError("git_fetch_outcome_unverified")
        return head.decode("ascii"), bundle

    _MIRROR_ENTRY = ("import sys;sys.pycache_prefix='/usr/lib/stynpilot/.source-only';"
                     "sys.path.insert(0,'/usr/lib/stynpilot/lib');"
                     "from stynpilot.repo_mirror import main;raise SystemExit(main())")

    def mirror(self, request, credentials):
        """GitHub -> GitLab -> Pi mirroring (repo_mirror.py) in the same kind of sandbox, with more time and room for a
        full-history fetch. ``credentials`` maps github/gitlab/pi to root-private files. Returns the sandbox's JSON."""
        import json
        unit = "stynpilot-repo-mirror-" + secrets.token_hex(12)
        properties = (
            "DynamicUser=yes", "ProtectSystem=strict", "ProtectHome=yes", "PrivateDevices=yes",
            "NoNewPrivileges=yes", "ProtectControlGroups=yes", "ProtectKernelTunables=yes",
            "RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6", "UMask=0077", "KillMode=control-group",
            "TimeoutStartSec=10s", "TimeoutStopSec=5s", "RuntimeMaxSec=900s", "MemoryMax=3G", "MemorySwapMax=0",
            "TasksMax=64", "CPUQuota=200%", "LimitCORE=0", "LimitFSIZE=1G",
            "TemporaryFileSystem=/tmp:rw,nosuid,nodev,size=2G",
            "InaccessiblePaths=-/var/lib/stynpilot-installer -/run/stynpilot",
            *("LoadCredential=%s:%s" % (name, path) for name, path in sorted(credentials.items())),
        )
        if not set(credentials) <= {"github", "gitlab", "pi"} or "github" not in credentials:
            raise repo_git.WorkspaceError("mirror_request_invalid")
        command = ["/usr/bin/systemd-run", "--pipe", "--wait", "--quiet", "--collect", "--service-type=exec", "--unit=" + unit]
        command.extend("--property=" + prop for prop in properties)
        command.extend(["--", "/usr/bin/python3", "-IB", "-c", self._MIRROR_ENTRY])
        try:
            result = self.run(command, input=json.dumps(request).encode(), env=_ENV, timeout=910,
                              stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, check=False)
        except (OSError, subprocess.SubprocessError):
            try:
                self.run(["/usr/bin/systemctl", "stop", unit + ".service"], env=_ENV, timeout=8,
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)
            except (OSError, subprocess.SubprocessError):
                pass
            return {"ok": False, "error": "mirror_outcome_unverified", "destinations": {}, "unverified": True}
        try:
            out = json.loads(result.stdout.decode("utf-8").strip().splitlines()[-1])
        except (ValueError, IndexError, UnicodeDecodeError):
            out = None
        if result.returncode or type(out) is not dict or type(out.get("ok")) is not bool:
            return {"ok": False, "error": "mirror_outcome_unverified", "destinations": {}, "unverified": True}
        return out

    def loopback_check(self):
        """Dev64: run the forgejo-local sandbox with NO credential and only its confinement gate (repo_push.loopback_gate):
        this computer's Forgejo answers on 127.0.0.1:3000 and non-loopback IPv4/IPv6 sends are refused by the attached
        address filter. Note: the filter allows every loopback port; the exact Forgejo URL is enforced separately."""
        from . import publishing
        try:
            self._sandboxed(b"", None, None, ["probe"], loopback_only=True)
        except repo_git.WorkspaceError:
            return {"ok": False, "error": "local_forgejo_confinement_unverified", "url_prefix": publishing.LOCAL_ORIGIN}
        return {"ok": True, "url_prefix": publishing.LOCAL_ORIGIN, "reachable": True, "non_loopback_blocked": True,
                "scope": "all loopback ports; pushes still go only to the exact registered Forgejo URL"}

    def _sandboxed(self, bundle, credential_name, credential_path, arguments, *, capture=False, seconds=130,
                   loopback_only=False):
        """``capture``/``seconds``: Dev62 fetches return their bundle on stdout and may take longer (bigger limits).
        ``loopback_only``: Dev64 local Forgejo: the sandbox may reach this computer's loopback addresses and nothing else."""
        unit = "stynpilot-repo-push-" + secrets.token_hex(12)
        big = seconds > 130
        properties = (
            "DynamicUser=yes", "ProtectSystem=strict", "ProtectHome=yes", "PrivateDevices=yes",
            "NoNewPrivileges=yes", "ProtectControlGroups=yes", "ProtectKernelTunables=yes",
            "RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6", "UMask=0077", "KillMode=control-group",
            "TimeoutStartSec=10s", "TimeoutStopSec=5s", "RuntimeMaxSec=%ds" % seconds,
            "MemoryMax=%s" % ("2G" if big else "1G"), "MemorySwapMax=0", "TasksMax=32", "CPUQuota=200%", "LimitCORE=0",
            "LimitFSIZE=%s" % ("1G" if big else "64M"),
            "TemporaryFileSystem=/tmp:rw,nosuid,nodev,size=%s" % ("2G" if big else "128M"),
            "InaccessiblePaths=-/var/lib/stynpilot-installer -/run/stynpilot",
        ) + (("LoadCredential=%s:%s" % (credential_name, credential_path),) if credential_name else ()) \
          + (("IPAddressDeny=any", "IPAddressAllow=localhost") if loopback_only else ())
        command = ["/usr/bin/systemd-run", "--pipe", "--wait", "--quiet", "--collect", "--service-type=exec", "--unit=" + unit]
        command.extend("--property=" + prop for prop in properties)
        command.extend(["--", "/usr/bin/python3", "-IB", "-c", _ENTRY, *arguments])
        try:
            result = self.run(command, input=bundle, env=_ENV, timeout=seconds + 10,
                              stdout=subprocess.PIPE if capture else subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                              check=False)
        except (OSError, subprocess.SubprocessError):
            try:
                self.run(["/usr/bin/systemctl", "stop", unit + ".service"], env=_ENV, timeout=8,
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)
            except (OSError, subprocess.SubprocessError):
                pass
            raise repo_git.WorkspaceError("git_push_outcome_unverified") from None
        if result.returncode:
            raise repo_git.WorkspaceError("git_push_refused_or_unverified")
        return result.stdout if capture else None
