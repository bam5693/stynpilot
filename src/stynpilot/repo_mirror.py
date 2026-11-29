"""DeckPlay repository mirroring, GitHub (canonical) -> GitLab mirror -> Raspberry Pi mirror/backup (Dev40).

Runs inside the same root-launched, DynamicUser systemd sandbox as pushes (broker/repo_push.Transport). Credentials
arrive only as systemd credentials; nothing here is chosen by an AI except which already-planned refs to include.

Rules, enforced here and again by the installer that launches this:
- The source is always the canonical GitHub repository, fetched fresh with full history. Every approved ref must
  still point at its approved commit there.
- Destinations only receive creations and fast-forwards, by a NON-forced native push; a pre-push hook checks that the
  remote state the push actually sees is exactly the approved old value. No deletions, no forced updates, no
  rewriting. A destination ref that diverged from GitHub is reported and left alone (the owner decides).
- Each destination is pushed atomically (all approved refs or none) and read back afterwards.
"""
from __future__ import annotations

import base64
import json
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

from . import repo_git
from .broker import gitlab_service

ZERO = "0" * 40
MAX_REFS = 512
REF = re.compile(r"refs/(?:heads|tags)/[A-Za-z0-9._/-]{1,200}\Z")
OID = re.compile(r"[0-9a-f]{40}\Z")
PI_URL = re.compile(r"https://[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+(:[0-9]{2,5})?"
                    r"/[A-Za-z0-9._-]{1,64}/[A-Za-z0-9._-]{1,96}\.git\Z")
DESTINATIONS = ("gitlab", "pi")
ALLOW_FILE = False                      # tests only (local bare repositories stand in for the three servers)
USERNAMES = {"github": "x-access-token", "gitlab": "oauth2", "pi": "stynpilot-mirror"}


class MirrorError(Exception):
    def __init__(self, code):
        super().__init__(code)
        self.code = code


def remotes(pi_url):
    found = {"github": repo_git.DECKPLAY_ORIGIN, "gitlab": gitlab_service.ORIGIN}
    if pi_url is not None:
        if type(pi_url) is not str or not PI_URL.fullmatch(pi_url) or "--" in pi_url:
            raise MirrorError("mirror_destination_invalid")
        found["pi"] = pi_url
    return found


def valid_refs(refs):
    return (type(refs) is dict and 0 < len(refs) <= MAX_REFS
            and all(type(r) is str and REF.fullmatch(r) and ".." not in r and not r.endswith((".lock", "/"))
                    and type(o) is str and OID.fullmatch(o) and o != ZERO for r, o in refs.items()))


class Git:
    def __init__(self, folder, urls, tokens):
        self.folder, self.repository = Path(folder), Path(folder) / "mirror.git"
        self.base = ["/usr/bin/git", "-c", "core.hooksPath=/dev/null", "-c", "protocol.allow=never",
                     "-c", "protocol.https.allow=always", "-c", "http.followRedirects=false", "-c", "credential.helper=",
                     "-c", "transfer.fsckObjects=true", "-c", "submodule.recurse=false"]
        lines = []
        for name, url in urls.items():
            token = tokens.get(name)
            if token:
                auth = base64.b64encode((USERNAMES[name] + ":" + token).encode("ascii")).decode("ascii")
                lines.append('[http "%s"]\n\textraHeader = Authorization: Basic %s\n' % (url, auth))
        config = self.folder / "auth.conf"
        fd = os.open(config, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "w", encoding="ascii") as handle:
            handle.write("".join(lines))
        self.base += ["-c", "include.path=" + str(config)]
        self("init", "--bare", "--quiet", "--template=", str(self.repository), bare=False)

    def __call__(self, *args, bare=True, timeout=300, hooks=None):
        command = list(self.base)
        if ALLOW_FILE:
            command += ["-c", "protocol.file.allow=always"]
        if hooks:
            command += ["-c", "core.hooksPath=" + str(hooks)]
        if bare:
            command.append("--git-dir=" + str(self.repository))
        try:
            return subprocess.run(command + list(args), cwd=self.folder, env=repo_git._ENV, stdin=subprocess.DEVNULL,
                                  stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=timeout,
                                  check=True).stdout
        except subprocess.CalledProcessError:
            raise MirrorError("mirror_git_refused") from None
        except subprocess.TimeoutExpired:
            raise MirrorError("mirror_git_timed_out") from None

    def advertised(self, url):
        found = {}
        for line in self("ls-remote", "--refs", "--", url, "refs/heads/*", "refs/tags/*").splitlines():
            oid, sep, ref = line.decode("ascii").partition("\t")
            if not sep or not OID.fullmatch(oid) or ref in found:
                raise MirrorError("mirror_remote_listing_invalid")
            if REF.fullmatch(ref):
                found[ref] = oid
        if len(found) > MAX_REFS:
            raise MirrorError("mirror_too_many_refs")
        return found

    def fetch_source(self, url, refs):
        """Full-history fetch of exactly these canonical refs, then prove each is the expected commit."""
        specs = ["+%s:%s" % (ref, ref) for ref in sorted(refs)]
        self("fetch", "--no-tags", "--no-recurse-submodules", "--no-auto-maintenance", "--", url, *specs)
        for ref, oid in refs.items():
            if self("rev-parse", "--verify", "--end-of-options", ref).strip().decode() != oid:
                raise MirrorError("mirror_source_changed")

    def has(self, oid):
        try:
            self("cat-file", "-e", oid + "^{commit}")
            return True
        except MirrorError:
            return False

    def ancestor(self, old, new):
        try:
            self("merge-base", "--is-ancestor", old, new)
            return True
        except MirrorError:
            return False


def classify(git, source, current):
    """Per destination: what a fast-forward-only mirror may do for every canonical ref."""
    updates, in_sync, diverged = {}, [], []
    for ref, new in sorted(source.items()):
        old = current.get(ref, ZERO)
        if old == new:
            in_sync.append(ref)
        elif old == ZERO:
            updates[ref] = ZERO
        elif ref.startswith("refs/heads/") and git.has(old) and git.ancestor(old, new):
            updates[ref] = old
        else:
            diverged.append(ref)            # never forced; a moved tag is also divergence
    return {"updates": updates, "in_sync": len(in_sync), "diverged": diverged,
            "destination_only": len(set(current) - set(source))}


def plan(urls, tokens):
    with tempfile.TemporaryDirectory(prefix="stynpilot-mirror-") as scratch:
        git = Git(scratch, urls, tokens)
        source = git.advertised(urls["github"])
        if not source:
            raise MirrorError("mirror_source_empty")
        git.fetch_source(urls["github"], source)
        if git.advertised(urls["github"]) != source:
            raise MirrorError("mirror_source_changed")
        return {"source": source,
                "destinations": {name: classify(git, source, git.advertised(urls[name]))
                                 for name in DESTINATIONS if name in urls}}


def _hook(folder, expected):
    hooks = Path(folder) / "hooks"
    hooks.mkdir()
    guard = hooks / "pre-push"
    wanted = sorted([ref, new, ref, old] for ref, (new, old) in expected.items())
    guard.write_text("#!/usr/bin/python3 -I\nimport sys\n"
                     "lines = sorted(line.split() for line in sys.stdin.read(1 << 20).splitlines() if line.strip())\n"
                     "raise SystemExit(0 if lines == %r else 1)\n" % (wanted,), encoding="ascii")
    guard.chmod(0o700)
    return hooks


class Progress:
    """What actually happened, independent of any error name (review B1). ``started`` gets a destination's name
    BEFORE its push is dispatched; ``done`` gets it only after the read-back proved the exact outcome."""
    def __init__(self):
        self.started, self.done = [], {}

    def report(self):
        return {"pushes_started": list(self.started), "destinations": dict(self.done)}


def sync(urls, tokens, refs, expected, progress=None):
    """Push the approved creations/fast-forwards to each approved destination, in order. Returns per destination
    ``pushed`` or ``already``; stops at the first refusal (earlier destinations stay done, which is safe)."""
    progress = Progress() if progress is None else progress
    if not valid_refs(refs) or type(expected) is not dict or not expected or not set(expected) <= set(DESTINATIONS):
        raise MirrorError("mirror_request_invalid")
    _sync(urls, tokens, refs, expected, progress)
    return progress.done


def _sync(urls, tokens, refs, expected, progress):
    done = progress.done
    with tempfile.TemporaryDirectory(prefix="stynpilot-mirror-") as scratch:
        git = Git(scratch, urls, tokens)
        git.fetch_source(urls["github"], refs)
        for name in DESTINATIONS:
            if name not in expected:
                continue
            olds = expected[name]
            if (type(olds) is not dict or not olds or not set(olds) <= set(refs)
                    or any(type(o) is not str or not OID.fullmatch(o) for o in olds.values())):
                raise MirrorError("mirror_request_invalid")
            current = git.advertised(urls[name])
            pending = {}
            for ref, old in olds.items():
                now = current.get(ref, ZERO)
                if now == refs[ref]:
                    continue                                      # already mirrored (e.g. a retried sync)
                if now != old or (old != ZERO and not (ref.startswith("refs/heads/") and git.ancestor(old, refs[ref]))):
                    raise MirrorError("mirror_destination_changed")
                pending[ref] = (refs[ref], old)
            if not pending:
                done[name] = "already"
                continue
            (Path(scratch) / name).mkdir()
            hooks = _hook(Path(scratch) / name, pending)
            options = ["--push-option=ci.skip"] if name == "gitlab" else []
            progress.started.append(name)                         # from here this destination may have changed
            git("push", "--atomic", "--porcelain", "--no-follow-tags", "--recurse-submodules=no", *options, "--",
                urls[name], *["%s:%s" % (ref, ref) for ref in sorted(pending)], hooks=hooks)
            after = git.advertised(urls[name])
            if any(after.get(ref) != new for ref, (new, _) in pending.items()):
                raise MirrorError("mirror_push_outcome_unverified")
            done[name] = "pushed"
    return done


def answer(request, urls, tokens):
    """One sandbox answer. Every sync answer, success or not, carries ``pushes_started`` and the proven
    ``destinations``; no error is ever reported without the real progress."""
    progress = Progress()
    try:
        if request.get("mode") == "plan":
            return {"ok": True, **plan(urls, tokens)}
        if request.get("mode") == "sync":
            sync(urls, tokens, request["refs"], request["expected"], progress)
            return {"ok": True, **progress.report()}
        raise MirrorError("mirror_request_invalid")
    except MirrorError as error:
        return {"ok": False, "error": error.code, **progress.report()}
    except Exception:                                    # noqa: BLE001 - reported with the real progress, never guessed
        return {"ok": False, "error": "mirror_failed", **progress.report()}


def main():
    """Sandbox entry. stdin: one JSON request; stdout: one JSON line. Exit 0 even on a refusal (it is reported)."""
    try:
        request = json.loads(sys.stdin.buffer.read(1 << 20))
        folder = Path(os.environ["CREDENTIALS_DIRECTORY"])
        tokens = {}
        for name in ("github", "gitlab", "pi"):
            path = folder / name
            if path.exists():
                tokens[name] = path.read_text("ascii").strip()
        urls = remotes(request.get("pi_url"))
    except (MirrorError, KeyError, ValueError, TypeError, OSError, UnicodeError, AttributeError):
        out = {"ok": False, "error": "mirror_request_invalid", "pushes_started": [], "destinations": {}}
    else:
        out = answer(request, urls, tokens)
    sys.stdout.write(json.dumps(out, sort_keys=True) + "\n")
    return 0
