"""Dev46: programming-language toolchains and lock-file-pinned dependency fetches in authorized workspaces.

``toolchain.detect`` (GREEN read) reports, for one workspace, which ecosystems it uses (by their lock/manifest
files), which toolchains are installed with their versions, and the Ubuntu package that provides a missing one (to be
installed through the existing signed software profile path).

``toolchain.fetch`` (GREEN within a passkey grant for ``<workspace>:<ecosystem>``) downloads dependencies exactly as
pinned by the lock file, into the project, as the owner, in a bounded transient user unit, with install scripts and
source builds disabled where the tool allows it:

    npm     npm ci --ignore-scripts --no-audit --no-fund          (needs package-lock.json)
    python  python3 -m venv .venv; .venv/bin/pip install --require-hashes --only-binary=:all: -r requirements.txt
            or  uv sync --frozen --no-build                       (needs requirements.txt with hashes, or uv.lock)
    rust    cargo fetch --locked                                  (needs Cargo.lock)
    go      go mod download -x                                    (needs go.sum)

Building and testing remain runner recipes (offline sandbox) or the coding workers.
"""
from __future__ import annotations

import hashlib
import os
import re
import subprocess

ECOSYSTEMS = ("npm", "python", "rust", "go")
TARGET = re.compile(r"[a-z0-9][a-z0-9._-]{0,63}:(?:npm|python|rust|go)\Z")
TOOLS = {  # name: (version argv, Ubuntu package)
    "node": (["node", "--version"], "nodejs"), "npm": (["npm", "--version"], "npm"),
    "python3": (["python3", "--version"], "python3"), "pip": (["python3", "-m", "pip", "--version"], "python3-pip"),
    "venv": (["python3", "-m", "venv", "--help"], "python3-venv"), "uv": (["uv", "--version"], None),
    "cargo": (["cargo", "--version"], "cargo"), "rustc": (["rustc", "--version"], "rustc"),
    "go": (["go", "version"], "golang-go"), "ruby": (["ruby", "--version"], "ruby"),
    "bundle": (["bundle", "--version"], "ruby-bundler"), "php": (["php", "--version"], "php-cli"),
    "composer": (["composer", "--version"], "composer"), "java": (["java", "-version"], "default-jdk"),
    "mvn": (["mvn", "--version"], "maven"), "gradle": (["gradle", "--version"], "gradle"),
    "dotnet": (["dotnet", "--version"], None), "gcc": (["gcc", "--version"], "build-essential"),
    "make": (["make", "--version"], "make"), "cmake": (["cmake", "--version"], "cmake"),
}
MARKERS = {"npm": ("package-lock.json", "package.json", "pnpm-lock.yaml", "yarn.lock"),
           "python": ("requirements.txt", "uv.lock", "poetry.lock", "Pipfile.lock", "pyproject.toml"),
           "rust": ("Cargo.lock", "Cargo.toml"), "go": ("go.sum", "go.mod"), "ruby": ("Gemfile.lock",),
           "php": ("composer.lock",), "java": ("pom.xml", "build.gradle", "build.gradle.kts"),
           "dotnet": ("packages.lock.json",)}
TIMEOUT = 1800


class ToolchainError(Exception):
    def __init__(self, code):
        super().__init__(code)
        self.code = code


def digest(target):
    return hashlib.sha256(("stynpilot-toolchain-v1:" + target).encode()).hexdigest()


def split_target(target):
    if type(target) is not str or not TARGET.fullmatch(target):
        raise ToolchainError("toolchain_target_invalid")
    return target.split(":", 1)


def _version(argv, run):
    try:
        result = (run or subprocess.run)(argv, cwd="/", env={"PATH": "/usr/local/bin:/usr/bin:/bin", "LC_ALL": "C",
                                                              "HOME": os.path.expanduser("~")},
                                         stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                         timeout=15, check=False)
    except (OSError, subprocess.SubprocessError):
        return None
    if result.returncode != 0:
        return None
    line = (result.stdout or b"").decode("utf-8", "replace").strip().splitlines()
    return (line[0] if line else "present")[:80]


def detect(project_dir, *, run=None):
    files = set()
    try:
        files = set(os.listdir(project_dir))
    except OSError:
        raise ToolchainError("toolchain_workspace_unreadable") from None
    used = {eco: [m for m in markers if m in files] for eco, markers in MARKERS.items()}
    used = {eco: found for eco, found in used.items() if found}
    tools = {name: _version(argv, run) for name, (argv, _) in TOOLS.items()}
    missing = sorted({TOOLS[name][1] for name, version in tools.items() if version is None and TOOLS[name][1]
                      and _needed(name, used)})
    fetchable = {eco: fetch_plan(eco, files, project_dir)[1] is None for eco in ECOSYSTEMS if eco in used}
    return {"ecosystems": used, "toolchains": tools, "missing_packages": missing, "fetchable": fetchable}


def _needed(tool, used):
    need = {"npm": ("node", "npm"), "python": ("python3", "pip", "venv"), "rust": ("cargo", "rustc"), "go": ("go",),
            "ruby": ("ruby", "bundle"), "php": ("php", "composer"), "java": ("java",)}
    return any(tool in need.get(eco, ()) for eco in used)


def _hashed(path):
    try:
        with open(path, "r", encoding="utf-8") as handle:
            lines = [l.strip() for l in handle.read(1 << 20).splitlines() if l.strip() and not l.startswith("#")]
    except OSError:
        return False
    return bool(lines) and all("--hash=sha256:" in l or l.startswith("--hash") or l.endswith("\\") for l in lines)


def fetch_plan(ecosystem, files, project_dir=None):
    """(argv list, refusal code or None)."""
    if ecosystem == "npm":
        if "package-lock.json" not in files:
            return None, "toolchain_lockfile_missing"
        return [["npm", "ci", "--ignore-scripts", "--no-audit", "--no-fund"]], None
    if ecosystem == "python":
        if "uv.lock" in files:
            return [["uv", "sync", "--frozen", "--no-build"]], None
        if "requirements.txt" in files and (project_dir is None or _hashed(os.path.join(project_dir,
                                                                                         "requirements.txt"))):
            return [["python3", "-m", "venv", ".venv"],
                    [".venv/bin/pip", "install", "--require-hashes", "--only-binary=:all:", "-r", "requirements.txt"]], None
        return None, "toolchain_lockfile_missing_or_unhashed"
    if ecosystem == "rust":
        return ([["cargo", "fetch", "--locked"]], None) if "Cargo.lock" in files else (None, "toolchain_lockfile_missing")
    if ecosystem == "go":
        return ([["go", "mod", "download", "-x"]], None) if "go.sum" in files else (None, "toolchain_lockfile_missing")
    return None, "toolchain_ecosystem_unsupported"


def safe_npm_fetch(broker_call, workspace, client):
    """Use the existing verified dependency cache, then the confined offline install recipe.

    A pending download is a submission, not a completed installation. Calling again
    after preparation succeeds revalidates the current manifest/lock at the broker.
    The broker independently checks workspace authority and cache identity.
    """
    if not isinstance(workspace, str) or not TARGET.fullmatch(workspace + ":npm") or not client:
        raise ToolchainError("toolchain_target_invalid")
    plan = broker_call("deps_fetch_npm", {"workspace": workspace, "client": client})
    if plan.get("state") == "running" and plan.get("job_id"):
        return {**plan, "ok": True, "phase": "preparing", "installed": False,
                "next": "Poll deps.fetch-status, then call toolchain.fetch again."}
    if plan.get("state") != "ready":
        raise ToolchainError("toolchain_npm_plan_not_ready")
    job = broker_call("run", {"workspace": workspace, "client": client,
                             "recipe": "npm-ci-offline", "args": []})
    if not job.get("job_id"):
        raise ToolchainError("toolchain_install_not_submitted")
    return {"ok": True, "state": "submitted", "phase": "installing",
            "job_id": job["job_id"], "plan": plan.get("plan"), "installed": False,
            "next": "Poll job.status and inspect job.output; success requires a completed job."}


def fetch(project_dir, ecosystem, uid, *, run=None):
    from . import redact
    try:
        files = set(os.listdir(project_dir))
    except OSError:
        raise ToolchainError("toolchain_workspace_unreadable") from None
    plan, refusal = fetch_plan(ecosystem, files, project_dir)
    if refusal:
        raise ToolchainError(refusal)
    runtime = "/run/user/%d" % uid
    env = {"PATH": "/usr/local/bin:/usr/bin:/bin", "LC_ALL": "C.UTF-8", "XDG_RUNTIME_DIR": runtime,
           "HOME": os.path.expanduser("~")}
    outputs, code = [], 0
    for argv in plan:
        unit = "stynpilot-deps-%s.service" % os.urandom(4).hex()
        full = ["/usr/bin/systemd-run", "--user", "--wait", "--pipe", "--collect", "--quiet", "--unit=" + unit,
                "--working-directory=" + project_dir, "--property=RuntimeMaxSec=%d" % TIMEOUT,
                "--property=NoNewPrivileges=yes", "--", *argv]
        try:
            result = (run or subprocess.run)(full, cwd="/", env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                             stderr=subprocess.STDOUT, timeout=TIMEOUT + 60, check=False)
        except (OSError, subprocess.SubprocessError):
            raise ToolchainError("toolchain_fetch_failed") from None
        code = result.returncode
        outputs.append((result.stdout or b"")[-8192:].decode("utf-8", "replace"))
        if code != 0:
            break
    clean, _ = redact.redact("\n".join(outputs)[-12000:])
    return {"ok": code == 0, "exit_code": code, "ecosystem": ecosystem, "output": clean}
