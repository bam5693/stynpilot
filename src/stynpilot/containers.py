"""Dev46: Docker / Compose lifecycle for projects inside authorized workspaces, within an owner passkey grant.

Target: ``<workspace>:<relative compose file>``. The grant pins the SHA-256 of the compose file together with the
project's ``.env`` (computed by the installer), so a changed file stops the grant until it is approved again.

Before ``up``/``restart``/``build``/``pull`` the owner service asks the engine for the fully resolved configuration
(``docker compose config --format json``) and refuses anything that would escape the project:
privileged containers, added capabilities, devices, host network/PID/IPC/UTS/user namespaces, unconfined security
options, cgroup parent, bind mounts whose source is outside the project folder, and any mount of an engine socket.
Compose ``include``/``extends`` of files outside the project are refused through the same bind-source rule and the
resolved config check.

Engine: the owner's rootless Docker (``$XDG_RUNTIME_DIR/docker.sock``) or rootless Podman's Docker-compatible socket
are preferred; the system Docker socket is used only when the owner can already reach it. Commands run as the owner
in a bounded transient user unit. Operations: up, down, restart, pull, build, status (ps), logs (bounded, redacted).
"""
from __future__ import annotations

import json
import os
import re
import subprocess

TARGET = re.compile(r"[a-z0-9][a-z0-9._-]{0,63}:(?:[A-Za-z0-9._-]+/){0,4}(?:compose|docker-compose)(?:\.[A-Za-z0-9_-]+)?"
                    r"\.ya?ml\Z")
OPERATIONS = ("up", "down", "restart", "pull", "build", "status", "logs")
CHANGING = ("up", "restart", "pull", "build")
DOCKER = "/usr/bin/docker"
MAX_OUTPUT = 262144
TIMEOUT = 1800
SOCKET_NAMES = ("docker.sock", "podman.sock", "containerd.sock", "crio.sock")
_HOST_MODES = ("network_mode", "pid", "ipc", "uts", "userns_mode")


class ContainerError(Exception):
    def __init__(self, code):
        super().__init__(code)
        self.code = code


def split_target(target):
    if type(target) is not str or not TARGET.fullmatch(target) or ".." in target:
        raise ContainerError("container_target_invalid")
    workspace, rel = target.split(":", 1)
    return workspace, rel


def project_name(target):
    workspace, rel = split_target(target)
    return re.sub(r"[^a-z0-9_-]+", "-", ("sp-" + workspace + "-" + os.path.dirname(rel)).lower()).strip("-")[:60]


PODMAN = "/usr/bin/podman"


def _start_rootless_podman(env, run=None):
    """Dev57: after the reviewed ``rootless-podman`` install, start the owner's own Podman API socket (a user unit of
    the owner's user manager; no privilege, nothing system-wide). Best effort: the socket check below decides."""
    try:
        (run or subprocess.run)(["/usr/bin/systemctl", "--user", "start", "podman.socket"], cwd="/", env=env,
                                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                timeout=30, check=False)
    except (OSError, subprocess.SubprocessError):
        pass


def engine_env(uid, *, start=False, run=None):
    runtime = "/run/user/%d" % uid
    env = {"PATH": "/usr/bin:/bin", "LC_ALL": "C", "XDG_RUNTIME_DIR": runtime, "HOME": os.path.expanduser("~"),
           "DOCKER_CLI_HINTS": "false"}
    sockets = (runtime + "/docker.sock", runtime + "/podman/podman.sock")
    if start and not any(os.path.exists(sock) for sock in sockets) and os.access(PODMAN, os.X_OK):
        _start_rootless_podman(env, run)
    for sock in sockets:
        if os.path.exists(sock):
            env["DOCKER_HOST"] = "unix://" + sock
            return env, "rootless"
    if os.access("/var/run/docker.sock", os.R_OK | os.W_OK):
        return env, "system"
    raise ContainerError("container_engine_unavailable")


def validate(config, project_dir):
    """Refusal codes for a resolved compose configuration (empty list = acceptable)."""
    problems = []
    root = os.path.realpath(project_dir)
    services = config.get("services") if type(config) is dict else None
    if type(services) is not dict or not services:
        return ["container_config_unreadable"]
    for name, svc in services.items():
        if type(svc) is not dict:
            problems.append("container_config_unreadable")
            continue
        if svc.get("privileged"):
            problems.append("privileged:" + name)
        if svc.get("cap_add"):
            problems.append("cap_add:" + name)
        if svc.get("devices") or svc.get("device_cgroup_rules"):
            problems.append("devices:" + name)
        if svc.get("cgroup_parent"):
            problems.append("cgroup_parent:" + name)
        for key in _HOST_MODES:
            value = str(svc.get(key) or "")
            if value == "host" or value.startswith(("container:", "service:")) and key != "network_mode":
                problems.append("%s_host:%s" % (key, name))
        for option in svc.get("security_opt") or []:
            if "unconfined" in str(option) or "disable" in str(option):
                problems.append("security_opt:" + name)
        for volume in svc.get("volumes") or []:
            if type(volume) is not dict:
                problems.append("volume_unreadable:" + name)
                continue
            if volume.get("type") == "bind":
                source = os.path.realpath(str(volume.get("source", "")))
                if not (source == root or source.startswith(root + "/")):
                    problems.append("bind_outside_project:" + name)
                if os.path.basename(source) in SOCKET_NAMES:
                    problems.append("engine_socket_mount:" + name)
            elif volume.get("type") not in ("volume", "tmpfs"):
                problems.append("volume_type:" + name)
    return sorted(set(problems))


def _run(argv, env, *, timeout=120, run=None):
    try:
        result = (run or subprocess.run)(argv, cwd="/", env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                         stderr=subprocess.STDOUT, timeout=timeout, check=False)
    except (OSError, subprocess.SubprocessError):
        raise ContainerError("container_engine_unavailable") from None
    return result.returncode, (result.stdout or b"")[:MAX_OUTPUT].decode("utf-8", "replace")


def _compose(target, project_dir):
    _, rel = split_target(target)
    return [DOCKER, "compose", "--project-directory", project_dir, "-f", os.path.join(project_dir, rel),
            "-p", project_name(target)]


def resolved(target, project_dir, uid, *, run=None):
    env, _ = engine_env(uid)
    code, text = _run(_compose(target, project_dir) + ["config", "--format", "json"], env, run=run)
    if code != 0:
        raise ContainerError("container_config_invalid")
    try:
        return json.loads(text)
    except ValueError:
        raise ContainerError("container_config_invalid") from None


def operate(target, project_dir, operation, uid, *, run=None):
    from . import redact
    if operation not in OPERATIONS:
        raise ContainerError("container_operation_invalid")
    env, engine = engine_env(uid, start=True)
    if operation in CHANGING:
        problems = validate(resolved(target, project_dir, uid, run=run), os.path.dirname(
            os.path.join(project_dir, split_target(target)[1])))
        if problems:
            return {"ok": False, "refused": problems[:20], "engine": engine}
    base = _compose(target, project_dir)
    body = {"up": ["up", "-d", "--remove-orphans"], "down": ["down"], "restart": ["restart"], "pull": ["pull"],
            "build": ["build", "--pull"], "status": ["ps", "--all", "--format", "json"],
            "logs": ["logs", "--no-color", "--tail", "200"]}[operation]
    if operation in ("status", "logs"):
        code, text = _run(base + body, env, run=run)
    else:
        unit = "stynpilot-compose-%s.service" % os.urandom(4).hex()
        code, text = _run(["/usr/bin/systemd-run", "--user", "--wait", "--pipe", "--collect", "--quiet",
                           "--unit=" + unit, "--property=RuntimeMaxSec=%d" % TIMEOUT,
                           *["--setenv=%s=%s" % kv for kv in env.items() if kv[0] == "DOCKER_HOST"], "--"]
                          + base + body, env, timeout=TIMEOUT + 60, run=run)
    clean, _ = redact.redact(text[-16384:])
    return {"ok": code == 0, "exit_code": code, "engine": engine, "output": clean}
