"""OpenCode as a local AI coding worker, inside the runner sandbox (Dev41).

Started by the fixed ``opencode-run`` recipe in a job that has NO network. Two things are bound into that one unit by
the installer: the owner's inference relay socket (``RELAY``) and the OpenCode binary from the owner's enrolled
``opencode-tools`` workspace (``BINARY``). This launcher:

1. forwards 127.0.0.1:11435 inside the job's own empty network namespace to the relay socket (the only way out);
2. refuses if the workspace carries its own OpenCode configuration, then writes a private one in the job's /tmp:
   one provider (the relay), the pinned local model, shell and web tools denied, auto-update and sharing off
   (defence in depth only: even a shell would reach nothing but this workspace and the relay);
3. runs ``opencode run`` once on the task file named by the caller, in the workspace, and exits with its status.
Everything OpenCode does is still confined by the sandbox (workspace only, no network, protected files hidden).
"""
from __future__ import annotations

import json
import os
import socket
import stat
import subprocess
import sys
import threading

from . import local_ai

RELAY = "/run/stynpilot-inference.sock"
BINARY = "/run/stynpilot-opencode"
PORT = 11435
MAX_TASK = 32 * 1024
PROVIDER = "stynpilot"
# Project-level OpenCode configuration (agents, plugins, MCP servers, permissions) could override the job's config;
# the worker refuses to start when any is present. The sandbox, not this config, is the security boundary.
PROJECT_CONFIG = ("opencode.json", "opencode.jsonc", ".opencode")


def config(model=local_ai.MODEL, port=PORT):
    return {
        "$schema": "https://opencode.ai/config.json",
        "model": "%s/%s" % (PROVIDER, model),
        "provider": {PROVIDER: {"npm": "@ai-sdk/openai-compatible", "name": "StyNpilot local AI",
                                "options": {"baseURL": "http://127.0.0.1:%d/v1" % port, "apiKey": "local"},
                                "models": {model: {"name": model, "tools": True}}}},
        "enabled_providers": [PROVIDER],
        "permission": {"bash": "deny", "webfetch": "deny", "edit": "allow", "external_directory": "deny"},
        "autoupdate": False,
        "share": "disabled",
    }


ENV = {"OPENCODE_DISABLE_AUTOUPDATE": "1", "OPENCODE_DISABLE_MODELS_FETCH": "1", "OPENCODE_DISABLE_LSP_DOWNLOAD": "1",
       "OPENCODE_DISABLE_DEFAULT_PLUGINS": "1", "OPENCODE_DISABLE_SHARE": "1", "OPENCODE_DISABLE_FREE_MODELS": "1"}


def _pump(src, dst):
    try:
        while True:
            data = src.recv(65536)
            if not data:
                break
            dst.sendall(data)
    except OSError:
        pass
    finally:
        for s in (src, dst):
            try:
                s.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass


def forward(relay=RELAY, port=PORT):
    """127.0.0.1:port in THIS namespace -> the relay socket. Returns the listening socket."""
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(("127.0.0.1", port))
    listener.listen(8)

    def accept():
        while True:
            try:
                client, _ = listener.accept()
            except OSError:
                return
            upstream = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            try:
                upstream.connect(relay)
            except OSError:
                client.close()
                continue
            for a, b in ((client, upstream), (upstream, client)):
                threading.Thread(target=_pump, args=(a, b), daemon=True).start()
    threading.Thread(target=accept, daemon=True, name="relay-forward").start()
    return listener


def task_text(workspace, relpath):
    path = os.path.realpath(os.path.join(workspace, relpath))
    if not path.startswith(os.path.realpath(workspace) + "/"):
        raise ValueError("task file outside the workspace")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise ValueError("task file is not a regular file")
        data = os.read(fd, MAX_TASK + 1)
    finally:
        os.close(fd)
    if len(data) > MAX_TASK or not data.strip():
        raise ValueError("task file empty or too large")
    return data.decode("utf-8")


def main(argv=None, *, binary=BINARY, relay=RELAY, port=PORT, run=subprocess.run):
    argv = sys.argv[1:] if argv is None else argv
    workspace = os.getcwd()
    try:
        if len(argv) != 1:
            raise ValueError("exactly one task file")
        prompt = task_text(workspace, argv[0])
        for name in PROJECT_CONFIG:
            if os.path.lexists(os.path.join(workspace, name)):
                raise ValueError("this workspace has its own OpenCode configuration (%s); refusing" % name)
        if not stat.S_ISSOCK(os.stat(relay).st_mode):
            raise ValueError("inference relay not bound")
        if not os.access(binary, os.X_OK):
            raise ValueError("OpenCode is not installed (opencode-tools workspace)")
    except (OSError, ValueError, UnicodeError) as error:
        print("opencode worker: %s" % (error if isinstance(error, ValueError) else type(error).__name__), flush=True)
        return 2
    home = os.environ.get("STYNPILOT_TEST_OPENCODE_HOME") if run is not subprocess.run else None
    home = home or "/tmp/opencode-home"
    folders = {k: os.path.join(home, v) for k, v in (("XDG_CONFIG_HOME", "config"), ("XDG_DATA_HOME", "data"),
                                                       ("XDG_CACHE_HOME", "cache"), ("XDG_STATE_HOME", "state"))}
    for folder in folders.values():
        os.makedirs(folder, mode=0o700, exist_ok=True)
    os.makedirs(os.path.join(folders["XDG_CONFIG_HOME"], "opencode"), mode=0o700, exist_ok=True)
    with open(os.path.join(folders["XDG_CONFIG_HOME"], "opencode", "opencode.json"), "w", encoding="utf-8") as handle:
        json.dump(config(port=port), handle)
    listener = forward(relay, port)
    env = {"PATH": "/usr/bin:/bin", "HOME": home, "LANG": "C.UTF-8", "TERM": "dumb", "NO_COLOR": "1", **folders, **ENV}
    print("opencode worker: starting (local model %s, shell and web tools denied)" % local_ai.MODEL, flush=True)
    try:
        return run([binary, "run", "--model", "%s/%s" % (PROVIDER, local_ai.MODEL), prompt], cwd=workspace, env=env,
                   stdin=subprocess.DEVNULL).returncode
    finally:
        listener.close()


if __name__ == "__main__":
    raise SystemExit(main())
