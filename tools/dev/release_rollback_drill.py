#!/usr/bin/env python3
"""Dev64 L2 drill: install, upgrade, health-check and roll back the REAL StyNpilot package inside a disposable guest.

Runs only as root inside the installer's offline KVM guest (dev-lab scenario guest_release_rollback); it refuses to
run anywhere that is not that disposable machine. Nothing here ships in the package.

What is real: dpkg, systemd, the packaged installer service and its socket, the installer's setup writer
(setup_wizard.root_setup), a throwaway Forgejo running this computer's own Forgejo binary, signed LOCAL releases
(release_local.LocalPublisher), the installer's Upgrader (check/prepare/start/reconcile: download from the local
Forgejo by the signed origin + repository id, package inspection, rollback copy, job.json) and the upgrade worker
(upgrade_worker.Worker: install, restart, health, automatic roll_back) launched as its own systemd unit.

What is synthetic (and why): the owner's phone approval. The drill calls the Upgrader directly with a
guest-only signing key and a synthetic owner/device; it does NOT prove live passkey/Auth0 acceptance. The three
versions are the same verified build re-versioned (~lab1, ~lab2, ~lab3); lab3 is deliberately unhealthy (its
installer unit sleeps instead of serving). So this proves the upgrade and rollback MACHINERY on real packages, not an
old-to-new code migration.

Sequence: lab1 installed + installer started -> lab2 published and upgraded (must succeed and stay healthy) ->
lab3 published and upgraded (must fail its health check and be rolled back to lab2 automatically, healthy).
Prints one JSON report and STYNPILOT_RELEASE_ROLLBACK_OK only if every check passed.
"""
import argparse
import hashlib
import json
import os
import pwd
import secrets
import shutil
import socket
import subprocess
import sys
import time
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "src"))   # the candidate's own code (run with -I)

MARKER = "STYNPILOT_RELEASE_ROLLBACK_OK"
ENV = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C", "DEBIAN_FRONTEND": "noninteractive"}
UNIT = "stynpilot-installer.service"
SOCKET = "/run/stynpilot/installer.sock"
PORT = 3000


class DrillFailed(Exception):
    pass


def sh(argv, timeout=300, check=False, user=None, env=None):
    if user:
        argv = ["runuser", "-u", user, "--", *argv]
    done = subprocess.run(argv, env=env or ENV, capture_output=True, text=True, timeout=timeout)
    if check and done.returncode != 0:
        raise DrillFailed("%s failed: %s" % (argv[0] if not user else argv[4], (done.stderr or done.stdout)[-400:]))
    return done.returncode, done.stdout


def require_disposable():
    try:
        product = Path("/sys/class/dmi/id/product_name").read_text().strip()
    except OSError:
        product = ""
    if os.geteuid() != 0 or product != "STYNPILOT-DISPOSABLE" or sorted(os.listdir("/sys/class/net")) != ["lo"]:
        raise SystemExit("refusing: this drill runs only as root in the disposable offline StyNpilot guest")


# -- the three package versions ---------------------------------------------------------------------------------------
def repack(deb, version, out, *, unhealthy=False):
    """The same verified package under another version; ``unhealthy`` makes the installer unit run but never serve."""
    tree = out.with_suffix(".tree")
    shutil.rmtree(tree, ignore_errors=True)
    sh(["dpkg-deb", "-R", str(deb), str(tree)], check=True)
    control = tree / "DEBIAN" / "control"
    lines = [("Version: " + version) if l.startswith("Version:") else l for l in control.read_text().splitlines()]
    control.write_text("\n".join(lines) + "\n")
    if unhealthy:
        rel = "usr/lib/systemd/system/" + UNIT
        unit = tree / rel
        text = unit.read_text().splitlines()
        unit.write_text("\n".join(("ExecStart=/usr/bin/sleep infinity" if l.startswith("ExecStart=") else l)
                                  for l in text) + "\n")
        sums = tree / "DEBIAN" / "md5sums"
        digest = hashlib.md5(unit.read_bytes()).hexdigest()
        sums.write_text("".join(("%s  %s\n" % (digest, rel)) if l.endswith("  " + rel) else l + "\n"
                                for l in sums.read_text().splitlines()))
    from stynpilot import debfile               # the same in-process writer the real build uses (xz, root-owned, fixed)
    debfile.write_tree(tree, out, 1763769600,
                       mode_of=lambda path: 0o755 if path.is_dir() or path.stat().st_mode & 0o111 else 0o644)
    shutil.rmtree(tree)
    return out


def installed_version():
    code, out = sh(["dpkg-query", "-W", "-f", "${Version}", "stynpilot"], 30)
    return out.strip() if code == 0 else None


def installer_healthy(uid, gid, seconds=90):
    from stynpilot.upgrade_worker import socket_answers
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        if sh(["systemctl", "is-active", UNIT], 30)[1].strip() == "active" and socket_answers(SOCKET, uid, gid):
            return True
        time.sleep(2)
    return False


def config_digest():
    out = {}
    for p in sorted(Path("/etc/stynpilot").glob("*")):
        if p.is_file():
            out[str(p)] = hashlib.sha256(p.read_bytes()).hexdigest()
    return out


# -- a throwaway Forgejo (as an unprivileged user) ----------------------------------------------------------------------
class Forgejo:
    def __init__(self, binary, user, root):
        self.binary, self.user, self.root = binary, user, Path(root)
        info = pwd.getpwnam(user)
        self.root.mkdir(parents=True)
        os.chown(self.root, info.pw_uid, info.pw_gid)
        ini = self.root / "app.ini"
        ini.write_text(
            "RUN_USER = %s\n[server]\nHTTP_ADDR = 127.0.0.1\nHTTP_PORT = %d\nROOT_URL = http://127.0.0.1:%d/\n"
            "OFFLINE_MODE = true\n[database]\nDB_TYPE = sqlite3\nPATH = %s/forgejo.db\n[security]\nINSTALL_LOCK = true\n"
            "[repository]\nROOT = %s/repos\n[log]\nLEVEL = Warn\n" % (user, PORT, PORT, self.root, self.root))
        os.chown(ini, info.pw_uid, info.pw_gid)
        self.env = dict(ENV, HOME=info.pw_dir, USER=user, FORGEJO_WORK_DIR=str(self.root),
                        FORGEJO_CUSTOM=str(self.root / "custom"))
        self.cli("migrate")
        self.cli("admin", "user", "create", "--admin", "--username", "labowner", "--password",
                 "lab-" + secrets.token_hex(8), "--email", "lab@example.invalid", "--must-change-password=false")
        self.token = self.cli("admin", "user", "generate-access-token", "--username", "labowner", "--token-name",
                              "drill", "--scopes", "all", "--raw").strip().splitlines()[-1]
        self.server = subprocess.Popen(["runuser", "-u", user, "--", binary, "web", "--config", str(ini)],
                                       env=self.env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        for _ in range(60):
            with socket.socket() as s:
                if s.connect_ex(("127.0.0.1", PORT)) == 0:
                    break
            time.sleep(1)
        else:
            raise DrillFailed("forgejo_did_not_start")
        self.api("POST", "/api/v1/user/repos", {"name": "stynpilot", "private": True, "auto_init": True,
                                                "default_branch": "main"})

    def cli(self, *args):
        return sh([self.binary, *args, "--config", str(self.root / "app.ini")], 120, check=True, user=self.user,
                  env=self.env)[1]

    def api(self, method, path, body=None):
        req = urllib.request.Request("http://127.0.0.1:%d%s" % (PORT, path), method=method,
                                     data=json.dumps(body).encode() if body is not None else None,
                                     headers={"Authorization": "token " + self.token, "Content-Type": "application/json"})
        with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(req, timeout=30) as r:
            data = r.read()
            return json.loads(data) if data else None

    def stop(self):
        self.server.terminate()
        self.server.wait(30)


# -- the installer's own Upgrader, driven like the executor drives it -----------------------------------------------------
class Installer:
    """The parts of the executor the Upgrader uses. Decisions are recorded, never invented."""

    def __init__(self, state, owner, device, owner_uid):
        self.dir, self.owner, self.device, self.owner_uid = Path(state), owner, device, owner_uid
        self.finished, self.attention = {}, []
        self.runs = self

    def run(self, argv, timeout=120):
        return sh(argv, timeout)

    def finish(self, rid, state, result):
        self.finished[rid] = (state, result)

    def _attention(self, *args):
        self.attention.append(args)


def publish(forgejo, publisher, authority, deb, version):
    from stynpilot.broker import release_local  # noqa: F401  (imported for clarity: the real local publisher)
    data = Path(deb).read_bytes()
    commit = forgejo.api("GET", "/api/v1/repos/labowner/stynpilot/branches/main")["commit"]["id"]
    manifest = publisher.manifest_for({"version": version, "sha256": hashlib.sha256(data).hexdigest(), "size": len(data),
                                       "commit": commit, "from_min": ""}, ["Dev64 L2 lab release"])
    signature = authority.sign(manifest)
    rid = secrets.token_hex(32)
    release_id = publisher.draft(manifest, commit, rid)
    publisher.upload_and_verify(release_id, manifest, signature, data, commit, rid)
    publisher.make_public(release_id, manifest, signature, data, commit, rid)
    return manifest, signature


def upgrade(upgrader, installer, manifest, signature, deadline=900):
    expires = (datetime.now(timezone.utc) + timedelta(hours=1)).strftime("%Y-%m-%dT%H:%M:%SZ")
    payload = {"kind": "upgrade", "software": "stynpilot-self", "owner": installer.owner, "device": installer.device,
               "manifest": manifest, "signature": signature, "expires_at": expires}
    content, _key, installed = upgrader.check(payload)
    rid = secrets.token_hex(32)
    job = upgrader.prepare(rid, content, installed)
    upgrader.start(rid, job)
    stop = time.monotonic() + deadline
    while time.monotonic() < stop:
        if upgrader.reconcile(rid):
            return installer.finished[rid]
        time.sleep(3)
    raise DrillFailed("upgrade_did_not_finish")


def main(argv=None):
    parser = argparse.ArgumentParser()
    for flag in ("--deb", "--forgejo", "--forgejo-user", "--owner", "--work"):
        parser.add_argument(flag, required=True)
    args = parser.parse_args(argv)
    require_disposable()
    from stynpilot import setup_wizard
    from stynpilot.broker import publishing, release_local
    from stynpilot.broker.release_authority import Authority
    from stynpilot.broker.upgrade import Upgrader

    work = Path(args.work)
    work.mkdir(mode=0o700, parents=True)
    report, checks = {"limitations": [
        "synthetic owner approval (no live passkey/Auth0)",
        "same verified build re-versioned ~lab1/~lab2/~lab3: proves upgrade/rollback machinery, not code migration",
        "owner service not configured in the guest: health covers the installer, its socket, settings and doctor"]}, {}
    owner = pwd.getpwnam(args.owner)
    base = sh(["dpkg-deb", "-f", args.deb, "Version"], check=True)[1].strip()
    v1, v2, v3 = base + "~lab1", base + "~lab2", base + "~lab3"
    lab1 = repack(Path(args.deb), v1, work / "lab1.deb")
    lab2 = repack(Path(args.deb), v2, work / "lab2.deb")
    lab3 = repack(Path(args.deb), v3, work / "lab3.deb", unhealthy=True)

    # 1. real install + real setup writer + real service start
    sh(["dpkg", "-i", str(lab1)], 600, check=True)
    checks["lab1_installed"] = installed_version() == v1
    proposed = Path(owner.pw_dir) / "installer-proposal.json"
    proposed.write_text(json.dumps({"issuer": "https://idp.lab.invalid/", "approval_client_id": "lab-approval",
                                    "owner": "lab-owner", "device": "lab-device", "owner_uid": owner.pw_uid,
                                    "state_dir": "/var/lib/stynpilot-installer",
                                    "socket_path": SOCKET}))
    os.chown(proposed, owner.pw_uid, owner.pw_gid)
    os.chmod(proposed, 0o600)
    setup_wizard.root_setup(str(proposed), invoking_uid=owner.pw_uid)
    sh(["systemctl", "enable", "--now", UNIT], 120, check=True)
    checks["lab1_installer_healthy"] = installer_healthy(owner.pw_uid, owner.pw_gid)
    if not checks["lab1_installer_healthy"]:
        report["journal"] = sh(["journalctl", "-u", UNIT, "-n", "40", "--no-pager"], 30)[1][-3000:]
    settings = config_digest()

    # 2. a throwaway local Forgejo and two signed LOCAL releases
    forgejo = Forgejo(args.forgejo, args.forgejo_user, work.parent / "forgejo")     # outside the root-only work dir
    try:
        state = work / "installer-state"
        state.mkdir(mode=0o700)
        publishing.save(state, {"client": "lab", "project": "stynpilot", "destination": "local",
                                "provider": "forgejo-local", "url": "http://127.0.0.1:%d/labowner/stynpilot.git" % PORT,
                                "routine": False, "days": 1}, forgejo.token)
        auth_dir = work / "auth"
        auth_dir.mkdir(mode=0o700)
        authority = Authority(auth_dir)
        authority.init_key()
        keys = {authority.key_entry()["key_id"]: authority._private().public_key()}
        publisher = release_local.LocalPublisher(authority, state, binding=release_local.current_binding(state))
        installer = Installer(state, "lab-owner", "lab-device", owner.pw_uid)
        upgrader = Upgrader(installer, keys=keys, options={"owner_user": args.owner, "health_wait": 90,
                                                            "settle_seconds": 3})

        # 3. lab1 -> lab2: must succeed and stay healthy
        manifest, signature = publish(forgejo, publisher, authority, lab2, v2)
        state2, result2 = upgrade(upgrader, installer, manifest, signature)
        report["lab2"] = {"state": state2, "result": result2}
        checks["lab2_upgrade_done"] = state2 == "done" and result2.get("ok") is True
        checks["lab2_installed"] = installed_version() == v2
        checks["lab2_installer_healthy"] = installer_healthy(owner.pw_uid, owner.pw_gid)
        checks["lab2_settings_unchanged"] = config_digest() == settings
        checks["lab2_kept_for_rollback"] = any(p.name.startswith("stynpilot_" + v2.replace(":", "_"))
                                               for p in (state / "kept").iterdir())

        # 4. lab2 -> lab3 (deliberately unhealthy): the worker must roll back to lab2 by itself
        manifest, signature = publish(forgejo, publisher, authority, lab3, v3)
        state3, result3 = upgrade(upgrader, installer, manifest, signature)
        report["lab3"] = {"state": state3, "result": result3}
        checks["lab3_refused_by_health"] = result3.get("stopped") == "health_check_failed"
        checks["lab3_rolled_back"] = result3.get("rolled_back") is True and state3 == "failed"
        checks["lab2_restored"] = installed_version() == v2
        checks["restored_installer_healthy"] = installer_healthy(owner.pw_uid, owner.pw_gid)
        checks["restored_settings_unchanged"] = config_digest() == settings
        checks["no_owner_intervention_needed"] = not installer.attention
    finally:
        forgejo.stop()
    report["checks"] = checks
    print(json.dumps(report, indent=1, sort_keys=True, default=str))
    if checks and all(v is True for v in checks.values()):
        print(MARKER)
        return 0
    return 1


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except DrillFailed as failure:
        print("STYNPILOT_RELEASE_ROLLBACK_FAILED %s" % failure)
        raise SystemExit(1)
