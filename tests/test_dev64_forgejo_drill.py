"""Dev64 lab drill: StyNpilot's local-release, mirror and management code against a REAL, throwaway Forgejo.

Runs only when asked (it starts a server and listens on 127.0.0.1:3000):

    STYNPILOT_FORGEJO_DRILL=1 [FORGEJO_BIN=/usr/local/bin/forgejo] python3 -m pytest -q tests/test_dev64_forgejo_drill.py

Use a disposable guest (port 3000 must be free; nothing on the host is touched). It creates a temporary Forgejo
(SQLite, its own folder), an admin user and token, a private repository with one commit, then checks the things the
fakes cannot prove:

* release_local: draft -> upload 3 assets -> read back -> publish -> tag == commit; installer download by signed id;
* forgejo_mirrors: Forgejo accepts interval "0" + sync_on_commit false, reports them back, and does NOT push on its
  own (the second local repository stays empty) across real mirror-scheduler cycles until StyNpilot asks;
* forgejo_manage: open a pull request from work/..., read it (head sha, mergeable), merge by head_commit_id;
* forgejo_review: the other assistant's review lets a pull request into a work/ integration branch.
"""
import getpass
import json
import os
import shutil
import socket
import subprocess
import tempfile
import time
import unittest
import urllib.request
from pathlib import Path

BIN = os.environ.get("FORGEJO_BIN", "/usr/local/bin/forgejo")
ENABLED = os.environ.get("STYNPILOT_FORGEJO_DRILL") == "1" and os.access(BIN, os.X_OK)
# How long a new commit must stay un-mirrored. In the guest lab (guest_forgejo_drill) Forgejo's mirror cron runs every
# minute and this is 150 s: two full scheduler cycles. On a quick local run it defaults to 20 s.
CYCLE = int(os.environ.get("STYNPILOT_FORGEJO_DRILL_CYCLE", "20"))


def _free(port=3000):
    with socket.socket() as s:
        return s.connect_ex(("127.0.0.1", port)) != 0


@unittest.skipUnless(ENABLED, "set STYNPILOT_FORGEJO_DRILL=1 in a disposable guest with Forgejo installed")
class ForgejoDrill(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not _free():
            raise unittest.SkipTest("port 3000 is in use: run the drill in a disposable guest")
        cls.root = Path(tempfile.mkdtemp(prefix="sp-forgejo-drill-"))
        (cls.root / "custom/conf").mkdir(parents=True)
        (cls.root / "custom/conf/app.ini").write_text(
            "RUN_USER = %s\n"
            "[server]\nHTTP_ADDR = 127.0.0.1\nHTTP_PORT = 3000\nROOT_URL = http://127.0.0.1:3000/\nOFFLINE_MODE = true\n"
            "[database]\nDB_TYPE = sqlite3\nPATH = %s/forgejo.db\n[security]\nINSTALL_LOCK = true\n"
            "[repository]\nROOT = %s/repos\n[migrations]\nALLOW_LOCALNETWORKS = true\n[mirror]\nENABLED = true\n"
            "MIN_INTERVAL = 10m\n[cron.update_mirrors]\nENABLED = true\nRUN_AT_START = true\nSCHEDULE = @every 1m\n"
            "[log]\nLEVEL = Warn\n" % (getpass.getuser(), cls.root, cls.root))
        env = dict(os.environ, FORGEJO_WORK_DIR=str(cls.root), FORGEJO_CUSTOM=str(cls.root / "custom"))
        cls.env = env
        run = lambda *a: subprocess.run([BIN, *a, "--config", str(cls.root / "custom/conf/app.ini")], env=env,
                                        check=True, capture_output=True, text=True, timeout=120)
        run("migrate")
        run("admin", "user", "create", "--admin", "--username", "coty", "--password", "drill-" + os.urandom(8).hex(),
            "--email", "coty@example.invalid", "--must-change-password=false")
        cls.token = run("admin", "user", "generate-access-token", "--username", "coty", "--token-name", "drill",
                        "--scopes", "all", "--raw").stdout.strip().splitlines()[-1]
        cls.server = subprocess.Popen([BIN, "web", "--config", str(cls.root / "custom/conf/app.ini")], env=env,
                                      stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        for _ in range(60):
            if not _free():
                break
            time.sleep(1)
        cls.state = cls.root / "state"
        cls.state.mkdir()
        for name in ("stynpilot", "copy"):
            cls.api("POST", "/api/v1/user/repos", {"name": name, "private": True, "auto_init": name == "stynpilot",
                                                    "default_branch": "main"})
        from stynpilot.broker import publishing
        publishing.save(cls.state, {"client": "claude", "project": "stynpilot", "destination": "local",
                                    "provider": "forgejo-local", "url": "http://127.0.0.1:3000/coty/stynpilot.git",
                                    "routine": False, "days": 1}, cls.token)

    @classmethod
    def tearDownClass(cls):
        server = getattr(cls, "server", None)
        if server is not None:
            server.terminate()
            server.wait(30)
        shutil.rmtree(getattr(cls, "root", "/nonexistent"), ignore_errors=True)

    @classmethod
    def api(cls, method, path, body=None):
        req = urllib.request.Request("http://127.0.0.1:3000" + path, method=method,
                                     data=json.dumps(body).encode() if body is not None else None,
                                     headers={"Authorization": "token " + cls.token, "Content-Type": "application/json"})
        with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(req, timeout=30) as r:
            data = r.read()
            return json.loads(data) if data else None

    def head(self, branch="main"):
        return self.api("GET", "/api/v1/repos/coty/stynpilot/branches/" + branch)["commit"]["id"]

    def test_1_release_publish_and_download(self):
        import hashlib
        from stynpilot import release
        from stynpilot.broker import release_local
        from stynpilot.broker.release_authority import Authority
        (self.root / "auth").mkdir(mode=0o700, exist_ok=True)
        auth = Authority(self.root / "auth")
        auth.init_key()
        commit = self.head()
        binding = release_local.current_binding(self.state)
        pub = release_local.LocalPublisher(auth, self.state, binding=binding)
        data = os.urandom(4096)
        manifest = pub.manifest_for({"version": "0.1.0~drill1", "sha256": hashlib.sha256(data).hexdigest(),
                                     "size": len(data), "commit": commit, "from_min": ""}, ["drill"])
        signature = auth.sign(manifest)
        rid = "d" * 64
        release_id = pub.draft(manifest, commit, rid)
        self.assertTrue(pub.still_private(manifest, release_id))
        pub.upload_and_verify(release_id, manifest, signature, data, commit, rid)
        pub.make_public(release_id, manifest, signature, data, commit, rid)
        self.assertEqual(pub.tag_commit(manifest["tag"]), commit)
        got = release_local.download(self.state, manifest)
        self.assertEqual(got, data)
        keys = {auth.key_entry()["key_id"]: auth._private().public_key()}
        self.assertEqual(release.verify(manifest, signature, keys), auth.key_entry()["key_id"])

    def test_2_supervised_mirror_never_pushes_on_its_own(self):
        from stynpilot.broker import forgejo_mirrors as fm
        created = self.api("POST", "/api/v1/repos/coty/stynpilot/push_mirrors", {
            "remote_address": "http://127.0.0.1:3000/coty/copy.git", "remote_username": "coty",
            "remote_password": self.token, "interval": "0", "sync_on_commit": False})
        self.assertTrue(created.get("remote_name"))
        listed = self.api("GET", "/api/v1/repos/coty/stynpilot/push_mirrors")
        (m,) = listed
        self.assertIn(str(m.get("interval")), fm._SUPERVISED_INTERVALS, m)
        self.assertIs(m.get("sync_on_commit"), False)
        self.api("POST", "/api/v1/repos/coty/stynpilot/contents/drill.txt",
                 {"content": "ZHJpbGwK", "message": "drill change", "branch": "main"})
        time.sleep(CYCLE)                    # Forgejo's own mirror scheduler gets its chances to push here
        copy = self.api("GET", "/api/v1/repos/coty/copy")
        self.assertTrue(copy.get("empty"), "Forgejo pushed on its own: keep mirrors INACTIVE")
        self.api("POST", "/api/v1/repos/coty/stynpilot/push_mirrors-sync")
        for _ in range(30):
            if not self.api("GET", "/api/v1/repos/coty/copy").get("empty"):
                break
            time.sleep(2)
        self.assertFalse(self.api("GET", "/api/v1/repos/coty/copy").get("empty"), "requested sync did not push")
        self.api("DELETE", "/api/v1/repos/coty/stynpilot/push_mirrors/" + created["remote_name"])

    def test_3_pull_request_and_merge(self):
        from stynpilot.broker import forgejo_manage as fm
        self.api("POST", "/api/v1/repos/coty/stynpilot/branches", {"new_branch_name": "work/claude-drill",
                                                                     "old_branch_name": "main"})
        self.api("POST", "/api/v1/repos/coty/stynpilot/contents/pr.txt",
                 {"content": "cHIK", "message": "pr change", "branch": "work/claude-drill"})
        opened = fm.write(self.state, "stynpilot", "open_pull", {"head": "work/claude-drill", "base": "main",
                                                                "title": "Drill"}, "claude")["opened"]
        for _ in range(15):
            pull = fm.read(self.state, "stynpilot", "pull", {"number": opened["number"]})["result"]
            if pull["mergeable"] is not None:
                break
            time.sleep(1)
        self.assertEqual(pull["head_sha"], self.head("work/claude-drill"))
        done = fm.merge(self.state, {"client": "claude", "project": "stynpilot", "number": opened["number"],
                                     "head_sha": pull["head_sha"], "base": "main", "title": "Drill",
                                     "url": pull["url"], "repository_id": pull["repository_id"]})
        self.assertTrue(done["merged"])

    def test_4_reviewed_merge_into_an_integration_branch(self):
        from stynpilot.broker import forgejo_manage as fm, forgejo_review as fr
        for name, start in (("work/dev64-drill", "main"), ("work/chatgpt-drill", "main")):
            self.api("POST", "/api/v1/repos/coty/stynpilot/branches", {"new_branch_name": name,
                                                                         "old_branch_name": start})
        self.api("POST", "/api/v1/repos/coty/stynpilot/contents/review.txt",
                 {"content": "cmV2aWV3Cg==", "message": "review change", "branch": "work/chatgpt-drill"})
        opened = fm.write(self.state, "stynpilot", "open_pull", {"head": "work/chatgpt-drill", "base": "work/dev64-drill",
                                                                "title": "Reviewed"}, "chatgpt")["opened"]
        self.assertTrue(fr.record_opened(self.state, "stynpilot", opened, "chatgpt"))
        for _ in range(15):
            if fm.read(self.state, "stynpilot", "pull", {"number": opened["number"]})["result"]["mergeable"] is not None:
                break
            time.sleep(1)
        got = fr.review(self.state, "stynpilot", opened["number"], "claude",
                        head_sha=self.head("work/chatgpt-drill"), base_sha=self.head("work/dev64-drill"), comment="drill review")
        self.assertEqual(got["base_sha"], self.head("work/dev64-drill"))       # real /branches/work/... path
        done = fr.merge_reviewed(self.state, "stynpilot", opened["number"], "chatgpt", is_member=lambda c: True)
        self.assertTrue(done["merged"])
        self.assertTrue(done["base_was_the_reviewed_commit"], done)           # real git/commits parents shape


if __name__ == "__main__":
    unittest.main()
