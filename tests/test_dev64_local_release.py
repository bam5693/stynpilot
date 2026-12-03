"""Dev64-C: signed StyNpilot releases published to, and installed from, this computer's own Forgejo."""
import hashlib
import json
import re
import tempfile
import unittest
from pathlib import Path

from stynpilot import release
from stynpilot.broker import publishing, release_local
from stynpilot.broker.release_authority import Authority, AuthorityError

TOKEN = "c" * 40
COMMIT, OTHER = "a" * 40, "b" * 40
OWNER, REPO = "coty", "stynpilot"
URL = "http://127.0.0.1:3000/%s/%s.git" % (OWNER, REPO)
RID = "f" * 64


class FakeForgejo:
    """Just enough of the Gitea/Forgejo API: repository, commits, tags, releases (drafts), attachments."""

    def __init__(self):
        self.private, self.push, self.full_name = True, True, "%s/%s" % (OWNER, REPO)
        self.repo_id = 7
        self.commits = {COMMIT}
        self.tags = {}                       # tag -> commit
        self.releases = {}                   # id -> dict
        self.files = {}                      # uuid -> bytes
        self.calls = []
        self.down = False
        self.next = 1

    def __call__(self, method, path, token, body=None, content_type=None, max_bytes=2_000_000):
        self.calls.append((method, path))
        if self.down:
            raise AuthorityError("local_forgejo_unreachable")
        if token != TOKEN:
            return 401, b"{}"
        base = "/api/v1/repos/%s/%s" % (OWNER, REPO)
        if path.startswith("/attachments/"):
            uuid = path.rsplit("/", 1)[1]
            return (200, self.files[uuid][:max_bytes]) if uuid in self.files else (404, b"")
        if not path.startswith(base):
            return 404, b"{}"
        rest = path[len(base):]
        js = lambda obj, status=200: (status, json.dumps(obj).encode())
        if rest == "":
            return js({"id": self.repo_id, "full_name": self.full_name, "private": self.private,
                       "permissions": {"push": self.push}})
        m = re.fullmatch(r"/git/commits/([0-9a-f]{40})\?.*", rest)
        if m:
            return js({"sha": m.group(1)}) if m.group(1) in self.commits else (404, b"{}")
        m = re.fullmatch(r"/tags/(.+)", rest)
        if m:
            tag = m.group(1)
            return js({"name": tag, "commit": {"sha": self.tags[tag]}}) if tag in self.tags else (404, b"{}")
        if re.fullmatch(r"/releases\?limit=\d+&page=\d+", rest):
            page = int(rest.rsplit("=", 1)[1])
            return js(list(self.releases.values())[(page - 1) * 50:page * 50])
        m = re.fullmatch(r"/releases/tags/(.+)", rest)
        if m:
            found = [r for r in self.releases.values() if r["tag_name"] == m.group(1) and not r["draft"]]
            return js(found[0]) if found else (404, b"{}")
        if rest == "/releases" and method == "POST":
            data = json.loads(body)
            rid = self.next
            self.next += 1
            self.releases[rid] = {"id": rid, "tag_name": data["tag_name"], "target_commitish": data["target_commitish"],
                                  "body": data["body"], "draft": data["draft"], "assets": []}
            return js(self.releases[rid], 201)
        m = re.fullmatch(r"/releases/(\d+)", rest)
        if m:
            info = self.releases.get(int(m.group(1)))
            if info is None:
                return 404, b"{}"
            if method == "PATCH":
                if json.loads(body)["draft"] is False and info["draft"]:
                    info["draft"] = False
                    self.tags.setdefault(info["tag_name"], info["target_commitish"])
            return js(info)
        m = re.fullmatch(r"/releases/(\d+)/assets\?name=(.+)", rest)
        if m and method == "POST":
            info = self.releases[int(m.group(1))]
            content = body.split(b"\r\n\r\n", 1)[1].rsplit(b"\r\n--", 1)[0]
            uuid = "%08x-0000-4000-8000-%012x" % (len(self.files), self.next)
            self.next += 1
            self.files[uuid] = content
            info["assets"].append({"id": self.next, "name": m.group(2), "size": len(content), "uuid": uuid})
            return js({}, 201)
        m = re.fullmatch(r"/releases/(\d+)/assets/(\d+)", rest)
        if m and method == "DELETE":
            info = self.releases[int(m.group(1))]
            info["assets"] = [a for a in info["assets"] if a["id"] != int(m.group(2))]
            return 204, b""
        return 404, b"{}"


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(__import__("shutil").rmtree, self.tmp)
        self.state = self.tmp / "state"
        self.state.mkdir()
        publishing.save(self.state, {"client": "claude", "project": "stynpilot", "destination": "local",
                                     "provider": "forgejo-local", "url": URL, "routine": False, "days": 30}, TOKEN)
        self.forgejo = FakeForgejo()
        self.authority = Authority(self.tmp / "auth", clock=lambda: 1796300000)
        self.authority.init_key()
        self.pub = release_local.LocalPublisher(self.authority, self.state, http=self.forgejo)
        self.data = b"D" * 2048
        intent = {"version": "0.1.0~dev64", "sha256": hashlib.sha256(self.data).hexdigest(), "size": len(self.data),
                  "commit": COMMIT, "from_min": ""}
        self.manifest = self.pub.manifest_for(intent, ["test"])
        self.signature = self.authority.sign(self.manifest)


class ManifestTests(Base):
    def test_signed_origin_and_legacy_compatibility(self):
        self.assertEqual(self.manifest["origin"], "forgejo-local:coty/stynpilot")
        keys = {self.authority.key_entry()["key_id"]: self.authority._private().public_key()}
        self.assertTrue(release.verify(self.manifest, self.signature, keys))
        tampered = dict(self.manifest, origin="forgejo-local:someone/else")
        with self.assertRaisesRegex(release.ReleaseError, "signature_not_trusted"):
            release.verify(tampered, self.signature, keys)
        legacy = {k: v for k, v in self.manifest.items() if k not in ("origin", "repository_id")}   # old GitHub shape
        release.validate_manifest(legacy)
        self.assertTrue(release.download_url(legacy).startswith("https://github.com/"))
        with self.assertRaisesRegex(release.ReleaseError, "origin_is_local"):
            release.download_url(self.manifest)                                      # never fetched from GitHub
        for bad in ("forgejo-local:a/b/c", "https://evil/x", "forgejo-local:../x", "forgejo-local:a/.."):
            with self.subTest(bad=bad), self.assertRaises(release.ReleaseError):
                release.validate_manifest(dict(self.manifest, origin=bad))


class PublishTests(Base):
    def publish(self):
        rid = self.pub.draft(self.manifest, COMMIT, RID)
        self.pub.upload_and_verify(rid, self.manifest, self.signature, self.data, COMMIT, RID)
        return rid, self.pub.make_public(rid, self.manifest, self.signature, self.data, COMMIT, RID)

    def test_full_transaction_and_resume(self):
        self.assertTrue(self.pub.check_token()["ok"])
        rid = self.pub.draft(self.manifest, COMMIT, RID)
        self.assertEqual(self.pub.draft(self.manifest, COMMIT, RID), rid)            # resume finds its own draft
        self.assertTrue(self.pub.still_private(self.manifest, rid))
        self.pub.upload_and_verify(rid, self.manifest, self.signature, self.data, COMMIT, RID)
        self.pub.upload_and_verify(rid, self.manifest, self.signature, self.data, COMMIT, RID)   # idempotent
        self.assertEqual(len(self.forgejo.releases[rid]["assets"]), 3)
        self.assertTrue(self.pub.still_private(self.manifest, rid))
        done = self.pub.make_public(rid, self.manifest, self.signature, self.data, COMMIT, RID)
        self.assertEqual(done["host"], "forgejo-local")
        self.assertEqual(self.forgejo.tags[self.manifest["tag"]], COMMIT)
        self.assertFalse(self.pub.still_private(self.manifest, rid))
        self.pub.make_public(rid, self.manifest, self.signature, self.data, COMMIT, RID)   # repeat: still fine
        self.assertTrue(all(path.startswith(("/api/v1/repos/coty/stynpilot", "/attachments/"))
                            for _, path in self.forgejo.calls))

    def test_identity_privacy_and_permission(self):
        for attr, value, why in (("private", False, "not_private"), ("push", False, "push_permission"),
                                 ("full_name", "coty/other", "identity_differs")):
            original = getattr(self.forgejo, attr)
            setattr(self.forgejo, attr, value)
            with self.subTest(attr=attr):
                check = self.pub.check_token()
                self.assertFalse(check["ok"])
                self.assertIn(why, check["why"])
            setattr(self.forgejo, attr, original)

    def test_wrong_commit_tag_and_foreign_releases_stop(self):
        self.forgejo.tags[self.manifest["tag"]] = OTHER
        with self.assertRaisesRegex(AuthorityError, "tag_exists_for_a_different_commit"):
            self.pub.draft(self.manifest, COMMIT, RID)
        del self.forgejo.tags[self.manifest["tag"]]
        with self.assertRaisesRegex(AuthorityError, "commit_not_in_local_forgejo"):
            self.pub.draft(self.manifest, OTHER, RID)
        rid = self.pub.draft(self.manifest, COMMIT, RID)
        with self.assertRaisesRegex(AuthorityError, "not_owned_by_this_transaction"):
            self.pub.draft(self.manifest, COMMIT, "e" * 64)                          # another transaction's draft
        self.forgejo.releases[99] = dict(self.forgejo.releases[rid], id=99)
        with self.assertRaisesRegex(AuthorityError, "more_than_one_release"):
            self.pub.draft(self.manifest, COMMIT, RID)

    def test_wrong_bytes_and_extra_assets_stop(self):
        rid = self.pub.draft(self.manifest, COMMIT, RID)
        with self.assertRaisesRegex(AuthorityError, "package_bytes_differ"):
            self.pub.upload_and_verify(rid, self.manifest, self.signature, b"X" * 2048, COMMIT, RID)
        self.pub.upload_and_verify(rid, self.manifest, self.signature, self.data, COMMIT, RID)
        self.forgejo.releases[rid]["assets"].append({"id": 500, "name": "extra.txt", "size": 1, "uuid": "0" * 8 + "-0000-4000-8000-" + "0" * 12})
        with self.assertRaisesRegex(AuthorityError, "exactly_the_approved_three"):
            self.pub.make_public(rid, self.manifest, self.signature, self.data, COMMIT, RID)
        self.assertTrue(self.pub.still_private(self.manifest, rid))                  # nothing was published

    def test_unavailable_forgejo_fails_closed(self):
        self.forgejo.down = True
        with self.assertRaises(AuthorityError):
            self.pub.still_private(self.manifest)
        with self.assertRaises(AuthorityError):
            self.pub.draft(self.manifest, COMMIT, RID)

    def test_exact_marker_duplicates_and_origin(self):
        rid = self.pub.draft(self.manifest, COMMIT, RID)
        info = self.forgejo.releases[rid]
        info["body"] = "built\nnot-stynpilot-release-transaction:%s" % RID               # a substring is not the marker
        with self.assertRaisesRegex(AuthorityError, "not_owned_by_this_transaction"):
            self.pub.draft(self.manifest, COMMIT, RID)
        info["body"] = "built\nstynpilot-release-transaction:%s" % RID
        with self.assertRaisesRegex(AuthorityError, "not_owned_by_this_transaction"):     # signed for another repository
            self.pub.draft(dict(self.manifest, origin="forgejo-local:coty/other"), COMMIT, RID)
        self.pub.upload_and_verify(rid, self.manifest, self.signature, self.data, COMMIT, RID)
        info["assets"].append(dict(info["assets"][0], id=900))
        with self.assertRaisesRegex(AuthorityError, "duplicate_asset_names"):
            self.pub.upload_and_verify(rid, self.manifest, self.signature, self.data, COMMIT, RID)

    def test_binding_to_the_exact_repository(self):
        binding = release_local.current_binding(self.state, http=self.forgejo)
        self.assertEqual(binding, {"origin": "forgejo-local:coty/stynpilot", "url": URL, "repository_id": 7})
        release_local.LocalPublisher(self.authority, self.state, http=self.forgejo, binding=binding)
        publishing.save(self.state, {"client": "claude", "project": "stynpilot", "destination": "local",   # renewed token,
                                     "provider": "forgejo-local", "url": URL, "routine": False, "days": 30}, "d" * 40)  # same repo
        self.forgejo_token(lambda: release_local.LocalPublisher(self.authority, self.state, http=self.forgejo,
                                                                binding=binding))
        self.forgejo.repo_id = 8                                                       # same name, different repository
        with self.assertRaisesRegex(AuthorityError, "local_repository_changed_since_approval"):
            self.forgejo_token(lambda: release_local.LocalPublisher(self.authority, self.state, http=self.forgejo,
                                                                    binding=binding))
        publishing.save(self.state, {"client": "claude", "project": "stynpilot", "destination": "local",
                                     "provider": "forgejo-local", "url": "http://127.0.0.1:3000/coty/other.git",
                                     "routine": False, "days": 30}, TOKEN)
        with self.assertRaisesRegex(AuthorityError, "local_destination_changed_since_approval"):
            release_local.LocalPublisher(self.authority, self.state, http=self.forgejo, binding=binding)

    def forgejo_token(self, make):
        global TOKEN
        old, TOKEN = TOKEN, "d" * 40                                                   # the fake now accepts the renewed token
        try:
            return make()
        finally:
            TOKEN = old

    def test_registration_is_required(self):
        publishing.remove(self.state, {"project": "stynpilot", "destination": "local"})
        with self.assertRaisesRegex(AuthorityError, "not_registered"):
            release_local.LocalPublisher(self.authority, self.state, http=self.forgejo)


class DownloadTests(PublishTests):
    def test_installer_downloads_only_the_signed_registered_release(self):
        self.publish()
        data = release_local.download(self.state, self.manifest, http=self.forgejo)
        self.assertEqual(hashlib.sha256(data).hexdigest(), self.manifest["sha256"])

    def test_installer_checks_the_signed_repository_id(self):
        self.publish()
        self.assertEqual(self.manifest["repository_id"], 7)
        self.forgejo.repo_id = 8                                                     # same name, another repository
        with self.assertRaisesRegex(release.ReleaseError, "not_the_signed_one"):
            release_local.download(self.state, self.manifest, http=self.forgejo)
        self.forgejo.repo_id, self.forgejo.private = 7, False
        with self.assertRaisesRegex(release.ReleaseError, "not_private"):
            release_local.download(self.state, self.manifest, http=self.forgejo)
        legacy_local = {k: v for k, v in self.manifest.items() if k != "repository_id"}   # earlier local shape stays valid
        release.validate_manifest(legacy_local)
        with self.assertRaises(release.ReleaseError):
            release.validate_manifest({k: v for k, v in self.manifest.items() if k != "origin"})  # id needs an origin

    def test_installer_refusals(self):
        rid = self.pub.draft(self.manifest, COMMIT, RID)
        self.pub.upload_and_verify(rid, self.manifest, self.signature, self.data, COMMIT, RID)
        with self.assertRaises(release.ReleaseError):                                # still a draft: not installable
            release_local.download(self.state, self.manifest, http=self.forgejo)
        self.pub.make_public(rid, self.manifest, self.signature, self.data, COMMIT, RID)
        for change, code in (({"origin": "forgejo-local:someone/stynpilot"}, "not_the_registered_local_repository"),
                             ({"git_commit": OTHER}, "tag_does_not_match")):
            with self.subTest(code=code), self.assertRaisesRegex(release.ReleaseError, code):
                release_local.download(self.state, dict(self.manifest, **change), http=self.forgejo)
        self.forgejo.down = True
        with self.assertRaises(release.ReleaseError):
            release_local.download(self.state, self.manifest, http=self.forgejo)

    def test_upgrader_uses_the_local_path_and_never_the_internet(self):
        from stynpilot.broker import upgrade
        self.publish()
        up = upgrade.Upgrader.__new__(upgrade.Upgrader)
        up.ex = type("Ex", (), {"dir": self.state})()
        up.fetch = lambda *a, **k: self.fail("the internet fetch must not be used")
        up.local_fetch = lambda state, manifest: release_local.download(state, manifest, http=self.forgejo)
        dest = self.tmp / "pkg.deb"
        up.download(self.manifest, dest)
        self.assertEqual(dest.read_bytes(), self.data)
        up.local_fetch = lambda state, manifest: b"Y" * len(self.data)              # wrong bytes from the server
        with self.assertRaisesRegex(upgrade.UpgradeRefused, "does_not_match_signed_manifest"):
            up.download(self.manifest, self.tmp / "pkg2.deb")


class LoopbackHttpTests(unittest.TestCase):
    def test_only_clean_paths_on_the_fixed_origin(self):
        for path in ("//evil.example/x", "/api/../x", "/a/./b", "relative", "/a b", "/a\r\nHost: x", "/x/.."):
            with self.subTest(path=path), self.assertRaisesRegex(AuthorityError, "local_address_not_allowed"):
                release_local.loopback_http("GET", path, TOKEN)

    def test_no_proxy_and_no_redirect(self):
        import urllib.request
        from unittest.mock import patch
        built = []
        real = urllib.request.build_opener

        def spy(*handlers):
            built.append(handlers)
            raise OSError("stop before any connection")
        with patch.object(urllib.request, "build_opener", spy):
            with self.assertRaisesRegex(OSError, "stop before"):
                release_local.loopback_http("GET", "/api/v1/version", TOKEN)
        handlers = built[0]
        self.assertTrue(any(isinstance(h, urllib.request.ProxyHandler) and h.proxies == {} for h in handlers))
        self.assertIn(release_local._NoRedirect, handlers)
        self.assertIs(real, urllib.request.build_opener)


if __name__ == "__main__":
    unittest.main()
