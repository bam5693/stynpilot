"""Dev64-C: StyNpilot releases published to, and installed from, this computer's own Forgejo.

The release authority (release_authority.Authority) still builds, tests, keeps and signs the package exactly as before;
only WHERE the signed release is published changes. GitHub stays the default; a release goes here only when the
request names host ``forgejo-local`` and the owner approves it (the phone shows it).

Where: the owner-registered StyNpilot destination ``local`` (Dev64-A2: publishing.py, provider forgejo-local, one
fingerprint, token pasted on the approval page). Its exact URL names the repository; its token (write:repository on
that one repository) is used for the release API and the download. Nothing here takes a URL from an assistant, a
manifest or a server reply:

* every request goes to http://127.0.0.1:3000 + a path built here from validated parts; proxies are ignored and
  redirects are never followed (a 3xx is a failure), so the token cannot travel anywhere else;
* the repository must answer as PRIVATE, with push permission, under exactly the registered name;
* the transaction is the same as for GitHub: a DRAFT release for the exact commit (marked with this transaction's id),
  the three files uploaded and read back byte for byte, then published; the tag must then point at the approved commit.
  An existing tag for another commit, a release this transaction did not make, or more than one release for the tag
  stops it (nothing is overwritten);
* the signed manifest carries ``origin`` = forgejo-local:<owner>/<repo>; the installer downloads only from the
  registered repository named by that SIGNED origin, then checks size and SHA-256 against the signed manifest;
* Dev64-C review-4: the approved intent BINDS the exact repository (origin, URL and Forgejo's own repository id). Every
  later step (the challenge, the source push, publishing, resume, abandon) re-reads the registration and the live
  repository and stops if either is not that same repository. Re-registering the SAME repository (e.g. a renewed
  token) keeps working; any other repository never silently takes over an approval.

Why not the network-confined sandbox used for git (repo_push.loopback_gate)? Those calls run Git, which has many
ways to reach other hosts; these are single urllib requests from root to one fixed loopback address with proxies
and redirects disabled, so there is no path for the token to leave this computer.
"""
from __future__ import annotations

import hashlib
import json
import re
import secrets
import urllib.error
import urllib.parse
import urllib.request

from .. import release
from . import publishing
from .release_authority import MAX_ASSET, AuthorityError

HOST = publishing.LOCAL                         # "forgejo-local"
DESTINATION = "local"                           # the owner-registered StyNpilot destination it uses
ORIGIN = "http://127.0.0.1:3000"
_PATH = re.compile(r"/[A-Za-z0-9._~/?=&%-]{1,600}\Z")
_SEGMENT = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,99}\Z")
_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\Z")
_HEX40 = re.compile(r"[0-9a-f]{40}\Z")
PAGE, MAX_PAGES = 50, 10


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def loopback_http(method, path, token, body=None, content_type=None, max_bytes=2_000_000, timeout=120):
    """(status, bytes) from this computer's Forgejo. Fixed origin, no proxy, no redirect (a 3xx comes back as a status)."""
    if (type(path) is not str or not _PATH.fullmatch(path) or "//" in path or "/./" in path or "/../" in path
            or path.endswith(("/.", "/.."))):
        raise AuthorityError("local_address_not_allowed")
    headers = {"Authorization": "token " + token, "Accept": "application/json", "User-Agent": "stynpilot-release-local"}
    if body is not None:
        headers["Content-Type"] = content_type or "application/json"
    request = urllib.request.Request(ORIGIN + path, data=body, headers=headers, method=method)
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect)
    try:
        with opener.open(request, timeout=timeout) as reply:
            return reply.status, reply.read(max_bytes)
    except urllib.error.HTTPError as err:
        return err.code, err.read(65536)
    except (urllib.error.URLError, OSError, ValueError):
        raise AuthorityError("local_forgejo_unreachable") from None


def registration(state):
    """(owner, repo, token) of the owner-registered, unexpired StyNpilot local destination, or raise."""
    try:
        data = publishing.require_current(publishing.record(state, release.PACKAGE, DESTINATION))
    except publishing.PublishRefused as error:
        raise AuthorityError("local_release_" + error.code) from None
    match = re.fullmatch(re.escape(ORIGIN) + r"/([^/]+)/([^/]+)\.git", data["url"])
    if data["provider"] != HOST or not match or not all(_SEGMENT.fullmatch(p) for p in match.groups()):
        raise AuthorityError("local_release_destination_invalid")
    return match.group(1), match.group(2), data["token"]


def _q(text):
    return urllib.parse.quote(text, safe="")


BINDING_KEYS = frozenset({"origin", "url", "repository_id"})


def current_binding(state, *, http=None):
    """What an approval binds to: the registered repository's origin and exact URL plus Forgejo's own id for it, read
    live (it must also be private and pushable now). Shown to the owner on the phone."""
    pub = LocalPublisher(None, state, http=http)
    return {"origin": pub.origin, "url": pub.url, "repository_id": pub.repository()["id"]}


class LocalPublisher:
    """The publication half of release_authority.Authority, for this computer's Forgejo. Building, signing keys, intents
    and inspection stay with ``authority``."""

    def __init__(self, authority, state, *, http=None, binding=None):
        """``binding``: the repository an approved intent is bound to (see ``current_binding``). With it, the current
        registration AND the live repository must still be exactly that one, or nothing is done."""
        self.authority, self.state = authority, state
        self.http = http if http is not None else loopback_http
        self.owner, self.repo, self._token = registration(state)
        self.binding = binding
        if binding is not None:
            if (type(binding) is not dict or set(binding) != BINDING_KEYS or binding["url"] != self.url
                    or binding["origin"] != self.origin):
                raise AuthorityError("local_destination_changed_since_approval")
            if self.repository()["id"] != binding["repository_id"]:
                raise AuthorityError("local_repository_changed_since_approval")

    @property
    def url(self):
        return "%s/%s/%s.git" % (ORIGIN, self.owner, self.repo)

    @property
    def origin(self):
        return release.local_origin(self.owner, self.repo)

    def _api(self, method, path, body=None, content_type=None, max_bytes=2_000_000):
        if type(body) is dict:
            body, content_type = json.dumps(body).encode(), "application/json"
        return self.http(method, "/api/v1/repos/%s/%s%s" % (_q(self.owner), _q(self.repo), path), self._token,
                         body, content_type, max_bytes)

    @staticmethod
    def _json(status, body, ok=(200,)):
        if status not in ok:
            raise AuthorityError("local_forgejo_status_%d" % status)
        try:
            return json.loads(body.decode())
        except (ValueError, UnicodeDecodeError):
            raise AuthorityError("local_forgejo_reply_unreadable") from None

    # -- checks before the approval is spent -------------------------------------------------------------------------
    def repository(self):
        """The live repository: exactly the registered name, private, pushable. Returns its info or raises."""
        status, body = self._api("GET", "")
        if status != 200:
            raise AuthorityError("local_forgejo_status_%d" % status)
        info = self._json(status, body)
        if str(info.get("full_name", "")).lower() != ("%s/%s" % (self.owner, self.repo)).lower():
            raise AuthorityError("local_repository_identity_differs")
        if info.get("private") is not True:
            raise AuthorityError("local_repository_not_private")
        if not (info.get("permissions") or {}).get("push"):
            raise AuthorityError("push_permission")
        if type(info.get("id")) is not int or info["id"] <= 0:
            raise AuthorityError("local_forgejo_reply_invalid")
        return info

    def check_token(self):
        try:
            info = self.repository()
        except AuthorityError as error:
            return {"ok": False, "why": error.code}
        if self.binding is not None and info["id"] != self.binding["repository_id"]:
            return {"ok": False, "why": "local_repository_changed_since_approval"}
        return {"ok": True, "why": "push_permission"}

    def commit_present(self, commit):
        if not _HEX40.fullmatch(commit or ""):
            raise AuthorityError("commit_invalid")
        status, body = self._api("GET", "/git/commits/%s?stat=false&verification=false&files=false" % commit)
        if status == 404:
            return False
        return self._json(status, body).get("sha") == commit

    def preflight(self, intent):
        """As Authority.preflight, against the local Forgejo. No external effect."""
        check = self.check_token()
        if not check.get("ok"):
            raise AuthorityError("local_forgejo_not_usable_%s" % check.get("why", "unknown"))
        tagged = self.tag_commit(release.tag_for_version(intent["version"]))
        if tagged is not None and tagged != intent["commit"]:
            raise AuthorityError("tag_exists_for_a_different_commit")
        push = intent.get("push")
        if push is None and not self.commit_present(intent["commit"]):
            raise AuthorityError("commit_not_in_local_forgejo_push_it_first")
        a = self.authority
        a.intent(intent["commit"], intent["version"], intent.get("review_note", ""), intent["from_min"],
                 push=None if push is None else {"branch": push["branch"], "expected_remote": push["expected_remote"]})
        a._inspect(a._dir(intent["commit"]) / ("stynpilot_%s_all.deb" % intent["version"]), intent["version"])
        try:
            self.manifest_for(intent, ["preflight"])
        except release.ReleaseError as error:
            raise AuthorityError("manifest_would_be_refused_%s" % str(error)[:40]) from None

    def manifest_for(self, intent, notes):
        rid = self.binding["repository_id"] if self.binding is not None else self.repository()["id"]
        manifest = dict(self.authority.manifest_for(intent, notes), origin=self.origin, repository_id=rid)
        release.validate_manifest(manifest)
        return manifest

    # -- the transaction ---------------------------------------------------------------------------------------------
    def tag_commit(self, tag):
        status, body = self._api("GET", "/tags/%s" % _q(tag))
        if status == 404:
            return None
        sha = (self._json(status, body).get("commit") or {}).get("sha")
        if type(sha) is not str or not _HEX40.fullmatch(sha):
            raise AuthorityError("tag_points_at_something_unexpected")
        return sha

    def _all_releases(self):
        out = []
        for page in range(1, MAX_PAGES + 1):
            listed = self._json(*self._api("GET", "/releases?limit=%d&page=%d" % (PAGE, page)))
            if type(listed) is not list:
                raise AuthorityError("local_forgejo_reply_invalid")
            out.extend(listed)
            if len(listed) < PAGE:
                return out
        raise AuthorityError("local_release_list_too_long_to_check")

    def _releases(self, tag):
        return [r for r in self._all_releases() if r.get("tag_name") == tag]

    def _owned(self, info, manifest, commit, rid):
        marker = "stynpilot-release-transaction:%s" % rid
        body = info.get("body") if type(info.get("body")) is str else ""
        if (marker not in body.splitlines() or info.get("tag_name") != manifest["tag"]        # the exact line, not a substring
                or info.get("target_commitish") != commit or manifest.get("origin") != self.origin):
            raise AuthorityError("existing_release_not_owned_by_this_transaction")

    def draft(self, manifest, commit, rid):
        tag = manifest["tag"]
        existing = self.tag_commit(tag)
        if existing is not None and existing != commit:
            raise AuthorityError("tag_exists_for_a_different_commit")
        found = self._releases(tag)
        if len(found) > 1:
            raise AuthorityError("more_than_one_release_for_that_tag")
        if found:
            self._owned(found[0], manifest, commit, rid)
            if not found[0].get("draft"):
                raise AuthorityError("release_is_already_public")
            return found[0]["id"]
        if existing is not None:
            raise AuthorityError("tag_exists_but_no_release_to_resume")
        if not self.commit_present(commit):
            raise AuthorityError("commit_not_in_local_forgejo")
        status, body = self._api("POST", "/releases", {
            "tag_name": tag, "target_commitish": commit, "name": tag, "draft": True, "prerelease": True,
            "body": "Built from commit %s and signed after owner approval.\nstynpilot-release-transaction:%s" % (commit, rid)})
        rid_out = self._json(status, body, ok=(201,)).get("id")
        if type(rid_out) is not int:
            raise AuthorityError("local_forgejo_reply_invalid")
        return rid_out

    def still_private(self, manifest, release_id=None):
        """True only when the tag does not exist and every release for it (this transaction's included) is a draft."""
        tag = manifest["tag"]
        if self.tag_commit(tag) is not None:
            return False
        if release_id is not None:
            status, body = self._api("GET", "/releases/%d" % int(release_id))
            if status == 200:
                if self._json(status, body).get("draft") is not True:
                    return False
            elif status != 404:
                raise AuthorityError("local_forgejo_status_%d" % status)
        return not any(r.get("draft") is not True for r in self._releases(tag))

    def _assets(self, release_id):
        info = self._json(*self._api("GET", "/releases/%d" % int(release_id)))
        assets = info.get("assets") or []
        names = [a.get("name") for a in assets]
        if len(names) != len(set(names)):
            raise AuthorityError("release_has_duplicate_asset_names")      # never guess which one to keep or delete
        return info, {a.get("name"): a for a in assets}

    def _asset_bytes(self, asset):
        uuid = asset.get("uuid")
        if type(uuid) is not str or not _UUID.fullmatch(uuid):
            raise AuthorityError("asset_reference_invalid")
        status, body = self.http("GET", "/attachments/%s" % uuid, self._token, None, None, MAX_ASSET + 1)
        if status != 200:
            raise AuthorityError("asset_unreadable_status_%d" % status)
        return body

    def _matches(self, asset, content):
        if asset.get("size") != len(content):
            return False
        return hashlib.sha256(self._asset_bytes(asset)).digest() == hashlib.sha256(content).digest()

    def upload_and_verify(self, release_id, manifest, signature, data, commit, rid):
        if len(data) != manifest["size"] or hashlib.sha256(data).hexdigest() != manifest["sha256"]:
            raise AuthorityError("package_bytes_differ_from_the_approved_package")
        want, kinds = self.authority._expected_files(manifest, signature, data), self.authority._kinds(manifest)
        info, have = self._assets(release_id)
        self._owned(info, manifest, commit, rid)
        if not info.get("draft"):
            raise AuthorityError("release_is_already_public")
        for name, content in want.items():
            asset = have.get(name)
            if asset is not None and self._matches(asset, content):
                continue
            if asset is not None:
                status, _ = self._api("DELETE", "/releases/%d/assets/%d" % (int(release_id), int(asset["id"])))
                if status != 204:
                    raise AuthorityError("could_not_replace_a_wrong_asset")
            boundary = "stynpilot-" + secrets.token_hex(16)
            body = (("--%s\r\nContent-Disposition: form-data; name=\"attachment\"; filename=\"%s\"\r\n"
                     "Content-Type: %s\r\n\r\n" % (boundary, name, kinds[name])).encode("ascii") + content
                    + ("\r\n--%s--\r\n" % boundary).encode("ascii"))
            status, _ = self._api("POST", "/releases/%d/assets?name=%s" % (int(release_id), _q(name)), body,
                                  "multipart/form-data; boundary=" + boundary, max_bytes=200_000)
            if status != 201:
                raise AuthorityError("upload_failed_%s_status_%d" % (name[:30], status))
        self.verify_assets(release_id, manifest, signature, data)

    def verify_assets(self, release_id, manifest, signature, data):
        info, have = self._assets(release_id)
        want = self.authority._expected_files(manifest, signature, data)
        if set(have) != set(want) or len(info.get("assets") or []) != len(want):
            raise AuthorityError("release_assets_are_not_exactly_the_approved_three")
        for name, content in want.items():
            if not self._matches(have[name], content):
                raise AuthorityError("asset_content_differs_%s" % name[:30])
        return info

    def make_public(self, release_id, manifest, signature, data, commit, rid):
        info, _ = self._assets(release_id)
        self._owned(info, manifest, commit, rid)
        if info.get("draft"):
            self.verify_assets(release_id, manifest, signature, data)
            self._json(*self._api("PATCH", "/releases/%d" % int(release_id), {"draft": False, "prerelease": True}))
        if self.tag_commit(manifest["tag"]) != commit:
            raise AuthorityError("published_tag_does_not_point_at_the_approved_commit")
        info = self.verify_assets(release_id, manifest, signature, data)
        if info.get("draft") or info.get("tag_name") != manifest["tag"]:
            raise AuthorityError("release_not_public_as_expected")
        return {"tag": manifest["tag"], "release_id": release_id, "host": HOST}


def download(state, manifest, *, http=None):
    """The installer's download of a local-origin release: only from the registered repository that the SIGNED origin
    names, only the published release for the signed tag whose tag points at the signed commit. Returns the bytes;
    the caller compares size and SHA-256 with the signed manifest. Raises release.ReleaseError."""
    http = http if http is not None else loopback_http
    try:
        parts = release.local_origin_parts(release.validate_manifest(manifest))
        owner, repo, token = registration(state)
        if not parts or (parts[0].lower(), parts[1].lower()) != (owner.lower(), repo.lower()):
            raise release.ReleaseError("release_origin_is_not_the_registered_local_repository")
        if "repository_id" in manifest:          # the SAME private repository, not just the same name
            live = LocalPublisher(None, state, http=http).repository()
            if live["id"] != manifest["repository_id"]:
                raise release.ReleaseError("local_release_repository_is_not_the_signed_one")
        base = "/api/v1/repos/%s/%s" % (_q(owner), _q(repo))
        status, body = http("GET", "%s/tags/%s" % (base, _q(manifest["tag"])), token)
        if status != 200 or (json.loads(body.decode()).get("commit") or {}).get("sha") != manifest["git_commit"]:
            raise release.ReleaseError("local_release_tag_does_not_match_the_signed_commit")
        status, body = http("GET", "%s/releases/tags/%s" % (base, _q(manifest["tag"])), token)
        info = json.loads(body.decode()) if status == 200 else None
        if type(info) is not dict or info.get("draft") is not False or info.get("tag_name") != manifest["tag"]:
            raise release.ReleaseError("local_release_not_published")
        named = [a for a in info.get("assets") or [] if a.get("name") == manifest["asset"]]
        if len(named) != 1 or type(named[0].get("uuid")) is not str or not _UUID.fullmatch(named[0]["uuid"]):
            raise release.ReleaseError("local_release_asset_missing_or_ambiguous")
        status, data = http("GET", "/attachments/%s" % named[0]["uuid"], token, None, None, manifest["size"] + 1)
        if status != 200:
            raise release.ReleaseError("download_failed")
        return data
    except AuthorityError as error:
        raise release.ReleaseError(error.code) from None
    except (ValueError, UnicodeDecodeError, AttributeError):
        raise release.ReleaseError("download_failed") from None
