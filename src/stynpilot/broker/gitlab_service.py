"""Fixed GitLab project service account verification. No broad API token."""

from datetime import date, datetime, timezone
import hashlib
import json
import re
from urllib import error, request

from ..repo_git import WorkspaceError

PROJECT = 88611592
ORIGIN = "https://gitlab.com/deckplayhq-group/deckplay-hq.git"
REPOSITORY = "deckplay-gitlab"
ACCOUNTS = {
    "intake": ("stynpilot-deckplay-intake", 44930949, "read_repository", 20),
    "publisher": ("stynpilot-deckplay-publisher", 44930954, "write_repository", 30),
}
INSTALL = "gitlab_service_credential"
REVOKE = "gitlab_service_revoke"
SECRET_ACTIONS = frozenset({"repo_credential", INSTALL, "mirror_destination", "publish_destination",
                            "forgejo_mirror_add"})          # Dev64-D: the private GitHub/GitLab copy's target token
ACTIONS = frozenset({INSTALL, REVOKE})
SELF = "/api/v4/personal_access_tokens/self"
ASSOCIATIONS = SELF + "/associations?min_access_level=10&per_page=2"
# Classic tokens are ``glpat-`` plus base64url text. Routable tokens, which GitLab.com issues now, append up to two
# dot-separated trailers (``glpat-<body>.01.<crc>``). The same source text is the page's browser-side check (also valid
# JavaScript), so a token the installer accepts is never refused before the fingerprint prompt.
TOKEN_PATTERN = r"^glpat-[A-Za-z0-9_-]{16,244}(?:\.[A-Za-z0-9_-]{1,32}){0,2}$"
MAX_TOKEN = 320
_TOKEN = re.compile(TOKEN_PATTERN)


def digest(token):
    if type(token) is not str or len(token) > MAX_TOKEN or "\n" in token or not _TOKEN.fullmatch(token):
        raise WorkspaceError("repository_credential_invalid")
    return hashlib.sha256(token.encode("ascii")).hexdigest()


class _NoRedirect(request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _call(path, token, method):
    if (method, path) not in {("GET", SELF), ("GET", ASSOCIATIONS), ("DELETE", SELF)}:
        raise WorkspaceError("repository_provider_endpoint_invalid")
    opener = request.build_opener(request.ProxyHandler({}), _NoRedirect())
    try:
        with opener.open(request.Request("https://gitlab.com" + path, method=method, headers={
            "Accept": "application/json", "PRIVATE-TOKEN": token,
        }), timeout=8) as response:
            if method == "DELETE":
                return response.status == 204
            if (response.status != 200 or response.headers.get("X-Next-Page", "").strip()
                    or re.search(r'rel=["\']?next\b', response.headers.get("Link", ""), re.I)):
                raise ValueError
            raw = response.read(32769)
            if len(raw) > 32768:
                raise ValueError
            row = json.loads(raw)
            if type(row) is not dict:
                raise ValueError
            return row
    except (OSError, ValueError, error.HTTPError):
        raise WorkspaceError("repository_service_verification_unavailable") from None


class GitLabService:
    def __init__(self, http=_call):
        self.http = http

    def validate(self, purpose, token, now):
        digest(token)
        _, principal, scope, role = ACCOUNTS[purpose]
        row = self.http(SELF, token, "GET")
        provider_id, expiry = row.get("id"), row.get("expires_at")
        try:
            expires = int(datetime.combine(date.fromisoformat(expiry), datetime.min.time(), timezone.utc).timestamp())
        except (ValueError, TypeError, OverflowError, OSError):
            raise WorkspaceError("repository_service_expiry_invalid") from None
        if (type(provider_id) is not int or provider_id < 1 or type(row.get("user_id")) is not int
                or row["user_id"] != principal or row.get("scopes") != [scope] or row.get("granular_scopes")
                or row.get("active") is not True or row.get("revoked") is not False):
            raise WorkspaceError("repository_service_identity_or_scope_mismatch")
        if not 360 < expires - now <= 90 * 86400:
            raise WorkspaceError("repository_service_expiry_invalid")
        associations = self.http(ASSOCIATIONS, token, "GET")
        projects = associations.get("projects")
        if associations.get("groups") != [] or type(projects) is not list or len(projects) != 1:
            raise WorkspaceError("repository_service_membership_mismatch")
        project = projects[0]
        if (type(project) is not dict or type(project.get("id")) is not int or project["id"] != PROJECT
                or project.get("web_url") != ORIGIN.removesuffix(".git") or project.get("visibility") != "private"
                or project.get("access_levels") != {"project_access_level": role, "group_access_level": None}):
            raise WorkspaceError("repository_service_membership_mismatch")
        return {"provider_id": provider_id, "expires": expires}

    def revoke(self, token):
        try:
            return self.http(SELF, token, "DELETE") is True
        except WorkspaceError:
            return False
