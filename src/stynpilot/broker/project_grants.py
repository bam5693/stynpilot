"""Root-held authorization for future project families.

An owner-approved grant is separate from recoverable job rows and folder names.
One project grant can authorize several assistants; routine work is then GREEN.
No existing repository, remote, or live project is imported by this book.
"""
import json
import re
import secrets
from pathlib import Path

from .. import project_workspaces as pw, vault

ZERO = "0" * 64
_REV = re.compile(r"[0-9a-f]{64}\Z")
_CLIENT = re.compile(r"[A-Za-z0-9._:-]{1,128}\Z")


class GrantError(Exception):
    def __init__(self, code):
        self.code = code
        super().__init__(code)


def validate(project, clients):
    if not pw.valid_project(project) or project in pw.PROJECTS:
        raise GrantError("project_name_invalid")
    if (type(clients) is not list or len(clients) > 8
            or any(type(client) is not str or not _CLIENT.fullmatch(client) for client in clients)
            or sorted(set(clients)) != clients):
        raise GrantError("project_clients_invalid")


class Book:
    def __init__(self, directory):
        self.dir = Path(directory)

    def _path(self, project):
        validate(project, [])
        return self.dir / ("project-grant-" + project + ".json")

    def read(self, project):
        path = self._path(project)
        try:
            row = json.loads(vault._read_private(path, 16384))
        except FileNotFoundError:
            return {"project": project, "revision": ZERO, "clients": []}
        except (OSError, ValueError, vault.VaultError):
            raise GrantError("project_grant_untrusted") from None
        if (type(row) is not dict or set(row) != {"project", "revision", "clients"}
                or row["project"] != project or type(row["revision"]) is not str
                or not _REV.fullmatch(row["revision"]) or row["revision"] == ZERO):
            raise GrantError("project_grant_untrusted")
        try:
            validate(project, row["clients"])
        except GrantError:
            raise GrantError("project_grant_untrusted") from None
        return row

    def replace(self, project, clients, expected):
        """Caller holds exclusive installer admission and verified owner approval."""
        validate(project, clients)
        if self.read(project)["revision"] != expected:
            raise GrantError("project_grant_changed")
        row = {"project": project, "revision": secrets.token_hex(32), "clients": clients}
        try:
            vault._write_atomic(self.dir, self._path(project).name, json.dumps(row).encode())
        except (OSError, vault.VaultError):
            raise GrantError("project_grant_write_unverified") from None
        return row

    def permits(self, project, client):
        try:
            return client in self.read(project)["clients"]
        except GrantError:
            return False

    def owner(self, name):
        project = pw.project_for(name)
        if project is None or project in pw.PROJECTS:
            return None
        try:
            return next((client for client in self.read(project)["clients"] if pw.owned_by(name, client)), None)
        except GrantError:
            return None
