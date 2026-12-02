"""Project-scoped private workspace identity (Dev56).

Names are deterministic, but a name is NOT an authorization. The installer must
also establish enrollment, project access and the appropriate version floor.
Keep StyNpilot's existing namespace compatible; never infer a repository from
an arbitrary project name or from an assistant-supplied URL.
"""
import hashlib
import re

STYNPILOT = "stynpilot"
DECKPLAY = "deckplay-hq"
# Explicit registry. New projects need a reviewed source and access policy first.
PROJECTS = frozenset((STYNPILOT, DECKPLAY))
_CLIENT = re.compile(r"[A-Za-z0-9._:-]{1,128}\Z")
_PRIVATE = re.compile(r"([a-z0-9][a-z0-9_-]{0,10})-dev-([0-9a-f]{32})\Z")


def private_name(project, client):
    if type(project) is not str or project not in PROJECTS:
        raise ValueError("private_project_not_registered")
    if type(client) is not str or not _CLIENT.fullmatch(client):
        raise ValueError("checkout_client_invalid")
    return project + "-dev-" + hashlib.sha256(client.encode("ascii")).hexdigest()[:32]


def reserved(name):
    """Reserve known prefixes (even malformed) and future private-name shapes."""
    return type(name) is str and (
        any(name.startswith(project + "-dev-") for project in PROJECTS)
        or bool(_PRIVATE.fullmatch(name)))


def project_for(name):
    """Return the registered project only for a canonical private name."""
    match = _PRIVATE.fullmatch(name) if type(name) is str else None
    return match.group(1) if match and match.group(1) in PROJECTS else None


def owned_by(name, client):
    project = project_for(name)
    if project is None:
        return False
    try:
        return private_name(project, client) == name
    except ValueError:
        return False
