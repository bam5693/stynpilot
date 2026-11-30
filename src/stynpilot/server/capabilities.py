"""Fixed, versioned operation contracts for MCP clients that cache tool lists."""

from dataclasses import dataclass
from typing import Annotated, Callable, Literal, Optional

from pydantic import BaseModel, ConfigDict, Field, StrictInt, ValidationError

from .diag_tools import NOT_AUTHORIZED, READ_ONLY
from .router import AccessDenied

API_VERSION = 1


class EmptyInput(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid")


class LabEvidenceInput(EmptyInput):
    job_id: str = Field(pattern=r"^[a-f0-9]{32}$", min_length=32, max_length=32)
    offset: int = Field(default=0, ge=0, le=16 * 1024 * 1024)
    limit: int = Field(default=8192, ge=1, le=16384)


class LabJobInput(EmptyInput):
    job_id: str = Field(pattern=r"^[a-f0-9]{32}$", min_length=32, max_length=32)


class LabPrepareInput(EmptyInput):
    repository: str = Field(pattern=r"^bam5693/stynpilot$", min_length=17, max_length=17)
    commit: str = Field(pattern=r"^[0-9a-f]{40}$")
    version: str = Field(pattern=r"^[0-9][0-9A-Za-z.+~-]{0,39}$")


class LabStartInput(EmptyInput):
    repository: str = Field(pattern=r"^bam5693/stynpilot$", min_length=17, max_length=17)
    commit: str = Field(pattern=r"^[0-9a-f]{40}$")
    artifact_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    scenario: str = Field(default="offline_normal", pattern=r"^[a-z][a-z0-9_]{0,31}$")


class LocalAISubmitInput(EmptyInput):
    prompt: str = Field(min_length=1, max_length=8192)


class LocalAICodeInput(EmptyInput):
    workspace: str = Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
    task_file: str = Field(pattern=r"^[A-Za-z0-9_][A-Za-z0-9._+/-]{0,199}$")


class WorkspaceNameInput(EmptyInput):
    workspace: str = Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")


class JobRunInput(WorkspaceNameInput):
    recipe: str = Field(pattern=r"^[a-z][a-z0-9-]{0,63}$")
    args: list[Annotated[str, Field(max_length=4096)]] = Field(default_factory=list, max_length=64)


class JobOutputInput(LabJobInput):
    offset: StrictInt = Field(default=0, ge=0)
    limit: StrictInt = Field(default=32768, ge=1, le=65536)


class JobListInput(EmptyInput):
    workspace: str = Field(default="", pattern=r"^(?:[A-Za-z0-9][A-Za-z0-9._-]{0,63})?$")
    limit: StrictInt = Field(default=20, ge=1, le=100)


class BoardLocalWorkerRequest(EmptyInput):
    projects: list[str] = Field(min_length=1, max_length=16)


class BrowserTestInput(WorkspaceNameInput):
    # A JSON spec, or (Dev46.1) the project's own Playwright config such as playwright.local.config.js.
    spec_file: str = Field(pattern=r"^[A-Za-z0-9_][A-Za-z0-9_./-]{0,120}$")
    # Dev46.1, Playwright configs only: one test file or folder, e.g. tests/e2e/smoke.spec.js.
    test_filter: str | None = Field(default=None, pattern=r"^[A-Za-z0-9_][A-Za-z0-9_./-]{0,120}$")


class ScreenshotInput(WorkspaceNameInput):
    name: str = Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9_-]{0,100}\.png$")


class SystemServiceInput(EmptyInput):
    unit: str = Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9_.:@\\-]{0,127}\.service$", max_length=136)


class LocalAIRuntimeRequest(EmptyInput):
    mode: Literal["grant", "revoke"]
    source: str = Field(default="", pattern=r"^(?:/[A-Za-z0-9._/+-]{1,380})?$", max_length=400,
                        description="Ollama release folder containing bin/ollama (and lib/ollama); grant only")


class ApplicationDiscoveryInput(EmptyInput):
    include_hidden: bool = False


class LocalAIContainmentInput(EmptyInput):
    rollback_request_id: str | None = Field(default=None, pattern=r"^[a-f0-9]{64}$")


class MirrorSyncRequest(EmptyInput):
    destinations: list[Literal["gitlab", "pi"]] = Field(min_length=1, max_length=2)
    refs: list[Annotated[str, Field(pattern=r"^refs/(heads|tags)/[A-Za-z0-9._/-]{1,200}$")]] | None = Field(
        default=None, min_length=1, max_length=512)


class MirrorDestinationRequest(EmptyInput):
    url: str = Field(pattern=r"^https://[a-z0-9.-]+(:[0-9]{2,5})?/[A-Za-z0-9._-]{1,64}/[A-Za-z0-9._-]{1,96}\.git$",
                     max_length=300)


_BOARD_NAME = r"^[a-z0-9][a-z0-9._-]{0,63}$"


class BoardEnrollmentRequest(EmptyInput):
    projects: list[Annotated[str, Field(pattern=_BOARD_NAME)]] = Field(min_length=1, max_length=16)
    can_assign: bool = False


class BoardCreate(EmptyInput):
    project: str = Field(pattern=_BOARD_NAME)
    title: str = Field(min_length=1, max_length=200)
    description: str = Field(default="", max_length=8000)
    assignee_client_id: str = Field(default="", max_length=128)
    claims: list[Annotated[str, Field(max_length=170)]] = Field(default_factory=list, max_length=16)
    priority: int = Field(default=3, ge=1, le=5)
    ref: str = Field(default="", max_length=200)
    kind: Literal["work", "review"] = "work"
    parent_task_id: str = Field(default="", max_length=64)


class BoardTask(EmptyInput):
    task_id: str = Field(min_length=1, max_length=64)


class BoardLease(BoardTask):
    lease_id: str = Field(min_length=1, max_length=64)


class BoardProgress(BoardLease):
    percent: int = Field(ge=0, le=100)
    note: str = Field(default="", max_length=2000)


class BoardFinish(BoardLease):
    outcome: Literal["done", "failed"]
    summary: str = Field(default="", max_length=8000)
    verdict: str = Field(default="", max_length=32)


class BoardInstruct(BoardTask):
    text: str = Field(min_length=1, max_length=4000)


class BoardAck(BoardLease):
    instruction_id: str = Field(min_length=1, max_length=64)


class BoardProject(EmptyInput):
    project: str = Field(pattern=_BOARD_NAME)
    include_finished: bool = False


class BoardSummary(EmptyInput):
    project: str = Field(pattern=_BOARD_NAME)


class LabEnrollmentInput(EmptyInput):
    repository: str = Field(pattern=r"^bam5693/stynpilot$", min_length=17, max_length=17)


class SoftwareProfileRequest(EmptyInput):
    mode: Literal["grant", "revoke", "suspend", "resume"]
    days: int = Field(default=0, ge=0, le=30)
    client: str = Field(default="", pattern=r"^(?:[A-Za-z0-9._:-]{1,128})?$")
    updates: bool = False


class RoutineSoftwareInstall(EmptyInput):
    packages: list[Annotated[str, Field(pattern=r"^[a-z0-9][a-z0-9+.-]{0,127}$")]] = Field(min_length=1, max_length=3)


class AptRecoveryInput(EmptyInput):
    failed_request: str = Field(pattern=r"^[a-f0-9]{64}$")


class AutomationPauseInput(EmptyInput):
    mode: Literal["pause", "resume"]


UserServiceUnit = Annotated[str, Field(pattern=r"^[a-zA-Z0-9][a-zA-Z0-9_.:-]{0,95}\.service$")]
UserServiceOperation = Literal["start", "stop", "restart", "enable", "disable", "configure"]


class UserServiceInput(EmptyInput):
    unit: UserServiceUnit


class UserServiceChange(UserServiceInput):
    mode: UserServiceOperation
    settings: dict[Literal["memory_mib", "cpu_percent", "tasks"], StrictInt] = Field(default_factory=dict, max_length=3)


class UserServiceProfileRequest(EmptyInput):
    mode: Literal["grant", "revoke", "suspend", "resume"]
    days: int = Field(default=0, ge=0, le=30)
    client: str = Field(default="", pattern=r"^(?:[A-Za-z0-9._:-]{1,128})?$")
    units: list[UserServiceUnit] = Field(default_factory=list, max_length=12)
    operations: list[UserServiceOperation] = Field(default_factory=list, max_length=6)


class SoftwarePublisherRequest(EmptyInput):
    publisher: str = Field(pattern=r"^[a-z][a-z0-9-]{0,47}$")
    mode: Literal["grant", "revoke"]
    host: str = Field(default="", max_length=253)
    prefix: str = Field(default="", max_length=512)
    key: str = Field(default="", max_length=64)
    formats: list[Literal["appimage", "linux-binary", "gguf", "linux-tar"]] = Field(default_factory=list, max_length=4)
    days: int = Field(default=0, ge=0, le=30)


class SoftwareArtifactName(EmptyInput):
    publisher: str = Field(pattern=r"^[a-z][a-z0-9-]{0,47}$")
    name: str = Field(pattern=r"^[a-z][a-z0-9-]{0,47}$")


class SoftwareManifest(SoftwareArtifactName):
    version: str = Field(min_length=1, max_length=64)
    sequence: StrictInt = Field(ge=1, lt=2**53)
    format: Literal["appimage", "linux-binary", "gguf", "linux-tar"]
    arch: Literal["x86_64", "aarch64", "any"]
    url: str = Field(min_length=10, max_length=2048)
    sha256: str = Field(pattern=r"^[a-f0-9]{64}$")
    size: StrictInt = Field(ge=1, le=4 << 30)
    entrypoint: str | None = Field(default=None, min_length=1, max_length=240)


class SoftwareArtifactChange(SoftwareArtifactName):
    mode: Literal["install", "remove", "rollback"]
    manifest: SoftwareManifest | None = None
    signature: str | None = Field(default=None, pattern=r"^[a-f0-9]{128}$")


class ArchiveCaptureInput(EmptyInput):
    repository: str = Field(pattern=r"^[a-z][a-z0-9-]{0,47}$", min_length=1, max_length=48)
    refs: dict[Annotated[str, Field(max_length=1024)], Annotated[str, Field(pattern=r"^[a-f0-9]{40}$")]] = Field(
        min_length=1, max_length=512)
    head: str = Field(pattern=r"^refs/heads/", max_length=1024)


class ArchiveJobInput(EmptyInput):
    job_id: str = Field(pattern=r"^[a-f0-9]{32}$", min_length=32, max_length=32)


class DeckPlayPreviewInput(EmptyInput):
    archive_id: str = Field(pattern=r"^[a-f0-9]{32}$", min_length=32, max_length=32)
    ref: str = Field(pattern=r"^refs/heads/", max_length=1024)
    commit: str = Field(pattern=r"^[a-f0-9]{40}$", min_length=40, max_length=40)


class DeckPlayWorkspaceAccessInput(EmptyInput):
    name: Literal["deckplay-hq"]
    client_ids: list[Annotated[str, Field(pattern=r"^[A-Za-z0-9._:-]{1,128}$")]] = Field(max_length=8)


class DeckPlayCredentialPurpose(EmptyInput):
    purpose: Literal["intake", "publisher"]


class DeckPlayCredentialRequest(DeckPlayCredentialPurpose):
    action: Literal["enroll", "revoke"]


_OID40 = r"^[0-9a-f]{40}$"


class DeckPlayPublishRequest(EmptyInput):
    checkout_request_id: str = Field(pattern=r"^[a-f0-9]{64}$")
    branch: str = Field(pattern=r"^(?:work|test)/stynpilot-[a-z0-9][a-z0-9_-]{0,47}$", max_length=64)
    work_commit: str = Field(pattern=_OID40)
    work_tree: str = Field(pattern=_OID40)
    expected_remote: str = Field(pattern=_OID40)
    anchor_ref: str = Field(pattern=r"^refs/heads/[A-Za-z0-9._/-]{1,200}$", max_length=211)


class BatchRequest(EmptyInput):
    """Either 2-8 of the caller's own pending request IDs, or one stopped batch to resume."""
    request_ids: Optional[list[Annotated[str, Field(pattern=r"^[a-f0-9]{64}$")]]] = Field(default=None, min_length=2,
                                                                                         max_length=8)
    resume_request_id: Optional[str] = Field(default=None, pattern=r"^[a-f0-9]{64}$")


class ArchiveShareRequest(EmptyInput):
    archive_id: str = Field(pattern=r"^[a-f0-9]{32}$", min_length=32, max_length=32)
    recipient: str = Field(pattern=r"^[a-z0-9][a-z0-9._-]{0,63}$", max_length=64)
    days: int = Field(ge=1, le=30)


class ArchiveUnshareInput(EmptyInput):
    archive_id: str = Field(pattern=r"^[a-f0-9]{32}$", min_length=32, max_length=32)
    recipient: str = Field(pattern=r"^[a-z0-9][a-z0-9._-]{0,63}$", max_length=64)


@dataclass(frozen=True)
class Operation:
    name: str
    version: int
    permission: str
    scope: str
    model: type[EmptyInput]
    handler: Callable[..., dict]


def manifest(operations):
    return {"api_version": API_VERSION, "operations": [
        {"name": op.name, "version": op.version, "permission": op.permission,
         "required_scope": op.scope, "input_schema": op.model.model_json_schema()}
        for op in operations
    ]}


def invoke(operations, device_id, name, version, arguments):
    op = next((item for item in operations if item.name == name and item.version == version), None)
    if op is None:
        return {"ok": False, "error": "capability_unknown_or_version_unsupported"}
    try:
        params = op.model.model_validate(arguments)
    except ValidationError:
        return {"ok": False, "error": "capability_arguments_invalid"}
    return op.handler(device_id, **params.model_dump())


def register(server, *, operations, run, bearer, router):
    @server.tool(name="stynpilot_capabilities", title="Discover versioned StyNpilot operations", annotations=READ_ONLY,
                 description="List operation versions, input schemas and permissions for the stable StyNpilot interface.")
    def discover(device_id: str) -> dict:
        return run("stynpilot_capabilities", device_id, lambda owner: manifest(operations), write=False)

    @server.tool(name="stynpilot_invoke", title="Call a versioned StyNpilot operation",
                 description="Call one operation from stynpilot_capabilities using its exact input schema. Each operation keeps its own authorization and phone-approval requirements.")
    def dispatch(device_id: str, operation: Annotated[str, Field(max_length=64)], version: StrictInt,
                 arguments: dict) -> dict:
        header = bearer()
        if header is None:
            return NOT_AUTHORIZED
        try:
            router.authorize_read(header, device_id)
        except AccessDenied:
            return NOT_AUTHORIZED
        return invoke(operations, device_id, operation, version, arguments)
