"""Fixed, versioned operation contracts for MCP clients that cache tool lists.

Dev53: the stable front door is ``stynpilot_capabilities`` (discover), ``stynpilot_read`` (read-only operations) and
``stynpilot_invoke`` (any operation). Every other registered MCP tool is also published as an operation with exactly
the tool's name, so any legacy tool ``x`` can be called as ``stynpilot_invoke(operation="x", version=1, arguments=...)``
with the same arguments minus ``device_id``. The bridge runs the tool's own registered function after the SDK's own
argument validation, so its authorization, rate limits, audit lines and phone approvals are the same code path.
"""

import base64
import json
from dataclasses import dataclass
from typing import Annotated, Callable, Literal, Optional, Union

from pydantic import BaseModel, ConfigDict, Field, StrictBool, StrictInt, ValidationError, create_model

from .diag_tools import NOT_AUTHORIZED, READ_ONLY
from .router import AccessDenied

API_VERSION = 1


class EmptyInput(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid")


class ApprovalWithdrawInput(EmptyInput):
    request_id: str = Field(pattern=r"^[a-f0-9]{64}$")


class DeferredDropInput(EmptyInput):                   # Dev64-F
    deferred_id: StrictInt = Field(ge=1)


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
    args: list[Annotated[str, Field(max_length=4096)]] = Field(default_factory=list, max_length=131)


class QueueSubmitInput(JobRunInput):
    wait_seconds: StrictInt = Field(default=0, ge=0, le=10)


class QueueIdInput(EmptyInput):
    queue_id: str = Field(pattern=r"^[a-f0-9]{32}$")


class QueueAdvanceInput(QueueIdInput):
    wait_seconds: StrictInt = Field(default=0, ge=0, le=10)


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


class PowerChangeRequest(EmptyInput):
    mode: Literal["reboot", "poweroff"]
    delay_minutes: StrictInt = Field(default=2, ge=1, le=60)


class PowerButtonRequest(EmptyInput):
    mode: Literal["protect", "default"] = Field(description="protect: a short press does nothing, hold to power off")


class PowerCancelInput(EmptyInput):
    request_id: Optional[str] = Field(default=None, pattern=r"^[a-f0-9]{64}$",
                                      description="Cancel only if the pending change has this request ID")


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
    not_before: Optional[float] = Field(default=None, description="Unix time; the task is not claimed before it "
                                        "(at most 30 days ahead)")
    after_task_id: str = Field(default="", max_length=64, description="Start only after this task of the same "
                               "project finished 'done'; cancelled automatically if it fails or is withdrawn")
    repeat_every: Optional[int] = Field(default=None, ge=900, le=2592000, description="Recurring work: seconds "
                                        "between the end of one run and the start of the next")


class BoardTask(EmptyInput):
    task_id: str = Field(min_length=1, max_length=64)


class PoolWorkspace(EmptyInput):
    workspace_name: str = Field(min_length=1, max_length=64, pattern=r"^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$")


class PoolCheckpoint(PoolWorkspace):
    head: str = Field(pattern=r"^[0-9a-f]{40}$")
    dirty: list[str] = Field(default_factory=list, max_length=500)


class BoardTakeover(BoardTask):
    note: str = Field(default="", max_length=300)


class PolicyDescribe(EmptyInput):
    category: str = Field(default="", max_length=32)


class PolicyHistory(EmptyInput):
    limit: int = Field(default=50, ge=1, le=200)


class PolicyPreview(EmptyInput):
    changes: dict[str, bool | int | float | str] = Field(min_length=1, max_length=32)


class PolicyApply(PolicyPreview):
    expected_version: int = Field(ge=0)
    reason: str = Field(default="", max_length=300)


class PolicyReset(EmptyInput):
    keys: list[str] = Field(min_length=1, max_length=32)
    expected_version: int = Field(ge=0)
    reason: str = Field(default="", max_length=300)


class PolicyRollback(EmptyInput):
    to_version: int = Field(ge=0)
    expected_version: int = Field(ge=0)
    reason: str = Field(default="", max_length=300)


class PolicyEnvelopeRequest(EmptyInput):
    envelopes: dict[str, list[int | float]] = Field(min_length=1, max_length=32)
    expected_version: int = Field(ge=0)
    reason: str = Field(default="", max_length=300)


class BoardResume(BoardTask):
    note: str = Field(default="", max_length=300)
    assignee_client_id: str = Field(default="", max_length=128)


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


SystemServiceOperation = Literal["start", "stop", "restart", "reload", "enable", "disable"]


class SystemServiceProfileRequest(EmptyInput):
    mode: Literal["grant", "revoke", "suspend", "resume"]
    days: int = Field(default=0, ge=0, le=30)
    client: str = Field(default="", pattern=r"^(?:[A-Za-z0-9._:-]{1,128})?$")
    units: list[UserServiceUnit] = Field(default_factory=list, max_length=12)
    operations: list[SystemServiceOperation] = Field(default_factory=list, max_length=6)


class SystemServiceChange(EmptyInput):
    unit: UserServiceUnit
    mode: SystemServiceOperation


DesktopAppId = Annotated[str, Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9._+-]{0,127}$")]


class DesktopProfileRequest(EmptyInput):
    mode: Literal["grant", "revoke", "suspend", "resume"]
    days: int = Field(default=0, ge=0, le=30)
    client: str = Field(default="", pattern=r"^(?:[A-Za-z0-9._:-]{1,128})?$")
    app_ids: list[DesktopAppId] = Field(default_factory=list, max_length=12,
                                        description="Application ids from software.discover-applications")
    operations: list[Literal["launch", "close"]] = Field(default_factory=list, max_length=2)


class DesktopLaunch(EmptyInput):
    app_id: DesktopAppId


ProjectName = Annotated[str, Field(pattern=r"^[a-z0-9][a-z0-9_-]{0,10}$")]
DestinationName = Annotated[str, Field(pattern=r"^[a-z0-9][a-z0-9_-]{0,23}$")]
CommitId = Annotated[str, Field(pattern=r"^[0-9a-f]{40}$")]


class PublishDestinations(EmptyInput):
    project: Optional[ProjectName] = None


class PublishDestinationRequest(EmptyInput):
    project: ProjectName
    destination: DestinationName = Field(description="Short name, e.g. github or pi")
    provider: Literal["github", "gitlab", "forgejo", "forgejo-local"]
    url: str = Field(max_length=300, description="https://host/owner/repo.git; forgejo-local: http://127.0.0.1:3000/owner/repo.git")
    routine: StrictBool = Field(default=False, description="Allow pushes of work/ and test/ branches without a fingerprint")
    days: StrictInt = Field(default=90, ge=1, le=365, description="How long this permission lasts (owner sees it)")


class PublishDestinationRemove(EmptyInput):
    project: ProjectName
    destination: DestinationName


class ForgejoRead(EmptyInput):                        # Dev64-B
    project: ProjectName
    what: Literal["repository", "branches", "pulls", "pull", "issues", "issue", "releases"]
    number: Optional[StrictInt] = Field(default=None, ge=1, description="For pull / issue")
    state: Literal["open", "closed", "all"] = "open"


class ForgejoWrite(EmptyInput):
    project: ProjectName
    what: Literal["open_pull", "comment", "open_issue"]
    number: Optional[StrictInt] = Field(default=None, ge=1, description="comment: pull request or issue number")
    title: Optional[str] = Field(default=None, max_length=200)
    body: str = Field(default="", max_length=20000)
    head: Optional[str] = Field(default=None, max_length=200, description="open_pull: your work/... or test/... branch")
    base: Optional[str] = Field(default=None, max_length=200, description="open_pull: the branch to merge into")


class ForgejoMergeRequest(EmptyInput):
    project: ProjectName
    number: StrictInt = Field(ge=1)


class ForgejoReview(EmptyInput):                       # Dev64-F
    project: ProjectName
    number: StrictInt = Field(ge=1)
    head_sha: str = Field(pattern=r"^[0-9a-f]{40}$", description="Exact reviewed head commit")
    base_sha: str = Field(pattern=r"^[0-9a-f]{40}$", description="Exact reviewed target commit")
    comment: str = Field(default="", max_length=4000)


class MirrorCopies(EmptyInput):                       # Dev64-D
    project: Optional[ProjectName] = None


class MirrorCopyTarget(EmptyInput):
    project: ProjectName
    target: Literal["github", "gitlab"]


class MirrorCopyRequest(MirrorCopyTarget):
    url: str = Field(max_length=300, description="https://github.com/owner/repo.git or https://gitlab.com/group/repo.git")
    interval_hours: StrictInt = Field(default=8, ge=1, le=168, description="Forgejo also pushes after every change")


class PublishPush(EmptyInput):
    workspace: str = Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$")
    destination: DestinationName
    branch: str = Field(max_length=200)
    commit: CommitId
    expected: CommitId = Field(description="The branch's current commit on the remote, or 40 zeros for a new branch")


class OwnerStopRequest(EmptyInput):
    target_kind: Literal["release", "build"] = Field(description="release: a stalled approved release; build: a release build")
    target: str = Field(pattern=r"^[0-9a-f]{40}$|^[0-9a-f]{64}$",
                        description="The release request id (64 hex) or the build's commit (40 hex)")


class ProjectFetch(EmptyInput):
    project: ProjectName
    destination: DestinationName
    branch: str = Field(max_length=200, description="Remote branch to import, e.g. main")
    expected: CommitId = Field(default="0" * 40, description="Current commit of work/import-<destination>-<branch> "
                                                             "in your private checkout, or 40 zeros the first time")


class USBEject(EmptyInput):
    device: str = Field(pattern=r"^sd[a-z]{1,2}$", description="The drive from usb.devices, e.g. sdb")


class GameLaunch(EmptyInput):
    appid: str = Field(pattern=r"^[0-9]{1,10}$", description="Steam app ID from games.status")


class DesktopClose(EmptyInput):
    app_id: DesktopAppId
    unit: str = Field(pattern=r"^stynpilot-app-[a-z0-9-]{1,48}-[a-f0-9]{12}\.service$",
                      description="The unit returned by desktop.launch")


HardwareControl = Literal["audio.volume", "bluetooth.power", "bluetooth.connect", "rgb.color", "display.brightness"]


class HardwareProfileRequest(EmptyInput):
    mode: Literal["grant", "revoke", "suspend", "resume"]
    days: int = Field(default=0, ge=0, le=30)
    client: str = Field(default="", pattern=r"^(?:[A-Za-z0-9._:-]{1,128})?$")
    controls: list[HardwareControl] = Field(default_factory=list, max_length=5)


class HardwareSet(EmptyInput):
    control: HardwareControl
    settings: dict[str, Union[StrictBool, StrictInt, str]] = Field(
        description="audio.volume {percent 0-100, mute}; bluetooth.power {on}; bluetooth.connect {address, connect}; "
                    "rgb.color {color '#RRGGBB'}; display.brightness {percent 10-100}", max_length=2)


FlatpakAppId = Annotated[str, Field(pattern=r"^[A-Za-z][A-Za-z0-9_-]*(\.[A-Za-z0-9_-]+){2,8}$", max_length=255)]


class FlatpakProfileRequest(EmptyInput):
    mode: Literal["grant", "revoke", "suspend", "resume"]
    days: int = Field(default=0, ge=0, le=30)
    client: str = Field(default="", pattern=r"^(?:[A-Za-z0-9._:-]{1,128})?$")
    app_ids: list[FlatpakAppId] = Field(default_factory=list, max_length=24, description="Flathub app ids")
    operations: list[Literal["install", "update", "uninstall"]] = Field(default_factory=list, max_length=3)


class FlatpakChange(EmptyInput):
    app_id: FlatpakAppId
    operation: Literal["install", "update", "uninstall"]


class AdapterProfileRequest(EmptyInput):
    mode: Literal["grant", "revoke", "suspend", "resume"]
    days: int = Field(default=0, ge=0, le=30)
    client: str = Field(default="", pattern=r"^(?:[A-Za-z0-9._:-]{1,128})?$")
    definitions: list[dict] = Field(default_factory=list, max_length=8, description=(
        "Each: {name, scope 'owner'|'root', executable (absolute path), args (literals or '{slot}' / 'prefix{slot}'), "
        "params {slot: {pattern|int:[min,max]|enum:[...]}}, timeout seconds, description}"))


class AdapterRun(EmptyInput):
    name: str = Field(pattern=r"^[a-z][a-z0-9-]{1,47}$")
    values: dict[str, Union[StrictInt, str]] = Field(default_factory=dict, max_length=12)


ContainerTarget = Annotated[str, Field(pattern=r"^[a-z0-9][a-z0-9._-]{0,63}:[A-Za-z0-9._/-]{1,200}$",
                                       description="<workspace>:<relative path to compose.yaml>")]


class ContainerProfileRequest(EmptyInput):
    mode: Literal["grant", "revoke", "suspend", "resume"]
    days: int = Field(default=0, ge=0, le=30)
    client: str = Field(default="", pattern=r"^(?:[A-Za-z0-9._:-]{1,128})?$")
    targets: list[ContainerTarget] = Field(default_factory=list, max_length=8)
    operations: list[Literal["up", "down", "restart", "pull", "build", "status", "logs"]] = Field(
        default_factory=list, max_length=7)


class ContainerOperate(EmptyInput):
    target: ContainerTarget
    operation: Literal["up", "down", "restart", "pull", "build", "status", "logs"]


class VMProfileRequest(EmptyInput):
    mode: Literal["grant", "revoke", "suspend", "resume"]
    days: int = Field(default=0, ge=0, le=30)
    client: str = Field(default="", pattern=r"^(?:[A-Za-z0-9._:-]{1,128})?$")
    names: list[Annotated[str, Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,62}$")]] = Field(
        default_factory=list, max_length=12, description="libvirt session domain names (vm.list)")
    operations: list[Literal["start", "shutdown", "reboot", "force-off", "snapshot", "revert", "status", "create",
                             "delete"]] = Field(default_factory=list, max_length=9)


class VMOperate(EmptyInput):
    name: str = Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,62}$")
    operation: Literal["start", "shutdown", "reboot", "force-off", "snapshot", "revert", "status", "create", "delete"]
    snapshot: str = Field(default="", pattern=r"^(?:[A-Za-z0-9][A-Za-z0-9_.-]{0,62})?$")


WolTarget = Annotated[str, Field(pattern=r"^(?:[0-9A-F]{2}(?::[0-9A-F]{2}){5}|nic:[A-Za-z0-9][A-Za-z0-9_.-]{0,14})$",
                                 description="MAC address to wake (upper case) or nic:<card> on this computer")]


class WolProfileRequest(EmptyInput):
    mode: Literal["grant", "revoke", "suspend", "resume"]
    days: int = Field(default=0, ge=0, le=30)
    client: str = Field(default="", pattern=r"^(?:[A-Za-z0-9._:-]{1,128})?$")
    targets: list[WolTarget] = Field(default_factory=list, max_length=12)
    operations: list[Literal["wake", "enable", "disable", "status"]] = Field(default_factory=list, max_length=4)


class WolTargetInput(EmptyInput):
    target: WolTarget
    operation: Literal["wake", "enable", "disable", "status"] = "wake"


FanChannel = Annotated[str, Field(pattern=r"^hwmon[0-9]{1,3}/pwm[0-9]{1,2}$")]


class FanProfileRequest(EmptyInput):
    mode: Literal["grant", "revoke", "suspend", "resume"]
    days: int = Field(default=0, ge=0, le=30)
    client: str = Field(default="", pattern=r"^(?:[A-Za-z0-9._:-]{1,128})?$")
    channels: list[FanChannel] = Field(default_factory=list, max_length=16)


class FanSet(EmptyInput):
    channel: FanChannel
    percent: StrictInt = Field(ge=35, le=100)
    seconds: StrictInt = Field(default=600, ge=30, le=3600)


class ScreenProfileRequest(EmptyInput):
    mode: Literal["grant", "revoke", "suspend", "resume"]
    days: int = Field(default=0, ge=0, le=30)
    client: str = Field(default="", pattern=r"^(?:[A-Za-z0-9._:-]{1,128})?$")
    capabilities: list[Literal["view", "input"]] = Field(default_factory=list, max_length=2)


class ScreenSession(EmptyInput):
    minutes: StrictInt = Field(default=10, ge=1, le=30)
    view: bool = True
    input: bool = False


class ScreenInput(EmptyInput):
    actions: list[dict] = Field(min_length=1, max_length=20, description=(
        "Each: {type: move, x, y} (fractions 0-1) | {type: click, button left|right|middle, count 1-3, x?, y?} | "
        "{type: scroll, amount -15..15} | {type: type, text (printable ASCII, <=200)} | {type: key, combo 'ctrl+c'}"))


ToolchainTarget = Annotated[str, Field(pattern=r"^[a-z0-9][a-z0-9._-]{0,63}:(?:npm|python|rust|go)$",
                                       description="<workspace>:<npm|python|rust|go>")]


class ToolchainProfileRequest(EmptyInput):
    mode: Literal["grant", "revoke", "suspend", "resume"]
    days: int = Field(default=0, ge=0, le=30)
    client: str = Field(default="", pattern=r"^(?:[A-Za-z0-9._:-]{1,128})?$")
    targets: list[ToolchainTarget] = Field(default_factory=list, max_length=16)


class ToolchainWorkspace(EmptyInput):
    workspace: str = Field(pattern=r"^[a-z0-9][a-z0-9._-]{0,63}$")


class ToolchainFetch(ToolchainWorkspace):
    ecosystem: Literal["npm", "python", "rust", "go"]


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
    independent: bool = False


class DeckPlayCheckoutRequest(DeckPlayPreviewInput):
    plan_sha256: str = Field(pattern=r"^[a-f0-9]{64}$")


class DeckPlayPromoteInput(EmptyInput):
    source_branch: str
    commit: str = Field(pattern=r"^[a-f0-9]{40}$")
    basis: str = Field(pattern=r"^[a-f0-9]{40}$")
    branch: str
    expected: str = Field(pattern=r"^[a-f0-9]{40}$")
    review_task_id: str = Field(pattern=r"^[a-f0-9]{16}$")


class ProjectWorkspaceAccessInput(EmptyInput):
    name: str = Field(pattern=r"^[a-z0-9][a-z0-9_-]{0,10}$")
    client_ids: list[Annotated[str, Field(pattern=r"^[A-Za-z0-9._:-]{1,128}$")]] = Field(max_length=8)


class ProjectPullInput(EmptyInput):
    source_workspace: str = Field(pattern=r"^[a-z0-9][a-z0-9_-]{0,10}-dev-[0-9a-f]{32}$")
    source_branch: str = Field(min_length=1, max_length=200)
    commit: str = Field(pattern=r"^[0-9a-f]{40}$")
    branch: str = Field(min_length=1, max_length=200)
    expected: str = Field(pattern=r"^[0-9a-f]{40}$")
    basis: str = Field(default="0" * 40, pattern=r"^[0-9a-f]{40}$")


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


class ForeignSource(EmptyInput):
    """Anything to install. kind=url: an https link to a .deb, AppImage, program, .tar/.zip or install script.
    kind=snap (name, classic, channel), ppa (ppa "owner/name" + packages), pipx/npm/cargo (name, version)."""
    kind: Literal["url", "snap", "ppa", "pipx", "npm", "cargo"]
    url: Optional[str] = Field(default=None, max_length=2100)
    name: Optional[str] = Field(default=None, max_length=120)
    classic: Optional[StrictBool] = None
    channel: Optional[str] = Field(default=None, max_length=90)
    ppa: Optional[str] = Field(default=None, max_length=130)
    packages: Optional[list[Annotated[str, Field(max_length=63)]]] = Field(default=None, max_length=8)
    version: Optional[str] = Field(default=None, max_length=64)


class ForeignAssess(EmptyInput):
    source: ForeignSource
    scope: Literal["auto", "user", "system"] = Field(
        default="auto", description="For .deb, user means portable data-only import. For a registry package with an exact version, user means verified portable artifact import, without building or resolving dependencies. System means conventional host installation.")


class ForeignInstallRequest(ForeignAssess):
    sha256: str = Field(default="", pattern=r"^(?:[0-9a-f]{64})?$",
                        description="The sha256 software.assess reported, so the same downloaded file is used")


class ForeignSafeInstall(EmptyInput):
    source: ForeignSource


class ForeignUninstall(EmptyInput):
    install_id: str = Field(pattern=r"^[0-9a-f]{16}$")


class SafeInstallsRequest(EmptyInput):
    mode: Literal["grant", "revoke", "suspend", "resume"]
    days: int = Field(default=0, ge=0, le=30)
    client: str = Field(default="", pattern=r"^(?:[A-Za-z0-9._:-]{1,128})?$")


@dataclass(frozen=True)
class Operation:
    name: str
    version: int
    permission: str
    scope: str
    model: type[EmptyInput]
    handler: Callable[..., dict]
    read_only: bool = False


# The tools that make up the stable front door; they are never bridged to themselves.
FRONT_DOOR = frozenset({"stynpilot_capabilities", "stynpilot_invoke", "stynpilot_read"})

# Dev53: dotted operations that only read. ``stynpilot_read`` refuses everything else. Bridged legacy tools are
# read-only exactly when their MCP tool is annotated readOnlyHint=True.
READ_OPERATIONS = frozenset({
    "runner.status", "runner.slots", "capabilities.readiness", "workspace.list", "workspace.deckplay-checkout-preview",
    "dev-lab.evidence", "dev-lab.status", "dev-lab.jobs", "dev-lab.job-status", "local-ai.readiness",
    "local-ai.status", "local-ai.settlement-status", "deps.fetch-status", "job.list", "job.interrupted", "job.status", "job.output", "job.results",
    "browser.screenshot", "local-ai.runtime-status", "power.status", "repository.archive-status",
    "repository.deckplay-credential-status", "approvals.pending", "approvals.deferred", "software.profile-status",
    "software.profile-history", "software.recovery-status", "automation.status", "software.discover-applications",
    "hardware.inventory", "services.discover-system", "services.system-status", "services.discover",
    "monitor.alerts", "usb.devices", "games.status", "publish.destinations", "publish.local-check", "mirror.copies", "forgejo.read",
    "services.status", "services.profile-status", "software.safe-installs", "software.installed-any",
    "software.foreign-recovery-status", "toolchain.detect", "toolchain.profile", "screen.profile", "wol.profile",
    "fan.profile", "fan.status", "vm.profile", "vm.list", "containers.profile", "containers.engine-status",
    "adapter.list", "flatpak.profile", "flatpak.list", "hardware.profile", "desktop.profile",
    "desktop.session-status", "services.system-profile", "software.artifact-status",
    "repository.archive-shares", "board.list", "board.summary",
})


def manifest(operations, prefix="", names_only=False):
    if names_only:          # Dev53: a short index; ask again with prefix=<name> for one operation's full schema
        return {"api_version": API_VERSION, "operations": [
            {"name": op.name, "permission": op.permission, "read_only": op.read_only,
             "required": sorted(op.model.model_json_schema().get("required", ()))}
            for op in operations if op.name.startswith(prefix)]}
    return {"api_version": API_VERSION, "operations": [
        {"name": op.name, "version": op.version, "permission": op.permission,
         "required_scope": op.scope, "read_only": op.read_only, "input_schema": op.model.model_json_schema()}
        for op in operations if op.name.startswith(prefix)
    ]}


class BridgedInput(BaseModel):
    """A legacy tool's own arguments minus ``device_id``; unknown keys are refused (the tool ignored them)."""
    model_config = ConfigDict(extra="forbid")


def _plain_result(result):
    """Image-returning legacy tools (``[Image, json]``) become one JSON object with base64 images."""
    if isinstance(result, dict):
        return result
    if not isinstance(result, (list, tuple)):
        return {"ok": False, "error": "capability_result_unsupported"}
    reply, images = {}, []
    for part in result:
        data, fmt = getattr(part, "data", None), getattr(part, "_format", None) or getattr(part, "format", None)
        if isinstance(data, (bytes, bytearray)):
            images.append({"format": fmt or "png", "data_base64": base64.b64encode(bytes(data)).decode()})
        elif isinstance(part, str):
            try:
                value = json.loads(part)
            except ValueError:
                value = None
            if isinstance(value, dict):
                reply.update(value)
        elif isinstance(part, dict):
            reply.update(part)
    reply.setdefault("ok", True)
    if images:
        reply["images"] = images
    return reply


def bridge_tool(tool, *, guarded):
    """One registered MCP tool as an operation with the same name, arguments (minus device_id) and checks."""
    meta = tool.fn_metadata
    fields = meta.arg_model.model_fields
    if any(field.alias not in (None, name) for name, field in fields.items()):
        raise ValueError("Aliased tool arguments cannot be bridged: %s" % tool.name)
    takes_device = "device_id" in fields
    model = create_model("Bridged_" + tool.name, __base__=BridgedInput,
                         **{name: (field.annotation, field) for name, field in fields.items() if name != "device_id"})

    def handler(device_id, **arguments):
        if takes_device:
            arguments["device_id"] = device_id
        try:
            parsed = meta.arg_model.model_validate(meta.pre_parse_json(arguments))  # the SDK's own validation
        except ValidationError:
            return {"ok": False, "error": "capability_arguments_invalid"}
        return _plain_result(tool.fn(**parsed.model_dump_one_level()))

    read_only = bool(tool.annotations is not None and tool.annotations.readOnlyHint is True)
    return Operation(tool.name, 1, "YELLOW" if tool.name.startswith("commander_request_") else "GREEN",
                     "workspace.propose" if tool.name in guarded else "health.read", model, handler, read_only)


def bridge_registered_tools(server, *, guarded):
    """Publish every registered tool (except the front door) as an operation; returns the added names."""
    operations = getattr(server, "stynpilot_operations", None)
    if operations is None:
        return ()
    known = {op.name for op in operations}
    added = []
    for tool in server._tool_manager.list_tools():
        if tool.name in FRONT_DOOR or tool.name in known:
            continue
        operations.append(bridge_tool(tool, guarded=guarded))
        added.append(tool.name)
    return tuple(added)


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
    # Dev53: a list, so every tool registered afterwards can be published too (bridge_registered_tools).
    operations = server.stynpilot_operations = [*operations]
    for index, op in enumerate(operations):
        if op.name in READ_OPERATIONS and not op.read_only:
            operations[index] = Operation(op.name, op.version, op.permission, op.scope, op.model, op.handler, True)

    @server.tool(name="stynpilot_capabilities", title="Discover versioned StyNpilot operations", annotations=READ_ONLY,
                 description=("List operation versions, input schemas and permissions for the stable StyNpilot interface. "
                              "Every other StyNpilot tool is also an operation with the same name and arguments "
                              "(minus device_id). Optional prefix filters by operation name, e.g. 'workspace'; "
                              "names_only=true gives a short index without schemas."))
    def discover(device_id: str, prefix: Annotated[str, Field(max_length=64)] = "", names_only: bool = False) -> dict:
        return run("stynpilot_capabilities", device_id, lambda owner: manifest(operations, prefix, names_only),
                   write=False)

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
        from .. import capability_status                  # Dev67: one status (and next step) on every answer
        return capability_status.annotate(invoke(operations, device_id, operation, version, arguments))

    @server.tool(name="stynpilot_read", title="Read through a versioned StyNpilot operation", annotations=READ_ONLY,
                 description=("Call one read-only operation from stynpilot_capabilities (read_only: true), such as "
                              "workspace_read, job_output, computer_logs or approvals.pending. Changes nothing; "
                              "anything else is refused, use stynpilot_invoke for it."))
    def read(device_id: str, operation: Annotated[str, Field(max_length=64)], version: StrictInt = 1,
             arguments: Optional[dict] = None):
        header = bearer()
        if header is None:
            return NOT_AUTHORIZED
        try:
            router.authorize_read(header, device_id)
        except AccessDenied:
            return NOT_AUTHORIZED
        op = next((item for item in operations if item.name == operation and item.version == version), None)
        if op is None:
            return {"ok": False, "error": "capability_unknown_or_version_unsupported"}
        if not op.read_only:
            return {"ok": False, "error": "capability_not_read_only_use_stynpilot_invoke"}
        from .. import capability_status                  # Dev67: one status (and next step) on every answer
        result = capability_status.annotate(invoke(operations, device_id, operation, version, arguments or {}))
        return _with_images(result)


def _with_images(result):
    """Show base64 PNGs (legacy images, browser.screenshot) to the assistant as images, the rest as JSON."""
    from mcp.server.fastmcp.utilities.types import Image
    if not isinstance(result, dict):
        return result
    pngs = [item.get("data_base64") for item in result.get("images") or () if isinstance(item, dict)]
    if not pngs and isinstance(result.get("result"), dict) and isinstance(result["result"].get("png_base64"), str):
        pngs = [result["result"]["png_base64"]]
    if not pngs:
        return result
    try:
        images = [Image(data=base64.b64decode(data, validate=True), format="png") for data in pngs if isinstance(data, str)]
    except ValueError:
        return result
    text = dict(result)
    text.pop("images", None)
    if isinstance(text.get("result"), dict):
        text["result"] = {k: v for k, v in text["result"].items() if k != "png_base64"}
    return [*images, json.dumps(text)]
