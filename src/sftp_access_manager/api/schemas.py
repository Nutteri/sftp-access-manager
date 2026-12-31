"""Pydantic schemas for the management API."""

from __future__ import annotations

from datetime import date, datetime
from typing import Any, Literal

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, field_validator

from sftp_access_manager.schemas.ssh_key import (
    InboundAuthorizedKeyCreate,
    InboundAuthorizedKeyResponse,
    ServiceAccountIdentityKeyCreate,
    ServiceAccountIdentityKeyResponse,
    SshKeyStatusUpdate,
)


class HealthResponse(BaseModel):
    """Health check response."""

    status: str


class UserProfile(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    description: str | None = Field(default=None, max_length=1024)
    owner: str | None = Field(default=None, max_length=255)
    contact_email: str | None = Field(default=None, max_length=254, pattern=r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


class UserPatch(UserProfile):
    sftp_root_folder_id: str | None = Field(default=None, min_length=1)


class UserCreateRequest(UserProfile):
    """Create-user request."""

    username: str
    enabled: bool = True
    sftp_root_folder_id: str | None = None


class DeprovisionRequest(BaseModel):
    """Confirm the exact account and record the reason for removal."""

    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    confirm_username: str = Field(min_length=1, max_length=32)
    reason: str = Field(min_length=1, max_length=512)


class ExpiryRequest(DeprovisionRequest):
    expires_on: date | None


class EnableRequest(DeprovisionRequest):
    expires_on: date | None = None


class CancelLifecycleRequest(DeprovisionRequest):
    job_id: str


class AssignedRoleResponse(BaseModel):
    id: str
    name: str
    linux_group: str
    can_remove: bool


class RoleRemovalRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    reason: str = Field(min_length=1, max_length=512)
    preview_token: str = Field(pattern=r"^[a-f0-9]{64}$")


class FolderAccessChange(BaseModel):
    path: str
    before: str
    after: str | None
    remaining_roles: tuple[str, ...]


class RoleRemovalPreview(BaseModel):
    changes: list[FolderAccessChange]
    preview_token: str


class UserResponse(BaseModel):
    """Managed user response."""

    model_config = ConfigDict(from_attributes=True)

    id: str
    username: str
    enabled: bool
    sftp_root_folder_id: str | None
    sftp_root_path: str | None
    description: str | None = None
    owner: str | None = None
    contact_email: str | None = None
    expires_on: date | None = None
    expired: bool = False
    suspended: bool = False
    pending_operation: str | None = None
    pending_job_id: str | None = None
    can_edit: bool = False
    can_change_root: bool = False
    can_suspend: bool = False
    can_enable: bool = False
    can_set_expiry: bool = False
    can_cancel: bool = False
    disable_job_id: str | None = None
    disable_applied: bool = False
    delete_job_id: str | None = None
    can_disable: bool = False
    can_delete: bool = False
    roles: list[AssignedRoleResponse] = Field(default_factory=list)


class RemediationHintResponse(BaseModel):
    """Read-only UI guidance for one readiness issue."""

    issue_type: str
    title: str
    description: str
    recommended_action: str


class SftpAccountReadinessCheckResponse(BaseModel):
    """One UI-oriented managed-account readiness check."""

    name: str
    status: str
    severity: str
    details: str
    issue_type: str | None
    remediation_hint: RemediationHintResponse | None


class SftpAccountReadinessResponse(BaseModel):
    """Consolidated read-only operational readiness for one managed user."""

    user_id: str
    username: str
    overall_status: str
    checks: list[SftpAccountReadinessCheckResponse]


class SftpAccountReadinessSummaryResponse(BaseModel):
    """Lightweight readiness summary for one managed user."""

    user_id: str
    username: str
    overall_status: str
    blocking_issue_count: int
    warning_count: int
    pending_action_count: int
    pending_approval_count: int
    managed_root: str | None


class SftpFleetReadinessCountsResponse(BaseModel):
    """Readiness totals for caller-visible managed users."""

    healthy: int
    warning: int
    failed: int
    unknown: int
    issue_counts: dict[str, int]


class SftpFleetReadinessResponse(BaseModel):
    """Fleet readiness totals and optionally filtered user summaries."""

    summary: SftpFleetReadinessCountsResponse
    users: list[SftpAccountReadinessSummaryResponse]


class AdminActionDescriptorResponse(BaseModel):
    """One advisory read-only UI navigation target."""

    action_type: str
    label: str
    method: str
    route: str
    query_params: dict[str, str]
    body_template: dict[str, object] | None
    creates_state: bool
    executes_linux: bool
    requires_confirmation: bool
    required_permission: str


class AdminNextStepResponse(BaseModel):
    """One non-mutating operator workflow suggestion."""

    step_type: str
    issue_type: str
    title: str
    description: str
    recommended_action: str
    related_user_id: str
    related_username: str
    related_scope: str | None
    severity: str
    status: str
    suggested_route: str | None
    action_descriptor: AdminActionDescriptorResponse
    creates_state: bool
    executes_linux: bool


class AdminNextStepsResponse(BaseModel):
    """Advisory operator workflow suggestions for one managed account."""

    user_id: str
    username: str
    next_steps: list[AdminNextStepResponse]


class FleetWorkflowTotalsResponse(BaseModel):
    """Workflow totals for caller-visible managed users."""

    users_needing_attention: int
    users_with_pending_approvals: int
    users_with_reconciliation_needed: int
    healthy_users: int


class UserWorkflowSummaryResponse(BaseModel):
    """Lightweight workflow summary for one visible managed user."""

    user_id: str
    username: str
    overall_status: str
    issue_count: int
    next_step_count: int
    top_issue_type: str | None
    top_action_type: str | None
    priority: str


class FleetWorkflowSummaryResponse(BaseModel):
    """Dashboard workflow summary for caller-visible managed users."""

    totals: FleetWorkflowTotalsResponse
    issue_counts: dict[str, int]
    action_counts: dict[str, int]
    users: list[UserWorkflowSummaryResponse]


class RoleCreateRequest(BaseModel):
    """Create-role request."""

    name: str
    linux_group: str
    description: str | None = None


class RoleChange(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    reason: str = Field(min_length=1, max_length=500)


class RoleEdit(RoleChange):
    description: str | None = Field(max_length=255)


class RoleConfirmation(RoleChange):
    confirm_name: str
    preview_token: str = Field(min_length=64, max_length=64)


class RoleDecision(RoleConfirmation):
    decision: Literal["disable", "restore"]


class RoleResponse(BaseModel):
    """Role response."""

    model_config = ConfigDict(from_attributes=True)

    id: str
    name: str
    linux_group: str
    description: str | None
    enabled: bool
    managed_gid: int | None
    delete_job_id: str | None
    member_count: int = 0


class FolderCreateRequest(BaseModel):
    """Omitting all three legacy fields selects the managed folder policy."""

    path: str
    owner: str | None = None
    group: str | None = None
    mode: int | None = None
    description: str | None = None


class FolderEdit(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    reason: str = Field(min_length=1, max_length=500)
    description: str | None = Field(default=None, max_length=255)
    owner: str | None = None
    group: str | None = None
    mode: int | None = Field(default=None, strict=True)


class FolderConfirmation(BaseModel):
    model_config = ConfigDict(extra="forbid")

    reason: str = Field(min_length=1, max_length=500, pattern=r"\S")
    confirm_path: str
    preview_token: str = Field(min_length=64, max_length=64)


class FolderDecision(FolderConfirmation):
    decision: Literal["disable", "restore"]


class FolderResponse(BaseModel):
    """Folder response."""

    model_config = ConfigDict(from_attributes=True)

    id: str
    path: str
    owner: str
    group: str
    mode: int
    description: str | None
    enabled: bool
    retirement_job_id: str | None


class PermissionGrantCreateRequest(BaseModel):
    """Create-permission-grant request."""

    role_id: str
    folder_id: str
    permission: Literal["read", "write"]
    recursive: bool = False
    expires_at: AwareDatetime | None = None
    schedule_reason: str | None = Field(default=None, max_length=512)


class GrantChangeRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    reason: str = Field(min_length=1, max_length=512)


class RevocationSelection(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    grant_ids: list[str] = Field(min_length=1, max_length=100)
    expires_at: AwareDatetime | None = None

    @field_validator("grant_ids")
    @classmethod
    def validate_selection(cls, ids: list[str]) -> list[str]:
        if len(set(ids)) != len(ids) or not all(ids):
            raise ValueError("Select distinct grant IDs")
        return ids


class CancelExpiry(GrantChangeRequest):
    expires_at: AwareDatetime


class GrantConfirmation(GrantChangeRequest):
    preview_token: str = Field(pattern=r"^[a-f0-9]{64}$")


class RevocationConfirmation(RevocationSelection, GrantConfirmation):
    pass


class GrantPreviewRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    operation: Literal["update", "enable", "disable", "delete"]
    permission: Literal["read", "write"] | None = None


class GrantUpdateRequest(GrantConfirmation):
    permission: Literal["read", "write"]


class PermissionGrantResponse(BaseModel):
    """Permission grant response."""

    id: str
    role_id: str
    folder_id: str
    permission: str
    recursive: bool
    enabled: bool
    disabled_at: datetime | None
    disabled_by: str | None
    disable_reason: str | None
    expires_at: datetime | None
    scheduled_by: str | None
    schedule_reason: str | None
    access_enabled: bool


class JobCreateRequest(BaseModel):
    """Create policy plan or preview job request."""

    # Legacy wire field retained for compatibility. Job audit attribution uses
    # the resolved current principal and never trusts this client value.
    actor: str | None = None
    user_id: str | None = None
    managed_root: str | None = None


class WorkflowAction(BaseModel):
    id: str
    kind: str
    scope: str | None
    status: str
    approved: bool
    required: bool
    closed: bool
    attempts: int


class WorkflowSummary(BaseModel):
    id: str
    kind: str
    status: str
    created_at: datetime
    updated_at: datetime
    dry_run: bool
    workflow: str
    subject: str | None
    finding_id: str | None
    request_id: str | None
    mine: bool
    automatic_removal: bool
    whole_request: bool
    actions: list[WorkflowAction]


class JobResponse(BaseModel):
    """Job response."""

    id: str
    kind: str
    status: str
    dry_run: bool
    payload: dict[str, Any]
    result: dict[str, Any]
    logs: list[str]
    error: str | None
    created_at: datetime
    updated_at: datetime


class WorkflowReconcileJobResponse(BaseModel):
    """Workflow-created reconcile job summary."""

    job_id: str
    job_status: str
    action_count: int
    action_types: list[str]
    approval_required: bool
    job_route: str


class BulkWorkflowReconcileJobRequest(BaseModel):
    """Bulk workflow reconcile-job creation request."""

    user_ids: list[str] = Field(min_length=1)
    reason: str | None = None


class BulkWorkflowReconcileJobResponse(BaseModel):
    """Bulk workflow-created reconcile job summary."""

    job_id: str
    job_status: str
    user_count: int
    action_count: int
    action_types: list[str]
    approval_required: bool
    job_route: str


class WorkflowEventResponse(BaseModel):
    """Workflow-oriented audit projection for one managed user."""

    timestamp: datetime
    event_type: str
    actor: str
    user_id: str
    username: str
    job_id: str | None
    action_id: str | None
    status: str | None
    details: dict[str, Any]
    source: str


class UserWorkflowEventsResponse(BaseModel):
    """User-scoped workflow timeline response, ordered newest-first."""

    user_id: str
    username: str
    event_count: int
    latest_event: datetime | None
    events: list[WorkflowEventResponse]


class JobActionResponse(BaseModel):
    """Persistent job action approval/apply status response."""

    id: str
    job_id: str
    action_index: int
    action_kind: str
    canonical_action_kind: str
    description: str
    parameters: dict[str, Any]
    planned_action_hash: str
    resource_type: str | None
    resource_scope: str | None
    resource_id: str | None
    managed_root: str | None
    approval_required: bool
    approved: bool
    approved_by: str | None
    approved_at: datetime | None
    approval_reason: str | None
    apply_status: str
    applied_by: str | None
    applied_at: datetime | None
    apply_error: str | None
    execution_attempts: int
    created_at: datetime
    updated_at: datetime


class JobActionListResponse(BaseModel):
    """Persistent job action list response."""

    actions: list[JobActionResponse]


class JobDecision(GrantChangeRequest):
    decision: Literal["withdraw", "reject", "cancel", "retire"]
    action_id: str | None = None


class JobActionApprovalRequest(BaseModel):
    """Persistent job action approval request."""

    # Legacy wire field retained for compatibility. Approval attribution uses
    # the resolved current principal and never trusts this client value.
    actor: str | None = None
    reason: str
    cutoff_digest: str | None = None


class JobActionApprovalResponse(BaseModel):
    """Persistent job action approval response."""

    action: JobActionResponse


class AuditEventResponse(BaseModel):
    """Audit event response."""

    id: str
    actor: str
    action: str
    target_type: str
    target_id: str | None
    result: str | None
    message: str | None
    metadata: dict[str, Any]
    details: dict[str, Any]
    timestamp: datetime


class AuditPageResponse(BaseModel):
    root: str
    counts: dict[str, int]
    actors: list[str]
    event_types: list[str]
    items: list[AuditEventResponse]


class FolderAccessResponse(BaseModel):
    """Folder access response for one user."""

    folder_id: str
    path: str
    permission: str
    roles: list[str]
    explanations: list[str]


class UserAccessResponse(BaseModel):
    """User access response for one folder."""

    user_id: str
    username: str
    permission: str
    roles: list[str]
    explanations: list[str]


class FilesystemOperationResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    operation: str
    expected: bool
    observed: bool | None
    status: str
    explanation: str


class FilesystemAssessmentResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    user_id: str
    username: str
    folder_id: str
    path: str
    checked_at: datetime
    job_id: str | None
    permission: str | None
    status: str
    operations: list[FilesystemOperationResponse]


class AccessExplanationResponse(BaseModel):
    """Detailed user-folder access explanation."""

    user_id: str
    username: str
    folder_id: str
    path: str
    has_access: bool
    permission: str | None
    roles: list[str]
    explanations: list[str]
    message: str | None


class InventoryUserResponse(BaseModel):
    """Linux user inventory response."""

    username: str
    uid: int
    gid: int
    gecos: str
    home: str
    shell: str


class InventoryGroupResponse(BaseModel):
    """Linux group inventory response."""

    name: str
    gid: int
    members: list[str]


class InventoryFilesystemResponse(BaseModel):
    """Filesystem metadata inventory response."""

    path: str
    file_type: str
    owner: str
    group: str
    mode: int
    size: int


class InventoryAclResponse(BaseModel):
    """POSIX ACL inventory response."""

    path: str
    entry_type: str
    qualifier: str | None
    permissions: str
    default: bool


class InventoryManagedSftpRootResponse(BaseModel):
    """Observed filesystem and ACL state for one desired managed-user root."""

    user_id: str
    username: str
    folder_id: str
    path: str
    exists: bool
    file_type: str | None
    owner: str | None
    group: str | None
    mode: int | None
    acls: list[InventoryAclResponse]
    acl_error: str | None


class InventorySelinuxResponse(BaseModel):
    """SELinux inventory response."""

    enabled: bool
    status: str
    mode: str | None
    policy: str | None
    path: str | None
    context: str | None


class InventoryAuthorizedKeyEntryResponse(BaseModel):
    """One parsed authorized_keys public key entry."""

    line_number: int
    key_type: str
    public_key: str
    fingerprint: str | None
    comment: str | None


class InventoryAuthorizedKeyParseErrorResponse(BaseModel):
    """One malformed authorized_keys line."""

    line_number: int
    line: str
    message: str


class InventoryAuthorizedKeysResponse(BaseModel):
    """Read-only authorized_keys inventory response."""

    username: str
    path: str
    file_exists: bool
    readable: bool
    keys: list[InventoryAuthorizedKeyEntryResponse]
    parse_errors: list[InventoryAuthorizedKeyParseErrorResponse]


class PlannedActionResponse(BaseModel):
    """Suggested planned action response."""

    kind: str
    description: str
    parameters: dict[str, Any]
    destructive: bool
    requires_approval: bool = False


class GrantMemberImpact(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    username: str
    before: str | None
    after: str | None
    impact: str
    remaining_roles: list[str]


class GrantPreviewResponse(BaseModel):
    before: str | None
    after: str | None
    members: list[GrantMemberImpact]
    actions: list[PlannedActionResponse] | None
    preview_token: str


class RevocationPair(GrantPreviewResponse):
    role: str
    path: str
    grant_ids: list[str]


class RevocationPreview(BaseModel):
    preview_token: str
    pairs: list[RevocationPair]


class RevocationResult(BaseModel):
    batch_id: str
    expires_at: datetime | None
    jobs: list[JobResponse]


class GrantEnforcementResponse(BaseModel):
    status: str
    job: JobResponse | None
    actions: list[JobActionResponse]
    outstanding: list[PlannedActionResponse] | None


class ReconcilePlanResponse(BaseModel):
    """Read-only reconciliation plan response."""

    dry_run: bool
    actions: list[PlannedActionResponse]


class DriftItemResponse(BaseModel):
    """One drift report item response."""

    severity: str
    resource_type: str
    resource_id: str
    message: str
    desired_state: dict[str, Any]
    actual_state: dict[str, Any]
    suggested_planned_action: PlannedActionResponse | None


class DriftReportResponse(BaseModel):
    """Drift report response."""

    has_drift: bool
    items: list[DriftItemResponse]
