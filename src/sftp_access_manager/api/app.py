"""FastAPI management API application."""

from __future__ import annotations

from datetime import UTC, datetime
from uuid import uuid4
import hashlib
import json
from collections.abc import AsyncIterator, Callable
from contextlib import asynccontextmanager
from typing import Any

from fastapi import Depends, FastAPI, HTTPException, Query, status
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session, sessionmaker

from sftp_access_manager.core.onboarding import FOLDER_IDENTITY, FOLDER_MODE
from sftp_access_manager.api.dependencies import get_current_principal, request_session
from sftp_access_manager.api.schemas import (
    AccessExplanationResponse,
    FilesystemAssessmentResponse,
    AdminActionDescriptorResponse,
    AdminNextStepResponse,
    AdminNextStepsResponse,
    AuditEventResponse,
    AuditPageResponse,
    BulkWorkflowReconcileJobRequest,
    BulkWorkflowReconcileJobResponse,
    DriftItemResponse,
    DriftReportResponse,
    FolderCreateRequest,
    FolderAccessResponse,
    FolderResponse, FolderEdit, FolderDecision, FolderConfirmation,
    FleetWorkflowSummaryResponse,
    FleetWorkflowTotalsResponse,
    HealthResponse,
    InventoryAclResponse,
    InventoryAuthorizedKeyEntryResponse,
    InventoryAuthorizedKeyParseErrorResponse,
    InventoryAuthorizedKeysResponse,
    InventoryFilesystemResponse,
    InventoryGroupResponse,
    InventoryManagedSftpRootResponse,
    InventorySelinuxResponse,
    InventoryUserResponse,
    InboundAuthorizedKeyCreate,
    InboundAuthorizedKeyResponse,
    JobActionApprovalRequest,
    JobDecision,
    JobActionApprovalResponse,
    JobActionListResponse,
    JobActionResponse,
    JobCreateRequest,
    JobResponse,
    WorkflowAction,
    WorkflowSummary,
    CancelExpiry,
    RevocationSelection,
    RevocationConfirmation,
    RevocationPair,
    RevocationPreview,
    RevocationResult,
    GrantChangeRequest,
    GrantConfirmation,
    GrantEnforcementResponse,
    GrantMemberImpact,
    GrantPreviewRequest,
    GrantPreviewResponse,
    GrantUpdateRequest,
    PermissionGrantCreateRequest,
    PermissionGrantResponse,
    PlannedActionResponse,
    ReconcilePlanResponse,
    RemediationHintResponse,
    RoleCreateRequest,
    AssignedRoleResponse,
    FolderAccessChange,
    RoleRemovalPreview,
    RoleRemovalRequest,
    RoleResponse, RoleEdit, RoleConfirmation, RoleDecision,
    ServiceAccountIdentityKeyCreate,
    ServiceAccountIdentityKeyResponse,
    SftpAccountReadinessCheckResponse,
    SftpAccountReadinessResponse,
    SftpAccountReadinessSummaryResponse,
    SftpFleetReadinessCountsResponse,
    SftpFleetReadinessResponse,
    SshKeyStatusUpdate,
    UserAccessResponse,
    DeprovisionRequest,
    UserPatch,
    EnableRequest,
    ExpiryRequest,
    CancelLifecycleRequest,
    UserCreateRequest,
    UserResponse,
    UserWorkflowEventsResponse,
    UserWorkflowSummaryResponse,
    WorkflowEventResponse,
    WorkflowReconcileJobResponse,
)
from sftp_access_manager.audit.event_store import AuditEventStore
from sftp_access_manager.database.repositories.evidence import View as AuditView, page as evidence_page
from sftp_access_manager.audit.logger import AuditLogger
from sftp_access_manager.config.settings import Settings, get_settings
from sftp_access_manager.core.admin_workflows import AdminActionType, AdminNextSteps, FleetWorkflowSummary
from sftp_access_manager.core.application_services import (
    ReadOnlyManagementError,
    ReadOnlyManagementRepositories,
    ReadOnlyManagementService,
    SshKeyDuplicateError,
    SshKeyManagementRepositories,
    SshKeyManagementService,
    SshKeyNotFoundError,
)
from sftp_access_manager.core.grant_batch import disable_pairs, review_batch, schedule_grants
from sftp_access_manager.core.grant_lifecycle import GrantConflict, change_grant, preview_grant
from sftp_access_manager.core.acl_removal import REMOVALS
from sftp_access_manager.core.apply import ApplyService, deserialize_planned_action, planned_action_hash
from sftp_access_manager.core.drift import DriftItem, DriftReport, membership_removal_action
from sftp_access_manager.core.effective_access import (
    canonical_permission,
    AccessExplanation,
    EffectiveAccessRepositories,
    EffectiveAccessService,
    FolderAccess,
    UserAccess,
)
from sftp_access_manager.core.job_lifecycle import DecisionConflict, decide, lock_review
from sftp_access_manager.core.deprovision import STAGES, STAGE_NAMES, matches_disable, retirement_plan, transition_conflict
from sftp_access_manager.core import folder_lifecycle, role_lifecycle
from sftp_access_manager.core.models import ActionKind, ActionPlan, PlannedAction
from sftp_access_manager.core.readiness import (
    ReadinessIssueType,
    ReadinessStatus,
    SftpAccountReadiness,
    SftpFleetReadiness,
)
from sftp_access_manager.core.workflow_events import UserWorkflowTimeline, WorkflowEvent
from sftp_access_manager.core.validators import (
    validate_file_mode,
    validate_linux_group_name,
    validate_linux_username,
    validate_managed_folder_path,
    validate_permission,
    validate_role_name,
)
from sftp_access_manager.database.connection import build_engine_from_settings, validate_database_startup
from sftp_access_manager.database.models import (
    AuditEvent,
    Folder,
    InboundAuthorizedKey,
    Job,
    JobAction,
    PermissionGrant,
    Principal,
    Role,
    ServiceAccountIdentityKey,
    User,
)
from sftp_access_manager.database.repositories import (
    AdministrativeRoleAssignmentRepository,
    AuditEventRepository,
    FolderRepository,
    InboundAuthorizedKeyRepository,
    JobActionRepository,
    JobRepository,
    PermissionGrantRepository,
    RoleRepository,
    ServiceAccountIdentityKeyRepository,
    UserRepository,
)
from sftp_access_manager.errors.validation import ValidationError
from sftp_access_manager.core.health import HealthReport
from sftp_access_manager.core.resource_health import resource_health
from sftp_access_manager.api.rbac_route_inventory import OVERVIEW_PERMISSIONS
from sftp_access_manager.rbac.authorization import AuthorizationService
from sftp_access_manager.rbac.errors import AuthorizationDenied
from sftp_access_manager.rbac.permissions import (
    ACCESS_ROLE_ASSIGN_MEMBER,
    ACCESS_ROLE_REMOVE_MEMBER,
    ACCESS_ROLE_CREATE, ACCESS_ROLE_UPDATE,
    ACCESS_ROLE_READ,
    AUDIT_READ,
    AUTHORIZED_KEY_CREATE,
    AUTHORIZED_KEY_READ,
    AUTHORIZED_KEY_UPDATE,
    DRIFT_READ,
    EFFECTIVE_ACCESS_READ,
    FILESYSTEM_ACCESS_VERIFY,
    FOLDER_CREATE, FOLDER_UPDATE,
    FOLDER_READ,
    GRANT_CREATE,
    GRANT_DISABLE,
    GRANT_ENABLE,
    GRANT_DELETE,
    GRANT_UPDATE,
    GRANT_READ,
    INVENTORY_READ,
    JOB_APPROVE, JOB_REAPPROVE,
    JOB_CREATE,
    JOB_READ,
    PRINCIPAL_CREATE,
    USER_UPDATE,
    USER_CHANGE_ROOT,
    USER_ENABLE,
    USER_SUSPEND,
    USER_EXPIRY,
    USER_CANCEL,
    USER_DISABLE,
    USER_DELETE,
    PRINCIPAL_READ,
    RECONCILE_PLAN_READ,
    SERVICE_IDENTITY_KEY_CREATE,
    SERVICE_IDENTITY_KEY_READ,
    SERVICE_IDENTITY_KEY_UPDATE,
)
from sftp_access_manager.worker.reconcile_job import persist_workflow_reconcile_job
from sftp_access_manager.worker.jobs import JobService, JobType

type ValidatorCallback[T] = Callable[[], T]

DEFAULT_MANAGED_ROOT = "/srv/sftp"
SENSITIVE_ACTION_PARAMETER_NAMES = frozenset(
    {
        "password",
        "password_hash",
        "private_key",
        "private_key_material",
        "private_key_reference",
        "secret",
        "secret_reference",
        "secret_value",
    }
)


def request_root(app: FastAPI, session: Session) -> str:
    """The authenticated root is local to this request, never application state."""
    return session.info.get("root_path", app.state.managed_root)


def create_app(
    *,
    expected_selinux_context: str | None = None,
    session_factory: sessionmaker[Session] | None = None,
    inventory_executor: Any | None = None,
    managed_root: str = DEFAULT_MANAGED_ROOT,
    settings: Settings | None = None,
) -> FastAPI:
    """Create the FastAPI management API application."""
    @asynccontextmanager
    async def lifespan(application: FastAPI) -> AsyncIterator[None]:
        if application.state.database_engine is not None and application.state.settings.database_validate_on_startup:
            validate_database_startup(application.state.database_engine, application.state.settings)
        if not application.state.settings.managed_host:
            yield
            return
        import asyncio
        from contextlib import suppress
        from sftp_access_manager.identity.protection import maintain
        maintenance = asyncio.create_task(maintain(application.state.session_factory))
        try:
            yield
        finally:
            maintenance.cancel()
            with suppress(asyncio.CancelledError):
                await maintenance

    resolved_settings = settings or get_settings()
    origin = resolved_settings.public_origin
    app = FastAPI(title="SFTP Access Manager", lifespan=lifespan,
                  openapi_url="/openapi.json" if origin is None else None)
    if origin is not None:
        from sftp_access_manager.api.transport import enforce_origin
        enforce_origin(app, origin)
    database_engine = None
    if session_factory is None:
        database_engine = build_engine_from_settings(resolved_settings)
        session_factory = sessionmaker(
            bind=database_engine,
            autoflush=False,
            expire_on_commit=False,
        )
    app.state.session_factory = session_factory
    app.state.database_engine = database_engine
    app.state.managed_root = managed_root
    app.state.inventory_executor = inventory_executor
    app.state.expected_selinux_context = expected_selinux_context
    app.state.settings = resolved_settings

    from sftp_access_manager.api.identity import register_identity
    from sftp_access_manager.api.people import register_people
    register_identity(app)
    register_people(app)
    from sftp_access_manager.api.ownership import register_ownership
    register_ownership(app)
    from sftp_access_manager.api.administration import register_administration
    register_administration(app)
    from sftp_access_manager.api.findings import register_findings
    register_findings(app)
    from sftp_access_manager.api.repairs import register_repairs
    register_repairs(app)
    from sftp_access_manager.api.access_requests import register_requests
    register_requests(app)
    from sftp_access_manager.api.access_overview import register_overview
    register_overview(app)
    from sftp_access_manager.api.portal import register_portal
    register_portal(app)

    @app.get("/health", response_model=HealthResponse)
    async def health() -> HealthResponse:
        return HealthResponse(status="ok")

    @app.post("/users", response_model=UserResponse, status_code=status.HTTP_201_CREATED)
    def create_user(
        payload: UserCreateRequest,
        current_principal: Principal = Depends(get_current_principal),
        session: Session = request_session,
    ) -> UserResponse:
        username = validate_or_422(lambda: validate_linux_username(payload.username))
        require_permission_scope(session, current_principal, PRINCIPAL_CREATE, request_root(app, session))
        if JobActionRepository(session).lifecycle_action(username, ActionKind.DISABLE_USER.value):
            raise HTTPException(409, "Retired usernames are reserved to protect retained files")
        sftp_root_folder = None
        if payload.sftp_root_folder_id is not None:
            sftp_root_folder = FolderRepository(session).lock(payload.sftp_root_folder_id)
            if sftp_root_folder is None:
                raise not_found("folder", payload.sftp_root_folder_id)
            if not sftp_root_folder.enabled:
                raise HTTPException(409, "Select an active folder")
            validate_or_422(
                lambda: validate_managed_folder_path(sftp_root_folder.path, managed_root=request_root(app, session))
            )
        user = UserRepository(session).create(
            username=username,
            enabled=payload.enabled, description=payload.description, owner=payload.owner,
            contact_email=payload.contact_email, sftp_root_folder=sftp_root_folder,
        )
        session.commit()
        return user_response(user)

    @app.get("/users", response_model=list[UserResponse])
    def list_users(
        current_principal: Principal = Depends(get_current_principal),
        session: Session = request_session,
    ) -> list[UserResponse]:
        authorization = authorization_service(session)
        return [
            user_response(user, authorization, current_principal, request_root(app, session))
            for user in UserRepository(session).list()
            if can_access_all_scopes(
                authorization,
                current_principal,
                PRINCIPAL_READ,
                represented_user_scopes(user, default_managed_root=request_root(app, session)),
            )
        ]

    @app.get("/users/readiness", response_model=SftpFleetReadinessResponse)
    def list_user_readiness(
        readiness_status: ReadinessStatus | None = Query(default=None, alias="status"),
        needs_attention: bool | None = None,
        current_principal: Principal = Depends(get_current_principal),
        session: Session = request_session,
    ) -> SftpFleetReadinessResponse:
        authorization = authorization_service(session)
        visible_user_ids = tuple(
            user.id
            for user in UserRepository(session).list()
            if can_access_all_scopes(
                authorization,
                current_principal,
                PRINCIPAL_READ,
                represented_user_scopes(user, default_managed_root=request_root(app, session)),
            )
        )
        readiness = read_only_management_service(app, session).list_sftp_account_readiness(
            visible_user_ids,
            status_filter=readiness_status,
            needs_attention=needs_attention,
        )
        return sftp_fleet_readiness_response(readiness)

    @app.get("/users/workflows", response_model=FleetWorkflowSummaryResponse)
    def list_user_workflows(
        readiness_status: ReadinessStatus | None = Query(default=None, alias="status"),
        action_type: AdminActionType | None = None,
        issue_type: ReadinessIssueType | None = None,
        current_principal: Principal = Depends(get_current_principal),
        session: Session = request_session,
    ) -> FleetWorkflowSummaryResponse:
        authorization = authorization_service(session)
        visible_user_ids = tuple(
            user.id
            for user in UserRepository(session).list()
            if can_access_all_scopes(
                authorization,
                current_principal,
                PRINCIPAL_READ,
                represented_user_scopes(user, default_managed_root=request_root(app, session)),
            )
        )
        workflows = read_only_management_service(app, session).list_sftp_account_workflows(
            visible_user_ids,
            status_filter=readiness_status,
            action_type_filter=action_type,
            issue_type_filter=issue_type,
        )
        return fleet_workflow_summary_response(workflows)

    @app.post(
        "/users/workflows/reconcile-job",
        response_model=BulkWorkflowReconcileJobResponse,
        status_code=status.HTTP_201_CREATED,
    )
    def create_bulk_workflow_reconcile_job(
        payload: BulkWorkflowReconcileJobRequest,
        current_principal: Principal = Depends(get_current_principal),
        session: Session = request_session,
    ) -> BulkWorkflowReconcileJobResponse:
        if len(set(payload.user_ids)) != len(payload.user_ids):
            raise HTTPException(status_code=422, detail="duplicate user_ids are not allowed")
        users_repository = UserRepository(session)
        users: list[User] = []
        for user_id in payload.user_ids:
            user = users_repository.get(user_id)
            if user is None:
                raise not_found("user", user_id)
            users.append(user)

        for user in users:
            scopes = represented_user_scopes(user, default_managed_root=request_root(app, session))
            for permission in (PRINCIPAL_READ, RECONCILE_PLAN_READ, JOB_CREATE):
                require_permission_scopes(session, current_principal, permission, scopes)

        require_reconciliation_ownership(session, current_principal, payload.user_ids, "bulk_user_reconcile")
        for user in sorted(users, key=lambda candidate: candidate.username):
            require_mutable_user(session, user)
        service = read_only_management_service(app, session)
        plans: list[ActionPlan] = []
        try:
            for user in users:
                plan = service.generate_reconcile_plan_for_user(user.id)
                if plan is None:
                    raise not_found("user", user.id)
                plans.append(plan)
        except ReadOnlyManagementError as exc:
            raise read_only_management_error(exc) from exc

        job, actions = persist_workflow_reconcile_job(
            session,
            managed_root=request_root(app, session),
            plan=scoped_reconcile_plan(session, current_principal, plans),
            payload={
                "managed_root": request_root(app, session),
                "user_ids": [user.id for user in users],
                "usernames": [user.username for user in users],
                "workflow": "bulk_user_reconcile",
                "reason": payload.reason,
            },
            actor=current_principal.username,
        )
        if not actions:
            read_only_management_service(app, session).verify_unchanged(session, job, current_principal.username)
            JobRepository(session).mark_succeeded(job, result={"action_count": 0}, logs=["No changes required"])
        action_types = [action.canonical_action_kind for action in actions]
        AuditLogger(AuditEventStore(AuditEventRepository(session))).workflow_bulk_reconcile_job_created(
            actor=current_principal.username,
            job_id=job.id,
            selected_user_count=len(users),
            user_ids=[user.id for user in users],
            usernames=[user.username for user in users],
            action_count=len(actions),
            action_types=action_types,
            reason=payload.reason,
        )
        session.commit()
        return BulkWorkflowReconcileJobResponse(
            job_id=job.id,
            job_status=job.status,
            user_count=len(users),
            action_count=len(actions),
            action_types=action_types,
            approval_required=any(action.approval_required for action in actions),
            job_route=f"/jobs/{job.id}",
        )

    @app.get("/users/{user_id}", response_model=UserResponse)
    def get_user(
        user_id: str,
        current_principal: Principal = Depends(get_current_principal),
        session: Session = request_session,
    ) -> UserResponse:
        user = UserRepository(session).get(user_id)
        if user is None:
            raise not_found("user", user_id)
        require_permission_scopes(
            session,
            current_principal,
            PRINCIPAL_READ,
            represented_user_scopes(user, default_managed_root=request_root(app, session)),
        )
        actions = JobActionRepository(session)
        disable = actions.lifecycle_action(user.username, ActionKind.DISABLE_USER.value)
        deletion = actions.lifecycle_action(user.username, ActionKind.DELETE_USER.value)
        response = user_response(user, authorization_service(session), current_principal, request_root(app, session))
        response.disable_job_id = disable.job_id if disable else None
        response.delete_job_id = deletion.job_id if deletion else None
        response.disable_applied = bool(disable and disable.apply_status == "applied" and not user.enabled)
        root = request_root(app, session)
        scopes = (root, *represented_user_scopes(user, default_managed_root=root))
        auth = authorization_service(session)
        pending = actions.pending_lifecycle(user.username, STAGE_NAMES)
        if pending:
            response.pending_operation = pending.action_kind
            response.pending_job_id = pending.job_id
            response.can_cancel = (pending.execution_attempts == 0 and pending.apply_status in CANCELLABLE
                                   and can_access_all_scopes(auth, current_principal, USER_CANCEL, scopes))
            return response
        represented = represented_user_scopes(user, default_managed_root=root)
        response.can_edit = can_access_all_scopes(auth, current_principal, USER_UPDATE, represented)
        response.can_change_root = can_access_all_scopes(auth, current_principal, USER_CHANGE_ROOT, represented)
        if all(can_access_all_scopes(auth, current_principal, perm, scopes) for perm in (JOB_CREATE, INVENTORY_READ)):
            response.can_suspend = user.access_enabled and can_access_all_scopes(auth, current_principal, USER_SUSPEND, scopes)
            response.can_enable = not user.enabled and can_access_all_scopes(auth, current_principal, USER_ENABLE, scopes)
            response.can_set_expiry = user.enabled and can_access_all_scopes(auth, current_principal, USER_EXPIRY, scopes)
            response.can_disable = disable is None and can_access_all_scopes(auth, current_principal, USER_DISABLE, scopes)
            response.can_delete = (response.disable_applied and deletion is None
                                   and can_access_all_scopes(auth, current_principal, USER_DELETE, scopes))
        return response

    @app.patch("/users/{user_id}", response_model=UserResponse)
    def edit_user(
        user_id: str, payload: UserPatch,
        current_principal: Principal = Depends(get_current_principal),
        session: Session = request_session,
    ) -> UserResponse:
        if not payload.model_fields_set:
            raise HTTPException(422, "Provide one or more profile fields")
        users = UserRepository(session)
        user = users.get(user_id)
        if user is None:
            raise not_found("user", user_id)
        user = users.lock_by_username(user.username)
        if user is None or user.id != user_id:
            raise not_found("user", user_id)
        root = request_root(app, session)
        scopes = represented_user_scopes(user, default_managed_root=root)
        require_permission_scopes(session, current_principal, PRINCIPAL_READ, scopes)
        if JobActionRepository(session).pending_lifecycle(user.username, STAGE_NAMES):
            raise HTTPException(409, "Resolve the pending lifecycle request before editing")
        changes = payload.model_dump(exclude_unset=True)
        if changes.keys() - {"sftp_root_folder_id"}:
            require_permission_scopes(session, current_principal, USER_UPDATE, scopes)
        folder = user.sftp_root_folder
        if "sftp_root_folder_id" in changes:
            require_permission_scopes(session, current_principal, USER_CHANGE_ROOT, scopes)
            folder = None
            if payload.sftp_root_folder_id is not None:
                folder = FolderRepository(session).lock(payload.sftp_root_folder_id)
                if folder is None:
                    raise not_found("folder", payload.sftp_root_folder_id)
                validate_or_422(lambda: validate_managed_folder_path(folder.path, managed_root=root))
                require_permission_scope(session, current_principal, FOLDER_READ, folder.path)
                if not folder.enabled:
                    raise HTTPException(409, "Select an active folder")
            destination = folder.path if folder else root
            for permission in (USER_CHANGE_ROOT, PRINCIPAL_READ):
                require_permission_scope(session, current_principal, permission, destination)
        users.edit_profile(
            user, description=changes.get("description", user.description), owner=changes.get("owner", user.owner),
            contact_email=changes.get("contact_email", user.contact_email), root=folder,
        )
        session.commit()
        return get_user(user_id, current_principal, session)

    @app.post("/users/{user_id}/cancel", response_model=UserResponse)
    def cancel_lifecycle(
        user_id: str, payload: CancelLifecycleRequest,
        current_principal: Principal = Depends(get_current_principal),
        session: Session = request_session,
    ) -> UserResponse:
        root = request_root(app, session)
        require_permission_scope(session, current_principal, USER_CANCEL, root)
        user = UserRepository(session).lock_by_username(payload.confirm_username)
        if user is None or user.id != user_id:
            raise HTTPException(409, "Confirm the exact managed username")
        scopes = represented_user_scopes(user, default_managed_root=root)
        for permission in (USER_CANCEL, PRINCIPAL_READ):
            require_permission_scopes(session, current_principal, permission, scopes)
        actions = JobActionRepository(session)
        pending = actions.pending_lifecycle(user.username, STAGE_NAMES)
        if pending is None or pending.job_id != payload.job_id:
            raise HTTPException(409, "This request is no longer pending")
        session.refresh(pending, with_for_update=True)
        if pending.apply_status not in CANCELLABLE or pending.execution_attempts:
            raise HTTPException(409, "A worker has already attempted this action")
        actions.cancel_lifecycle(pending)
        job = JobRepository(session).get(pending.job_id)
        if job is not None:
            job.status = "cancelled"
            job.payload = {**job.payload, "cancelled_by": current_principal.username, "cancel_reason": payload.reason}
        session.commit()
        return get_user(user_id, current_principal, session)

    @app.post("/users/{user_id}/suspend", response_model=JobResponse, status_code=202)
    def suspend_user(
        user_id: str, payload: DeprovisionRequest,
        current_principal: Principal = Depends(get_current_principal),
        session: Session = request_session,
    ) -> JobResponse:
        require_permission_scope(session, current_principal, USER_SUSPEND, request_root(app, session))
        return request_retirement(app, session, current_principal, user_id, payload, ActionKind.SUSPEND_USER)

    @app.post("/users/{user_id}/enable", response_model=JobResponse, status_code=202)
    def enable_user(
        user_id: str, payload: EnableRequest,
        current_principal: Principal = Depends(get_current_principal),
        session: Session = request_session,
    ) -> JobResponse:
        require_permission_scope(session, current_principal, USER_ENABLE, request_root(app, session))
        return request_retirement(app, session, current_principal, user_id, payload, ActionKind.ENABLE_USER)

    @app.post("/users/{user_id}/expiry", response_model=JobResponse, status_code=202)
    def set_user_expiry(
        user_id: str, payload: ExpiryRequest,
        current_principal: Principal = Depends(get_current_principal),
        session: Session = request_session,
    ) -> JobResponse:
        require_permission_scope(session, current_principal, USER_EXPIRY, request_root(app, session))
        return request_retirement(app, session, current_principal, user_id, payload, ActionKind.SET_USER_EXPIRY)

    @app.post("/users/{user_id}/disable", response_model=JobResponse, status_code=202)
    def disable_user(
        user_id: str, payload: DeprovisionRequest,
        current_principal: Principal = Depends(get_current_principal),
        session: Session = request_session,
    ) -> JobResponse:
        require_permission_scope(session, current_principal, USER_DISABLE, request_root(app, session))
        return request_retirement(app, session, current_principal, user_id, payload, ActionKind.DISABLE_USER)

    @app.post("/users/{user_id}/delete", response_model=JobResponse, status_code=202)
    def delete_user(
        user_id: str, payload: DeprovisionRequest,
        current_principal: Principal = Depends(get_current_principal),
        session: Session = request_session,
    ) -> JobResponse:
        require_permission_scope(session, current_principal, USER_DELETE, request_root(app, session))
        return request_retirement(app, session, current_principal, user_id, payload, ActionKind.DELETE_USER)

    @app.get("/users/{user_id}/readiness", response_model=SftpAccountReadinessResponse)
    def get_user_readiness(
        user_id: str,
        current_principal: Principal = Depends(get_current_principal),
        session: Session = request_session,
    ) -> SftpAccountReadinessResponse:
        require_user_permission_scope(
            session,
            current_principal,
            PRINCIPAL_READ,
            user_id,
            default_managed_root=request_root(app, session),
        )
        readiness = read_only_management_service(app, session).get_sftp_account_readiness(user_id)
        if readiness is None:
            raise not_found("user", user_id)
        return sftp_account_readiness_response(readiness)

    @app.get("/users/{user_id}/next-steps", response_model=AdminNextStepsResponse)
    def get_user_next_steps(
        user_id: str,
        current_principal: Principal = Depends(get_current_principal),
        session: Session = request_session,
    ) -> AdminNextStepsResponse:
        require_user_permission_scope(
            session,
            current_principal,
            PRINCIPAL_READ,
            user_id,
            default_managed_root=request_root(app, session),
        )
        next_steps = read_only_management_service(app, session).get_sftp_account_next_steps(user_id)
        if next_steps is None:
            raise not_found("user", user_id)
        return admin_next_steps_response(next_steps)

    @app.get("/users/{user_id}/workflow-events", response_model=UserWorkflowEventsResponse)
    def get_user_workflow_events(
        user_id: str,
        event_type: str | None = Query(default=None),
        job_id: str | None = Query(default=None),
        current_principal: Principal = Depends(get_current_principal),
        session: Session = request_session,
    ) -> UserWorkflowEventsResponse:
        require_user_permission_scope(
            session,
            current_principal,
            PRINCIPAL_READ,
            user_id,
            default_managed_root=request_root(app, session),
        )
        try:
            timeline = read_only_management_service(app, session).get_user_workflow_timeline(
                user_id,
                event_type=event_type,
                job_id=job_id,
            )
        except ReadOnlyManagementError as exc:
            if "unsupported workflow event type" in str(exc):
                raise HTTPException(status_code=422, detail=str(exc)) from exc
            raise read_only_management_error(exc) from exc
        if timeline is None:
            raise not_found("user", user_id)
        return user_workflow_events_response(timeline)

    @app.post(
        "/users/{user_id}/workflow/reconcile-job",
        response_model=WorkflowReconcileJobResponse,
        status_code=status.HTTP_201_CREATED,
    )
    def create_user_workflow_reconcile_job(
        user_id: str,
        current_principal: Principal = Depends(get_current_principal),
        session: Session = request_session,
    ) -> WorkflowReconcileJobResponse:
        user = UserRepository(session).get(user_id)
        if user is None:
            raise not_found("user", user_id)
        scopes = represented_user_scopes(user, default_managed_root=request_root(app, session))
        for permission in (PRINCIPAL_READ, RECONCILE_PLAN_READ, JOB_CREATE):
            require_permission_scopes(session, current_principal, permission, scopes)
        require_reconciliation_ownership(session, current_principal, [user.id], "user_reconcile")
        require_mutable_user(session, user)
        try:
            plan = read_only_management_service(app, session).generate_reconcile_plan_for_user(user_id)
        except ReadOnlyManagementError as exc:
            raise read_only_management_error(exc) from exc
        if plan is None:
            raise not_found("user", user_id)
        job, actions = persist_workflow_reconcile_job(
            session,
            managed_root=request_root(app, session),
            plan=scoped_reconcile_plan(session, current_principal, [plan]),
            payload={
                "managed_root": request_root(app, session),
                "user_id": user.id,
                "username": user.username,
                "workflow": "user_reconcile",
            },
            actor=current_principal.username,
        )
        if not actions:
            read_only_management_service(app, session).verify_unchanged(session, job, current_principal.username)
            JobRepository(session).mark_succeeded(job, result={"action_count": 0}, logs=["No changes required"])
        action_types = [action.canonical_action_kind for action in actions]
        AuditLogger(AuditEventStore(AuditEventRepository(session))).workflow_reconcile_job_created(
            actor=current_principal.username,
            user_id=user.id,
            username=user.username,
            job_id=job.id,
            action_count=len(actions),
            action_types=action_types,
        )
        session.commit()
        return WorkflowReconcileJobResponse(
            job_id=job.id,
            job_status=job.status,
            action_count=len(actions),
            action_types=action_types,
            approval_required=any(action.approval_required for action in actions),
            job_route=f"/jobs/{job.id}",
        )

    @app.get("/users/{user_id}/roles/{role_id}/removal-preview", response_model=RoleRemovalPreview)
    def preview_role_removal(
        user_id: str, role_id: str, current_principal: Principal = Depends(get_current_principal),
        session: Session = request_session,
    ) -> RoleRemovalPreview:
        user, role = assigned_role(session, user_id, role_id)
        root = request_root(app, session)
        for perm, scopes in removal_requirements(user, role, root):
            require_permission_scopes(session, current_principal, perm, scopes)
        return removal_preview(session, user, role)

    @app.delete("/users/{user_id}/roles/{role_id}", response_model=JobResponse, status_code=202)
    def remove_user_role(
        user_id: str, role_id: str, payload: RoleRemovalRequest,
        current_principal: Principal = Depends(get_current_principal),
        session: Session = request_session,
    ) -> JobResponse:
        user, role = assigned_role(session, user_id, role_id, lock=True)
        root = request_root(app, session)
        for perm, scopes in removal_requirements(user, role, root):
            require_permission_scopes(session, current_principal, perm, scopes)
        role_scopes = represented_access_role_scopes(role, default_managed_root=root)
        require_permission_scopes(session, current_principal, JOB_CREATE, role_scopes)
        if payload.preview_token != removal_preview(session, user, role).preview_token:
            raise HTTPException(409, "Access changed. Review the removal again.")
        action = membership_removal_action(
            user.username, role.linux_group, list(role_scopes), reason=payload.reason,
            user_id=user.id, role_id=role.id,
        )
        UserRepository(session).remove_role(user, role)
        metadata: dict[str, object] = {
            "user_id": user.id, "username": user.username, "role_id": role.id, "role_name": role.name,
            "linux_group": role.linux_group, "reason": payload.reason, "operation": "remove_role",
        }
        job, _ = persist_workflow_reconcile_job(
            session, managed_root=root, plan=ActionPlan(actions=(action,), dry_run=True),
            payload=metadata, actor=current_principal.username,
        )
        AuditLogger(AuditEventStore(AuditEventRepository(session))).log(
            actor=current_principal.username, action="user_role_removed", target_type="user",
            target_id=user.id, result="success", metadata={**metadata, "job_id": job.id},
        )
        session.commit()
        return job_response(job)

    @app.post("/users/{user_id}/roles/{role_id}", response_model=UserResponse)
    def assign_user_role(
        user_id: str,
        role_id: str,
        current_principal: Principal = Depends(get_current_principal),
        session: Session = request_session,
    ) -> UserResponse:
        users = UserRepository(session)
        user = users.get(user_id)
        if user is None:
            raise not_found("user", user_id)
        role = RoleRepository(session).get(role_id)
        if role is None:
            raise not_found("role", role_id)
        require_permission_scopes(
            session,
            current_principal,
            ACCESS_ROLE_ASSIGN_MEMBER,
            represented_access_role_scopes(role, default_managed_root=request_root(app, session)),
        )
        role = RoleRepository(session).lock(role_id)
        if not role or not role.enabled:
            raise HTTPException(409, "Select an active role")
        require_mutable_user(session, user)
        users.add_role(user, role)
        session.commit()
        return user_response(user, authorization_service(session), current_principal, request_root(app, session))

    @app.post(
        "/users/{user_id}/authorized-keys",
        response_model=InboundAuthorizedKeyResponse,
        status_code=status.HTTP_201_CREATED,
    )
    def create_inbound_authorized_key(
        user_id: str,
        payload: InboundAuthorizedKeyCreate,
        current_principal: Principal = Depends(get_current_principal),
        session: Session = request_session,
    ) -> InboundAuthorizedKeyResponse:
        require_user_permission_scope(
            session,
            current_principal,
            AUTHORIZED_KEY_CREATE,
            user_id,
            default_managed_root=request_root(app, session),
        )
        try:
            key = ssh_key_management_service(session).create_inbound_authorized_key(
                user_id=user_id,
                public_key=payload.public_key,
                fingerprint=payload.fingerprint,
                label=payload.label,
                enabled=payload.enabled,
            )
        except SshKeyNotFoundError as exc:
            raise not_found_from_message(exc) from exc
        except SshKeyDuplicateError as exc:
            raise conflict(str(exc)) from exc
        except ValidationError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        AuditLogger(AuditEventStore(AuditEventRepository(session))).ssh_key_created(
            actor=current_principal.username,
            key_id=key.id,
            user_id=user_id,
            key_kind="inbound_authorized_key",
            fingerprint=key.fingerprint,
        )
        session.commit()
        return inbound_authorized_key_response(key)

    @app.get("/users/{user_id}/authorized-keys", response_model=list[InboundAuthorizedKeyResponse])
    def list_inbound_authorized_keys(
        user_id: str,
        current_principal: Principal = Depends(get_current_principal),
        session: Session = request_session,
    ) -> list[InboundAuthorizedKeyResponse]:
        require_user_permission_scope(
            session,
            current_principal,
            AUTHORIZED_KEY_READ,
            user_id,
            default_managed_root=request_root(app, session),
        )
        try:
            keys = ssh_key_management_service(session).list_inbound_authorized_keys(user_id=user_id)
        except SshKeyNotFoundError as exc:
            raise not_found_from_message(exc) from exc
        return [inbound_authorized_key_response(key) for key in keys]

    @app.get("/users/{user_id}/authorized-keys/{key_id}", response_model=InboundAuthorizedKeyResponse)
    def get_inbound_authorized_key(
        user_id: str,
        key_id: str,
        current_principal: Principal = Depends(get_current_principal),
        session: Session = request_session,
    ) -> InboundAuthorizedKeyResponse:
        require_user_permission_scope(
            session,
            current_principal,
            AUTHORIZED_KEY_READ,
            user_id,
            default_managed_root=request_root(app, session),
        )
        try:
            key = ssh_key_management_service(session).get_inbound_authorized_key(user_id=user_id, key_id=key_id)
        except SshKeyNotFoundError as exc:
            raise not_found_from_message(exc) from exc
        return inbound_authorized_key_response(key)

    @app.patch("/users/{user_id}/authorized-keys/{key_id}", response_model=InboundAuthorizedKeyResponse)
    def set_inbound_authorized_key_enabled(
        user_id: str,
        key_id: str,
        payload: SshKeyStatusUpdate,
        current_principal: Principal = Depends(get_current_principal),
        session: Session = request_session,
    ) -> InboundAuthorizedKeyResponse:
        require_user_permission_scope(
            session,
            current_principal,
            AUTHORIZED_KEY_UPDATE,
            user_id,
            default_managed_root=request_root(app, session),
        )
        try:
            key = ssh_key_management_service(session).set_inbound_authorized_key_enabled(
                user_id=user_id,
                key_id=key_id,
                enabled=payload.enabled,
            )
        except SshKeyNotFoundError as exc:
            raise not_found_from_message(exc) from exc
        AuditLogger(AuditEventStore(AuditEventRepository(session))).ssh_key_status_changed(
            actor=current_principal.username,
            key_id=key.id,
            user_id=user_id,
            key_kind="inbound_authorized_key",
            enabled=key.enabled,
        )
        session.commit()
        return inbound_authorized_key_response(key)

    @app.post(
        "/users/{user_id}/service-identity-keys",
        response_model=ServiceAccountIdentityKeyResponse,
        status_code=status.HTTP_201_CREATED,
    )
    def create_service_account_identity_key(
        user_id: str,
        payload: ServiceAccountIdentityKeyCreate,
        current_principal: Principal = Depends(get_current_principal),
        session: Session = request_session,
    ) -> ServiceAccountIdentityKeyResponse:
        require_user_permission_scope(
            session,
            current_principal,
            SERVICE_IDENTITY_KEY_CREATE,
            user_id,
            default_managed_root=request_root(app, session),
        )
        try:
            key = ssh_key_management_service(session).create_service_account_identity_key(
                user_id=user_id,
                public_key=payload.public_key,
                private_key_reference=payload.private_key_reference,
                fingerprint=payload.fingerprint,
                label=payload.label,
                algorithm=payload.algorithm,
                enabled=payload.enabled,
            )
        except SshKeyNotFoundError as exc:
            raise not_found_from_message(exc) from exc
        except SshKeyDuplicateError as exc:
            raise conflict(str(exc)) from exc
        except ValidationError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        AuditLogger(AuditEventStore(AuditEventRepository(session))).ssh_key_created(
            actor=current_principal.username,
            key_id=key.id,
            user_id=user_id,
            key_kind="service_account_identity_key",
            fingerprint=key.fingerprint,
        )
        session.commit()
        return service_account_identity_key_response(key)

    @app.get("/users/{user_id}/service-identity-keys", response_model=list[ServiceAccountIdentityKeyResponse])
    def list_service_account_identity_keys(
        user_id: str,
        current_principal: Principal = Depends(get_current_principal),
        session: Session = request_session,
    ) -> list[ServiceAccountIdentityKeyResponse]:
        require_user_permission_scope(
            session,
            current_principal,
            SERVICE_IDENTITY_KEY_READ,
            user_id,
            default_managed_root=request_root(app, session),
        )
        try:
            keys = ssh_key_management_service(session).list_service_account_identity_keys(user_id=user_id)
        except SshKeyNotFoundError as exc:
            raise not_found_from_message(exc) from exc
        return [service_account_identity_key_response(key) for key in keys]

    @app.get(
        "/users/{user_id}/service-identity-keys/{key_id}",
        response_model=ServiceAccountIdentityKeyResponse,
    )
    def get_service_account_identity_key(
        user_id: str,
        key_id: str,
        current_principal: Principal = Depends(get_current_principal),
        session: Session = request_session,
    ) -> ServiceAccountIdentityKeyResponse:
        require_user_permission_scope(
            session,
            current_principal,
            SERVICE_IDENTITY_KEY_READ,
            user_id,
            default_managed_root=request_root(app, session),
        )
        try:
            key = ssh_key_management_service(session).get_service_account_identity_key(user_id=user_id, key_id=key_id)
        except SshKeyNotFoundError as exc:
            raise not_found_from_message(exc) from exc
        return service_account_identity_key_response(key)

    @app.patch(
        "/users/{user_id}/service-identity-keys/{key_id}",
        response_model=ServiceAccountIdentityKeyResponse,
    )
    def set_service_account_identity_key_enabled(
        user_id: str,
        key_id: str,
        payload: SshKeyStatusUpdate,
        current_principal: Principal = Depends(get_current_principal),
        session: Session = request_session,
    ) -> ServiceAccountIdentityKeyResponse:
        require_user_permission_scope(
            session,
            current_principal,
            SERVICE_IDENTITY_KEY_UPDATE,
            user_id,
            default_managed_root=request_root(app, session),
        )
        try:
            key = ssh_key_management_service(session).set_service_account_identity_key_enabled(
                user_id=user_id,
                key_id=key_id,
                enabled=payload.enabled,
            )
        except SshKeyNotFoundError as exc:
            raise not_found_from_message(exc) from exc
        AuditLogger(AuditEventStore(AuditEventRepository(session))).ssh_key_status_changed(
            actor=current_principal.username,
            key_id=key.id,
            user_id=user_id,
            key_kind="service_account_identity_key",
            enabled=key.enabled,
        )
        session.commit()
        return service_account_identity_key_response(key)

    @app.post("/roles", response_model=RoleResponse, status_code=status.HTTP_201_CREATED)
    def create_role(
        payload: RoleCreateRequest,
        current_principal: Principal = Depends(get_current_principal),
        session: Session = request_session,
    ) -> RoleResponse:
        name = validate_or_422(lambda: validate_role_name(payload.name))
        linux_group = validate_or_422(lambda: validate_linux_group_name(payload.linux_group))
        if resolved_settings.managed_host and not linux_group.startswith("sftp_"):
            raise HTTPException(status_code=422, detail="Managed host groups must start with sftp_")
        require_permission_scope(session, current_principal, ACCESS_ROLE_CREATE, request_root(app, session))
        try:
            role = RoleRepository(session).create(
                name=name, linux_group=linux_group, description=payload.description,
            )
        except IntegrityError as exc:
            session.rollback()
            raise HTTPException(409, "Role name or Linux group already reserved") from exc
        session.commit()
        return role_response(role)

    @app.get("/roles", response_model=list[RoleResponse])
    def list_roles(
        current_principal: Principal = Depends(get_current_principal),
        session: Session = request_session,
    ) -> list[RoleResponse]:
        authorization = authorization_service(session)
        return [
            role_response(role)
            for role in RoleRepository(session).list()
            if can_access_all_scopes(
                authorization,
                current_principal,
                ACCESS_ROLE_READ,
                represented_access_role_scopes(role, default_managed_root=request_root(app, session)),
            )
        ]

    @app.get("/roles/{role_id}", response_model=RoleResponse)
    def get_role(
        role_id: str,
        current_principal: Principal = Depends(get_current_principal),
        session: Session = request_session,
    ) -> RoleResponse:
        role = RoleRepository(session).get(role_id)
        if role is None:
            raise not_found("role", role_id)
        require_permission_scopes(
            session,
            current_principal,
            ACCESS_ROLE_READ,
            represented_access_role_scopes(role, default_managed_root=request_root(app, session)),
        )
        return role_response(role)

    def reviewed_role(db: Session, actor: Principal, identifier: str, *, lock: bool = True) -> Role:
        repo = RoleRepository(db)
        role = repo.lock(identifier) if lock else repo.get(identifier)
        if not role:
            raise not_found("role", identifier)
        scopes = represented_access_role_scopes(role, default_managed_root=request_root(app, db))
        require_permission_scopes(db, actor, ACCESS_ROLE_READ, scopes)
        if lock:
            require_permission_scopes(db, actor, ACCESS_ROLE_UPDATE, scopes)
            if role.delete_job_id:
                raise HTTPException(409, "Review the existing retirement job")
        return role

    def confirm_role(db: Session, role: Role, payload: RoleConfirmation) -> None:
        if payload.confirm_name != role.name or payload.preview_token != role_lifecycle.preview(db, role)["preview_token"]:
            raise HTTPException(409, "Confirm the exact name and refresh the role preview")

    def record_role(db: Session, actor: Principal, role: Role, event: str, reason: str) -> None:
        AuditLogger(AuditEventStore(AuditEventRepository(db))).log(
            actor=actor.username, action=event, target_type="role", target_id=role.id, result="success",
            metadata={"name": role.name, "group": role.linux_group, "gid": role.managed_gid,
                      "reason": reason, "job_id": role.delete_job_id},
        )
        db.commit()

    @app.get("/roles/{role_id}/preview")
    def preview_role(role_id: str, current_principal: Principal = Depends(get_current_principal),
                           session: Session = request_session) -> dict[str, object]:
        require_permission_scope(session, current_principal, ACCESS_ROLE_READ, request_root(app, session))
        return role_lifecycle.preview(session, reviewed_role(session, current_principal, role_id, lock=False))

    @app.patch("/roles/{role_id}", response_model=RoleResponse)
    def edit_role(role_id: str, payload: RoleEdit, current_principal: Principal = Depends(get_current_principal),
                        session: Session = request_session) -> RoleResponse:
        require_permission_scope(session, current_principal, ACCESS_ROLE_UPDATE, request_root(app, session))
        role = reviewed_role(session, current_principal, role_id)
        role.description = payload.description or None
        record_role(session, current_principal, role, "role_updated", payload.reason)
        return role_response(role)

    @app.post("/roles/{role_id}/lifecycle", response_model=RoleResponse)
    def change_role(role_id: str, payload: RoleDecision,
                          current_principal: Principal = Depends(get_current_principal),
                          session: Session = request_session) -> RoleResponse:
        require_permission_scope(session, current_principal, ACCESS_ROLE_UPDATE, request_root(app, session))
        role = reviewed_role(session, current_principal, role_id)
        confirm_role(session, role, payload)
        restoring = payload.decision == "restore"
        if role.enabled == restoring or any(role_lifecycle.dependencies(session, role).values()):
            raise HTTPException(409, "Check the role state and remove all dependencies first")
        role.enabled = restoring
        record_role(session, current_principal, role, "role_restored" if restoring else "role_disabled", payload.reason)
        return role_response(role)

    @app.post("/roles/{role_id}/delete", response_model=JobResponse, status_code=202)
    def retire_role(role_id: str, payload: RoleConfirmation,
                          current_principal: Principal = Depends(get_current_principal),
                          session: Session = request_session) -> JobResponse:
        root = request_root(app, session)
        for perm in (ACCESS_ROLE_UPDATE, JOB_CREATE, INVENTORY_READ):
            require_permission_scope(session, current_principal, perm, root)
        role = reviewed_role(session, current_principal, role_id)
        confirm_role(session, role, payload)
        if role.enabled or any(role_lifecycle.dependencies(session, role).values()):
            raise HTTPException(409, "Disable the empty role before deleting it")
        if not role.linux_group.startswith("sftp_"):
            raise HTTPException(409, "Only reserved access groups support retirement")
        service = read_only_management_service(app, session)
        try:
            for group in service.get_inventory_groups():
                if group.name == role.linux_group and (group.gid != role.managed_gid or group.members):
                    raise HTTPException(409, "Group ownership unverified or members remain")
            for folder in FolderRepository(session).list():
                if any(entry.entry_type == "group" and entry.qualifier == role.linux_group
                       for entry in service.grant_inventory(folder)):
                    raise HTTPException(409, "Resolve remaining managed ACL entries before deletion")
        except ReadOnlyManagementError as exc:
            raise read_only_management_error(exc) from exc
        job, _ = persist_workflow_reconcile_job(
            session, managed_root=root, actor=current_principal.username,
            plan=ActionPlan(actions=(role_lifecycle.deletion(role, root),), dry_run=True),
            payload={"operation": "delete_role", "role_id": role.id, "reason": payload.reason},
        )
        role.delete_job_id = job.id
        record_role(session, current_principal, role, "role_delete_requested", payload.reason)
        return job_response(job)

    @app.post("/folders", response_model=FolderResponse, status_code=status.HTTP_201_CREATED)
    def create_folder(
        payload: FolderCreateRequest,
        current_principal: Principal = Depends(get_current_principal),
        session: Session = request_session,
    ) -> FolderResponse:
        path = validate_or_422(
            lambda: validate_managed_folder_path(payload.path, managed_root=request_root(app, session))
        )
        require_permission_scope(session, current_principal, FOLDER_CREATE, str(path))
        if not payload.model_fields_set.intersection({"owner", "group", "mode"}):
            owner, group, mode = FOLDER_IDENTITY, FOLDER_IDENTITY, FOLDER_MODE
        elif payload.owner is not None and payload.group is not None and payload.mode is not None:
            owner = validate_or_422(lambda: validate_linux_username(payload.owner))
            group = validate_or_422(lambda: validate_linux_group_name(payload.group))
            mode = validate_or_422(lambda: validate_file_mode(payload.mode))
        else:
            raise HTTPException(422, "Omit all legacy folder settings or supply the complete set")
        role = RoleRepository(session).get_by_group(group)
        if role:
            locked = RoleRepository(session).lock(role.id)
            if not locked or not locked.enabled:
                raise HTTPException(409, "Folder group is disabled")
        folders = FolderRepository(session)
        if not folders.ancestors_enabled(str(path)):
            raise HTTPException(409, "A parent folder is disabled or retired")
        try:
            folder = folders.create(path=path, owner=owner, group=group, mode=mode,
                                    description=payload.description, managed_root=request_root(app, session))
        except IntegrityError as exc:
            session.rollback()
            raise HTTPException(409, "Folder path is already registered or reserved") from exc
        session.commit()
        return folder_response(folder)

    @app.get("/folders", response_model=list[FolderResponse])
    def list_folders(
        current_principal: Principal = Depends(get_current_principal),
        session: Session = request_session,
    ) -> list[FolderResponse]:
        authorization = authorization_service(session)
        return [
            folder_response(folder)
            for folder in FolderRepository(session).list()
            if authorization.can(current_principal, FOLDER_READ, folder.path).allowed
        ]

    @app.get("/folders/{folder_id}", response_model=FolderResponse)
    def get_folder(
        folder_id: str,
        current_principal: Principal = Depends(get_current_principal),
        session: Session = request_session,
    ) -> FolderResponse:
        folder = FolderRepository(session).get(folder_id)
        if folder is None:
            raise not_found("folder", folder_id)
        require_permission_scope(session, current_principal, FOLDER_READ, folder.path)
        return folder_response(folder)

    def lifecycle_folder(db: Session, actor: Principal, identifier: str) -> Folder:
        folder = FolderRepository(db).lock(identifier)
        if not folder:
            raise not_found("folder", identifier)
        require_permission_scope(db, actor, FOLDER_READ, folder.path)
        validate_or_422(lambda: validate_managed_folder_path(folder.path, managed_root=request_root(app, db)))
        if folder.retirement_job_id:
            raise HTTPException(409, "Review the existing folder retirement job")
        return folder

    def confirm_folder(db: Session, folder: Folder, payload: FolderConfirmation) -> None:
        if (payload.confirm_path != folder.path
                or payload.preview_token != folder_lifecycle.preview(db, folder)["preview_token"]):
            raise HTTPException(409, "Confirm the exact path and refresh the folder preview")
        if any(folder_lifecycle.dependencies(db, folder).values()):
            raise HTTPException(409, "Resolve all folder dependencies before retirement")

    def record_folder(db: Session, actor: Principal, folder: Folder, event: str, reason: str) -> None:
        AuditLogger(AuditEventStore(AuditEventRepository(db))).log(
            actor=actor.username, action=event, target_type="folder", target_id=folder.id, result="success",
            metadata={"path": folder.path, "reason": reason.strip(), "job_id": folder.retirement_job_id},
        )
        db.commit()

    @app.get("/folders/{folder_id}/preview")
    def preview_folder(folder_id: str, current_principal: Principal = Depends(get_current_principal),
                             session: Session = request_session) -> dict[str, object]:
        folder = FolderRepository(session).get(folder_id)
        if not folder:
            raise not_found("folder", folder_id)
        require_permission_scope(session, current_principal, FOLDER_READ, folder.path)
        return folder_lifecycle.preview(session, folder)

    @app.patch("/folders/{folder_id}", response_model=FolderResponse)
    def edit_folder(folder_id: str, payload: FolderEdit,
                          current_principal: Principal = Depends(get_current_principal),
                          session: Session = request_session) -> FolderResponse:
        # Follow the same role-before-folder lock order as grant creation.
        if payload.group is not None:
            group = validate_or_422(lambda: validate_linux_group_name(payload.group))
            role = RoleRepository(session).get_by_group(group)
            if role:
                locked = RoleRepository(session).lock(role.id)
                if not locked or not locked.enabled:
                    raise HTTPException(409, "Folder group is disabled")
        folder = lifecycle_folder(session, current_principal, folder_id)
        require_permission_scope(session, current_principal, FOLDER_UPDATE, folder.path)
        fields = payload.model_fields_set - {"reason"}
        if not fields or any(getattr(payload, key) is None for key in fields - {"description"}):
            raise HTTPException(422, "Provide valid folder metadata")
        if payload.owner is not None:
            folder.owner = validate_or_422(lambda: validate_linux_username(payload.owner))
        if payload.group is not None:
            folder.group = group
        if payload.mode is not None:
            folder.mode = validate_or_422(lambda: validate_file_mode(payload.mode))
        if "description" in fields:
            folder.description = payload.description or None
        record_folder(session, current_principal, folder, "folder_updated", payload.reason)
        return folder_response(folder)

    @app.post("/folders/{folder_id}/lifecycle", response_model=FolderResponse)
    def change_folder(folder_id: str, payload: FolderDecision,
                            current_principal: Principal = Depends(get_current_principal),
                            session: Session = request_session) -> FolderResponse:
        folder = lifecycle_folder(session, current_principal, folder_id)
        require_permission_scope(session, current_principal, FOLDER_UPDATE, folder.path)
        confirm_folder(session, folder, payload)
        enabled = payload.decision == "restore"
        if folder.enabled == enabled:
            raise HTTPException(409, "Folder already in requested state")
        folder.enabled = enabled
        record_folder(session, current_principal, folder, "folder_restored" if enabled else "folder_disabled",
                      payload.reason)
        return folder_response(folder)

    @app.post("/folders/{folder_id}/delete", response_model=JobResponse, status_code=202)
    def retire_folder(folder_id: str, payload: FolderConfirmation,
                            current_principal: Principal = Depends(get_current_principal),
                            session: Session = request_session) -> JobResponse:
        folder = lifecycle_folder(session, current_principal, folder_id)
        for permission in (FOLDER_UPDATE, JOB_CREATE):
            require_permission_scope(session, current_principal, permission, folder.path)
        confirm_folder(session, folder, payload)
        if folder.enabled:
            raise HTTPException(409, "Disable the folder before deregistration")
        root = request_root(app, session)
        job, _ = persist_workflow_reconcile_job(
            session, managed_root=root, actor=current_principal.username,
            plan=ActionPlan(actions=(folder_lifecycle.retirement(folder, root),), dry_run=True),
            payload={"operation": "retire_folder", "folder_id": folder.id, "path": folder.path,
                     "reason": payload.reason.strip(), "preserve_data": True},
        )
        folder.retirement_job_id = job.id
        record_folder(session, current_principal, folder, "folder_retirement_requested", payload.reason)
        return job_response(job)

    @app.post(
        "/permission-grants",
        response_model=PermissionGrantResponse,
        status_code=status.HTTP_201_CREATED,
    )
    def create_permission_grant(
        payload: PermissionGrantCreateRequest,
        current_principal: Principal = Depends(get_current_principal),
        session: Session = request_session,
    ) -> PermissionGrantResponse:
        role = RoleRepository(session).get(payload.role_id)
        if role is None:
            raise not_found("role", payload.role_id)
        folder = FolderRepository(session).get(payload.folder_id)
        if folder is None:
            raise not_found("folder", payload.folder_id)
        repo = PermissionGrantRepository(session)
        pair = repo.lock_pair(role.id, folder.id)
        if not pair:
            raise HTTPException(409, "Role or folder changed")
        role, folder = pair
        require_permission_scope(session, current_principal, GRANT_CREATE, folder.path)
        if not folder.enabled or folder.retired:
            raise HTTPException(409, "Select an active folder")
        if not role.enabled or role.retired:
            raise HTTPException(409, "Select an active role")
        if payload.expires_at is not None:
            for right in (GRANT_DISABLE, JOB_CREATE, RECONCILE_PLAN_READ):
                require_permission_scope(session, current_principal, right, folder.path)
            if not (payload.schedule_reason or "").strip():
                raise HTTPException(422, "Temporary grants require an expiration reason")
        elif payload.schedule_reason is not None:
            raise HTTPException(422, "Provide an expiration time with the reason")
        permission = validate_or_422(lambda: validate_permission(payload.permission))
        if any(g.folder_id == folder.id and canonical_permission(g.permission.value) == permission.value for g in role.permission_grants):
            raise HTTPException(409, "Grant already exists, including disabled grants")
        grant = repo.create(
            role=role,
            folder=folder,
            permission=permission.value,
            recursive=payload.recursive,
        )
        if payload.expires_at is not None:
            try:
                schedule_grants(session, [grant], payload.expires_at.astimezone(UTC), current_principal.username,
                                (payload.schedule_reason or "").strip(), str(uuid4()))
            except GrantConflict as exc:
                raise HTTPException(409, str(exc)) from exc
        session.commit()
        return permission_grant_response(grant)

    @app.get("/permission-grants", response_model=list[PermissionGrantResponse])
    def list_permission_grants(
        current_principal: Principal = Depends(get_current_principal),
        session: Session = request_session,
    ) -> list[PermissionGrantResponse]:
        authorization = authorization_service(session)
        return [
            permission_grant_response(grant)
            for grant in PermissionGrantRepository(session).list()
            if authorization.can(current_principal, GRANT_READ, grant.folder.path).allowed
        ]

    @app.get("/permission-grants/{grant_id}", response_model=PermissionGrantResponse)
    def get_permission_grant(
        grant_id: str, current_principal: Principal = Depends(get_current_principal),
        session: Session = request_session,
    ) -> PermissionGrantResponse:
        grant = PermissionGrantRepository(session).get(grant_id)
        if grant is None:
            raise not_found("permission grant", grant_id)
        require_permission_scope(session, current_principal, GRANT_READ, grant.folder.path)
        return permission_grant_response(grant)

    def locked_grant(session: Session, grant_id: str) -> PermissionGrant:
        grant = PermissionGrantRepository(session).lock(grant_id)
        if grant is None:
            raise not_found("permission grant", grant_id)
        return grant

    def selected_grants(session: Session, selection: RevocationSelection) -> list[PermissionGrant]:
        grants = PermissionGrantRepository(session).lock_many(selection.grant_ids)
        if len(grants) != len(selection.grant_ids):
            raise HTTPException(404, "One or more grants were not found")
        return grants

    @app.post("/grant-revocations/preview", response_model=RevocationPreview)
    def preview_grant_revocations(
        payload: RevocationSelection, current_principal: Principal = Depends(get_current_principal),
        session: Session = request_session,
    ) -> RevocationPreview:
        grants = selected_grants(session, payload)
        for grant in grants:
            for permission in (GRANT_READ, GRANT_DISABLE, EFFECTIVE_ACCESS_READ, JOB_CREATE, RECONCILE_PLAN_READ):
                require_permission_scope(session, current_principal, permission, grant.folder.path)
        deadline = payload.expires_at.astimezone(UTC) if payload.expires_at else None
        try:
            review = review_batch(session, read_only_management_service(app, session), grants,
                                  current_principal.username, deadline)
        except GrantConflict as exc:
            raise HTTPException(409, str(exc)) from exc
        return RevocationPreview(preview_token=review.token, pairs=[
            RevocationPair(
                role=p.grants[0].role.name, path=p.grants[0].folder.path, grant_ids=[g.id for g in p.grants],
                before=p.impact.before, after=p.impact.after, preview_token=p.impact.token,
                members=[GrantMemberImpact.model_validate(m) for m in p.impact.members],
                actions=None if p.impact.plan is None else [planned_action_response(a) for a in p.impact.plan.actions],
            ) for p in review.pairs
        ])

    @app.post("/grant-revocations", response_model=RevocationResult)
    def confirm_grant_revocations(
        payload: RevocationConfirmation, current_principal: Principal = Depends(get_current_principal),
        session: Session = request_session,
    ) -> RevocationResult:
        grants = selected_grants(session, payload)
        for grant in grants:
            for permission in (GRANT_READ, GRANT_DISABLE, EFFECTIVE_ACCESS_READ, JOB_CREATE, RECONCILE_PLAN_READ):
                require_permission_scope(session, current_principal, permission, grant.folder.path)
        deadline = payload.expires_at.astimezone(UTC) if payload.expires_at else None
        actor = current_principal.username
        inventory = read_only_management_service(app, session)
        batch_id = str(uuid4())
        jobs: list[Job] = []
        try:
            review = review_batch(session, inventory, grants, actor, deadline)
            if review.token != payload.preview_token:
                raise GrantConflict("Selection, access or inventory changed. Preview again.")
            if deadline:
                schedule_grants(session, grants, deadline, actor, payload.reason, batch_id)
            else:
                jobs = disable_pairs(session, inventory, grants, actor=actor, reason=payload.reason,
                                     batch_id=batch_id, review=review)
        except GrantConflict as exc:
            raise HTTPException(409, str(exc)) from exc
        session.commit()
        return RevocationResult(batch_id=batch_id, expires_at=deadline, jobs=[job_response(j) for j in jobs])

    @app.post("/permission-grants/{grant_id}/cancel-expiry", response_model=PermissionGrantResponse)
    def cancel_grant_expiry(
        grant_id: str, payload: CancelExpiry, current_principal: Principal = Depends(get_current_principal),
        session: Session = request_session,
    ) -> PermissionGrantResponse:
        grant = locked_grant(session, grant_id)
        for permission in (GRANT_READ, GRANT_ENABLE):
            require_permission_scope(session, current_principal, permission, grant.folder.path)
        if grant.expiry_utc != payload.expires_at.astimezone(UTC):
            raise HTTPException(409, "Expiration changed. Refresh the grant list.")
        try:
            schedule_grants(session, [grant], None, current_principal.username, payload.reason, str(uuid4()))
        except GrantConflict as exc:
            raise HTTPException(409, str(exc)) from exc
        session.commit()
        return permission_grant_response(grant)

    @app.post("/permission-grants/{grant_id}/preview", response_model=GrantPreviewResponse)
    def preview_permission_grant(
        grant_id: str, payload: GrantPreviewRequest, current_principal: Principal = Depends(get_current_principal),
        session: Session = request_session,
    ) -> GrantPreviewResponse:
        grant = locked_grant(session, grant_id)
        for right in (GRANT_READ, EFFECTIVE_ACCESS_READ, RECONCILE_PLAN_READ):
            require_permission_scope(session, current_principal, right, grant.folder.path)
        try:
            impact = preview_grant(session, read_only_management_service(app, session), grant,
                                   payload.operation, payload.permission, current_principal.username)
        except GrantConflict as exc:
            raise HTTPException(409, str(exc)) from exc
        return GrantPreviewResponse(
            before=impact.before, after=impact.after, preview_token=impact.token,
            members=[GrantMemberImpact.model_validate(m) for m in impact.members],
            actions=None if impact.plan is None else [planned_action_response(a) for a in impact.plan.actions],
        )

    @app.get("/permission-grants/{grant_id}/enforcement", response_model=GrantEnforcementResponse)
    def grant_enforcement(
        grant_id: str, current_principal: Principal = Depends(get_current_principal),
        session: Session = request_session,
    ) -> GrantEnforcementResponse:
        grant = PermissionGrantRepository(session).get(grant_id)
        if grant is None:
            raise not_found("permission grant", grant_id)
        for right in (GRANT_READ, JOB_READ, RECONCILE_PLAN_READ):
            require_permission_scope(session, current_principal, right, grant.folder.path)
        from sftp_access_manager.core.grant_cutoff import outstanding
        job = outstanding(session, grant.role, grant.folder) or JobRepository(session).latest_grant_job(
            grant.role_id, grant.folder_id)
        actions: list[JobAction] = []
        if job:
            require_job_read(session, current_principal, job)
            actions = JobActionRepository(session).list_for_job(job.id)
        try:
            plan = read_only_management_service(app, session).grant_plan(grant.role, grant.folder)
        except ReadOnlyManagementError:
            plan = None
        states = {a.apply_status for a in actions}
        if job and job.payload.get("cutoff_policy") and job.status != "succeeded":
            state = "failed" if job.status == "failed" else "partial" if "applied" in states else "pending"
        elif plan is None:
            state = "unverified"
        elif not plan.actions:
            state = "enforced"
        elif "applied" in states and len(states) > 1:
            state = "partial"
        elif states & {"refused", "failed"} or (job and job.status == "failed"):
            state = "failed"
        elif states & {"approved", "applying", "pending"}:
            state = "pending"
        else:
            state = "drift"
        return GrantEnforcementResponse(
            status=state, job=job_response(job) if job else None,
            actions=[job_action_response(a) for a in actions],
            outstanding=None if plan is None else [planned_action_response(a) for a in plan.actions],
        )

    def grant_change(
        grant: PermissionGrant, payload: GrantConfirmation, principal: Principal, session: Session,
        operation: str,
    ) -> JobResponse:
        for permission in (GRANT_READ, EFFECTIVE_ACCESS_READ, JOB_CREATE, RECONCILE_PLAN_READ):
            require_permission_scope(session, principal, permission, grant.folder.path)
        level = None
        if isinstance(payload, GrantUpdateRequest):
            level = validate_or_422(lambda: validate_permission(payload.permission)).value
        try:
            inventory = read_only_management_service(app, session)
            impact = preview_grant(session, inventory, grant, operation, level, principal.username)
            if impact.token != payload.preview_token:
                raise GrantConflict("Access or inventory changed. Preview the change again.")
            job = change_grant(
                session, inventory, role=grant.role, folder=grant.folder, review=impact,
                grant=grant, actor=principal.username, reason=payload.reason, operation=operation, permission=level,
            )
        except GrantConflict as exc:
            raise HTTPException(409, str(exc)) from exc
        session.commit()
        return job_response(job)

    @app.patch("/permission-grants/{grant_id}", response_model=JobResponse)
    def update_permission_grant(
        grant_id: str, payload: GrantUpdateRequest,
        current_principal: Principal = Depends(get_current_principal), session: Session = request_session,
    ) -> JobResponse:
        grant = locked_grant(session, grant_id)
        require_permission_scope(session, current_principal, GRANT_UPDATE, grant.folder.path)
        return grant_change(grant, payload, current_principal, session, "update")

    @app.post("/permission-grants/{grant_id}/disable", response_model=JobResponse)
    def disable_permission_grant(
        grant_id: str, payload: GrantConfirmation,
        current_principal: Principal = Depends(get_current_principal), session: Session = request_session,
    ) -> JobResponse:
        grant = locked_grant(session, grant_id)
        require_permission_scope(session, current_principal, GRANT_DISABLE, grant.folder.path)
        return grant_change(grant, payload, current_principal, session, "disable")

    @app.post("/permission-grants/{grant_id}/enable", response_model=JobResponse)
    def enable_permission_grant(
        grant_id: str, payload: GrantConfirmation,
        current_principal: Principal = Depends(get_current_principal), session: Session = request_session,
    ) -> JobResponse:
        grant = locked_grant(session, grant_id)
        require_permission_scope(session, current_principal, GRANT_ENABLE, grant.folder.path)
        return grant_change(grant, payload, current_principal, session, "enable")

    @app.delete("/permission-grants/{grant_id}", response_model=JobResponse)
    def delete_permission_grant(
        grant_id: str, payload: GrantConfirmation,
        current_principal: Principal = Depends(get_current_principal), session: Session = request_session,
    ) -> JobResponse:
        grant = locked_grant(session, grant_id)
        require_permission_scope(session, current_principal, GRANT_DELETE, grant.folder.path)
        return grant_change(grant, payload, current_principal, session, "delete")

    @app.post("/roles/{role_id}/folders/{folder_id}/reconcile", response_model=JobResponse)
    def reconcile_grant_pair(
        role_id: str, folder_id: str, payload: GrantChangeRequest,
        current_principal: Principal = Depends(get_current_principal), session: Session = request_session,
    ) -> JobResponse:
        pair = PermissionGrantRepository(session).lock_pair(role_id, folder_id)
        if not pair or pair[0].retired or pair[1].retired:
            raise HTTPException(404, "Role or folder not found")
        if not pair[1].enabled:
            raise HTTPException(409, "Folder disabled")
        role, folder = pair
        for permission in (GRANT_READ, JOB_CREATE, RECONCILE_PLAN_READ):
            require_permission_scope(session, current_principal, permission, folder.path)
        try:
            job = change_grant(
                session, read_only_management_service(app, session), role=role, folder=folder,
                actor=current_principal.username, reason=payload.reason, operation="reconcile",
            )
        except GrantConflict as exc:
            raise HTTPException(409, str(exc)) from exc
        session.commit()
        return job_response(job)

    @app.post("/jobs/plan", response_model=JobResponse, status_code=status.HTTP_201_CREATED)
    def create_plan_job(
        payload: JobCreateRequest,
        current_principal: Principal = Depends(get_current_principal),
        session: Session = request_session,
    ) -> JobResponse:
        return create_and_execute_policy_job(
            session=session,
            job_type=JobType.PLAN_POLICY,
            payload=payload,
            default_managed_root=request_root(app, session),
            current_principal=current_principal,
        )

    @app.post("/jobs/preview-apply", response_model=JobResponse, status_code=status.HTTP_201_CREATED)
    def create_preview_apply_job(
        payload: JobCreateRequest,
        current_principal: Principal = Depends(get_current_principal),
        session: Session = request_session,
    ) -> JobResponse:
        return create_and_execute_policy_job(
            session=session,
            job_type=JobType.PREVIEW_APPLY_POLICY,
            payload=payload,
            default_managed_root=request_root(app, session),
            current_principal=current_principal,
        )

    @app.get("/jobs", response_model=list[JobResponse] | list[WorkflowSummary])
    def list_jobs(
        workflow: bool = False,
        current_principal: Principal = Depends(get_current_principal),
        session: Session = request_session,
    ) -> list[JobResponse] | list[WorkflowSummary]:
        jobs = JobRepository(session).list()
        summaries: list[WorkflowSummary] = []
        visible_jobs: list[JobResponse] = []
        for job in jobs:
            try:
                actions = require_job_read(session, current_principal, job)
            except HTTPException as exc:
                if exc.status_code == status.HTTP_403_FORBIDDEN:
                    continue
                raise
            if workflow:
                summaries.append(workflow_summary(job, actions, current_principal))
            else:
                visible_jobs.append(job_response(job))
        return summaries if workflow else visible_jobs

    @app.get("/jobs/{job_id}", response_model=JobResponse)
    def get_job(
        job_id: str,
        current_principal: Principal = Depends(get_current_principal),
        session: Session = request_session,
    ) -> JobResponse:
        job = JobRepository(session).get(job_id)
        if job is None:
            raise not_found("job", job_id)
        require_job_read(session, current_principal, job)
        return job_response(job)

    @app.post("/jobs/{job_id}/decision", response_model=JobResponse)
    def review_job(
        job_id: str, payload: JobDecision,
        current_principal: Principal = Depends(get_current_principal),
        session: Session = request_session,
    ) -> JobResponse:
        job = JobRepository(session).get(job_id)
        if job is None:
            raise not_found("job", job_id)
        if job.payload.get("workflow") == "finding_repair":
            raise HTTPException(409, "Review the complete repair from Findings")
        actions = lock_review(session, job)
        require_job_read(session, current_principal, job)
        for action in actions:
            require_job_action_approval(session, current_principal, action)
        try:
            decide(session, job, actions, actor=current_principal.username, **payload.model_dump())
        except DecisionConflict as exc:
            raise HTTPException(409, str(exc)) from exc
        session.commit()
        return job_response(job)

    @app.get("/jobs/{job_id}/actions", response_model=JobActionListResponse)
    def list_job_actions(
        job_id: str,
        current_principal: Principal = Depends(get_current_principal),
        session: Session = request_session,
    ) -> JobActionListResponse:
        if JobRepository(session).get(job_id) is None:
            raise not_found("job", job_id)
        actions = JobActionRepository(session).list_for_job(job_id)
        service = authorization_service(session)
        authorized_actions = [
            action
            for action in actions
            if can_access_all_scopes(service, current_principal, JOB_READ, job_action_authorization_scopes(session, action))
        ]
        return JobActionListResponse(actions=[job_action_response(action) for action in authorized_actions])

    @app.get("/jobs/{job_id}/actions/{action_id}", response_model=JobActionResponse)
    def get_job_action(
        job_id: str,
        action_id: str,
        current_principal: Principal = Depends(get_current_principal),
        session: Session = request_session,
    ) -> JobActionResponse:
        action = get_job_action_or_404(session, job_id=job_id, action_id=action_id)
        require_job_action_read(session, current_principal, action)
        return job_action_response(action)

    @app.post("/jobs/{job_id}/actions/{action_id}/approve", response_model=JobActionApprovalResponse)
    def approve_job_action(
        job_id: str,
        action_id: str,
        payload: JobActionApprovalRequest,
        current_principal: Principal = Depends(get_current_principal),
        session: Session = request_session,
    ) -> JobActionApprovalResponse:
        selected = get_job_action_or_404(session, job_id=job_id, action_id=action_id)
        require_job_action_approval(session, current_principal, selected)
        job = session.get(Job, job_id)
        if job and job.payload.get("cutoff_policy"):
            actions = lock_review(session, job)
            if (not payload.cutoff_digest or payload.cutoff_digest != job.result.get("submission", {}).get("plan")
                    or job.status != "pending" or selected not in actions):
                raise HTTPException(409, "Review the complete withdrawal and session impact")
            for item in actions:
                if item.id != action_id and not item.approved and item.apply_status == "pending":
                    require_job_action_approval(session, current_principal, item)
                    approve_job_action_metadata(session, job_id=job_id, action_id=item.id,
                                                approved_by=current_principal.username, reason=payload.reason)
        action = approve_job_action_metadata(
            session,
            job_id=job_id,
            action_id=action_id,
            approved_by=current_principal.username,
            reason=payload.reason,
        )
        session.commit()
        return JobActionApprovalResponse(action=job_action_response(action))

    @app.post("/jobs/{job_id}/actions/{action_id}/reapprove", response_model=JobActionApprovalResponse)
    def reapprove_job_action(
        job_id: str,
        action_id: str,
        payload: JobActionApprovalRequest,
        current_principal: Principal = Depends(get_current_principal),
        session: Session = request_session,
    ) -> JobActionApprovalResponse:
        record = get_job_action_or_404(session, job_id=job_id, action_id=action_id)
        require_job_action_approval(session, current_principal, record)
        job = session.get(Job, job_id)
        if job and job.payload.get("cutoff_policy") and record.apply_status == "pending":
            raise HTTPException(409, "Review the complete withdrawal first")
        require_permission_scopes(session, current_principal, JOB_REAPPROVE,
                                  job_action_authorization_scopes(session, record))
        action = approve_job_action_metadata(
            session,
            job_id=job_id,
            action_id=action_id,
            approved_by=current_principal.username,
            reason=payload.reason,
            reapprove=True,
        )
        session.commit()
        return JobActionApprovalResponse(action=job_action_response(action))

    @app.get("/effective-access/users/{user_id}", response_model=list[FolderAccessResponse])
    def get_user_effective_access(
        user_id: str,
        current_principal: Principal = Depends(get_current_principal),
        session: Session = request_session,
    ) -> list[FolderAccessResponse]:
        if UserRepository(session).get(user_id) is None:
            raise not_found("user", user_id)
        service = effective_access_service(session)
        authorization = authorization_service(session)
        return [
            folder_access_response(access)
            for access in service.folders_for_user(user_id)
            if authorization.can(current_principal, EFFECTIVE_ACCESS_READ, access.path).allowed
        ]

    @app.get("/effective-access/folders/{folder_id}", response_model=list[UserAccessResponse])
    def get_folder_effective_access(
        folder_id: str,
        current_principal: Principal = Depends(get_current_principal),
        session: Session = request_session,
    ) -> list[UserAccessResponse]:
        folder = FolderRepository(session).get(folder_id)
        if folder is None:
            raise not_found("folder", folder_id)
        require_permission_scope(session, current_principal, EFFECTIVE_ACCESS_READ, folder.path)
        service = effective_access_service(session)
        return [user_access_response(access) for access in service.users_for_folder(folder_id)]

    @app.get(
        "/effective-access/users/{user_id}/folders/{folder_id}",
        response_model=AccessExplanationResponse,
    )
    def explain_user_folder_effective_access(
        user_id: str,
        folder_id: str,
        current_principal: Principal = Depends(get_current_principal),
        session: Session = request_session,
    ) -> AccessExplanationResponse:
        folder = FolderRepository(session).get(folder_id)
        if folder is None:
            if UserRepository(session).get(user_id) is None:
                raise not_found("user", user_id)
            raise not_found("folder", folder_id)
        require_permission_scope(session, current_principal, EFFECTIVE_ACCESS_READ, folder.path)
        service = effective_access_service(session)
        explanation = service.explain_user_folder(user_id, folder_id)
        if explanation is None:
            raise not_found("user", user_id)
        return access_explanation_response(explanation)

    @app.post("/folders/{folder_id}/filesystem-access/{user_id}", response_model=FilesystemAssessmentResponse)
    def verify_filesystem_access(
        folder_id: str, user_id: str, current_principal: Principal = Depends(get_current_principal),
        session: Session = request_session,
    ) -> FilesystemAssessmentResponse:
        folder = FolderRepository(session).get(folder_id)
        if folder is None:
            raise not_found("folder", folder_id)
        for right in (FILESYSTEM_ACCESS_VERIFY, EFFECTIVE_ACCESS_READ):
            require_permission_scope(session, current_principal, right, folder.path)
        user = UserRepository(session).get(user_id)
        if user is None:
            raise not_found("user", user_id)
        result = read_only_management_service(app, session).verify_filesystem(
            session, user, folder, current_principal.username,
        )
        session.commit()
        return FilesystemAssessmentResponse.model_validate(result)

    @app.get("/folders/{folder_id}/filesystem-access", response_model=list[FilesystemAssessmentResponse])
    def folder_filesystem_checks(
        folder_id: str, current_principal: Principal = Depends(get_current_principal),
        session: Session = request_session,
    ) -> list[FilesystemAssessmentResponse]:
        folder = FolderRepository(session).get(folder_id)
        if folder is None:
            raise not_found("folder", folder_id)
        for right in (FILESYSTEM_ACCESS_VERIFY, EFFECTIVE_ACCESS_READ):
            require_permission_scope(session, current_principal, right, folder.path)
        events = AuditEventRepository(session).recent_filesystem_checks(folder_id)
        return [FilesystemAssessmentResponse.model_validate(e.metadata_json)
                for e in events if e.metadata_json.get("path") == folder.path]

    @app.get("/inventory/users", response_model=list[InventoryUserResponse])
    def inventory_users(
        current_principal: Principal = Depends(get_current_principal),
        session: Session = request_session,
    ) -> list[InventoryUserResponse]:
        require_permission_scope(session, current_principal, INVENTORY_READ, request_root(app, session))
        try:
            users = read_only_management_service(app, session).get_inventory_users()
        except ReadOnlyManagementError as exc:
            raise read_only_management_error(exc) from exc
        if "root_id" in session.info:
            names = {u.username for u in UserRepository(session).list()}
            return [inventory_user_response(user) for user in users if user.username in names]
        return [inventory_user_response(user) for user in users]

    @app.get("/inventory/groups", response_model=list[InventoryGroupResponse])
    def inventory_groups(
        current_principal: Principal = Depends(get_current_principal),
        session: Session = request_session,
    ) -> list[InventoryGroupResponse]:
        require_permission_scope(session, current_principal, INVENTORY_READ, request_root(app, session))
        try:
            groups = read_only_management_service(app, session).get_inventory_groups()
        except ReadOnlyManagementError as exc:
            raise read_only_management_error(exc) from exc
        if "root_id" in session.info:
            names = {u.username for u in UserRepository(session).list()}
            allowed = {r.linux_group for r in RoleRepository(session).list()}
            return [InventoryGroupResponse(name=g.name, gid=g.gid, members=[m for m in g.members if m in names])
                    for g in groups if g.name in allowed]
        return [inventory_group_response(group) for group in groups]

    @app.get("/inventory/filesystem", response_model=InventoryFilesystemResponse)
    def inventory_filesystem(
        path: str | None = None,
        current_principal: Principal = Depends(get_current_principal),
        session: Session = request_session,
    ) -> InventoryFilesystemResponse:
        require_permission_scope(session, current_principal, INVENTORY_READ, path or request_root(app, session))
        try:
            metadata = read_only_management_service(app, session).get_inventory_filesystem(path)
        except ReadOnlyManagementError as exc:
            raise read_only_management_error(exc) from exc
        return inventory_filesystem_response(metadata)

    @app.get("/inventory/acls", response_model=list[InventoryAclResponse])
    def inventory_acls(
        path: str | None = None,
        current_principal: Principal = Depends(get_current_principal),
        session: Session = request_session,
    ) -> list[InventoryAclResponse]:
        require_permission_scope(session, current_principal, INVENTORY_READ, path or request_root(app, session))
        try:
            entries = read_only_management_service(app, session).get_inventory_acls(path)
        except ReadOnlyManagementError as exc:
            raise read_only_management_error(exc) from exc
        return [inventory_acl_response(entry) for entry in entries]

    @app.get("/inventory/managed-sftp-roots", response_model=list[InventoryManagedSftpRootResponse])
    def inventory_managed_sftp_roots(
        current_principal: Principal = Depends(get_current_principal),
        session: Session = request_session,
    ) -> list[InventoryManagedSftpRootResponse]:
        require_permission_scope(session, current_principal, INVENTORY_READ, request_root(app, session))
        try:
            roots = read_only_management_service(app, session).get_inventory_managed_sftp_roots()
        except ReadOnlyManagementError as exc:
            raise read_only_management_error(exc) from exc
        return [inventory_managed_sftp_root_response(root) for root in roots]

    @app.get("/inventory/selinux", response_model=InventorySelinuxResponse)
    def inventory_selinux(
        path: str | None = None,
        current_principal: Principal = Depends(get_current_principal),
        session: Session = request_session,
    ) -> InventorySelinuxResponse:
        require_permission_scope(session, current_principal, INVENTORY_READ, path or request_root(app, session))
        try:
            selinux = read_only_management_service(app, session).get_inventory_selinux(path)
        except ReadOnlyManagementError as exc:
            raise read_only_management_error(exc) from exc
        return inventory_selinux_response(selinux)

    @app.get("/inventory/authorized-keys", response_model=InventoryAuthorizedKeysResponse)
    def inventory_authorized_keys(
        username: str,
        current_principal: Principal = Depends(get_current_principal),
        session: Session = request_session,
    ) -> InventoryAuthorizedKeysResponse:
        require_permission_scope(session, current_principal, INVENTORY_READ, request_root(app, session))
        if "root_id" in session.info and not UserRepository(session).get_by_username(username):
            raise not_found("target account", username)
        try:
            authorized_keys = read_only_management_service(app, session).get_inventory_authorized_keys(username)
        except ReadOnlyManagementError as exc:
            raise read_only_management_error(exc) from exc
        return inventory_authorized_keys_response(authorized_keys)

    @app.get("/resource-health")
    def current_health(current_principal: Principal = Depends(get_current_principal),
                       session: Session = request_session) -> HealthReport:
        for permission in (*OVERVIEW_PERMISSIONS, DRIFT_READ, INVENTORY_READ):
            require_permission_scope(session, current_principal, permission, request_root(app, session))
        from sftp_access_manager.core.findings import include_active
        return include_active(session, resource_health(session, read_only_management_service(app, session), False))

    @app.post("/resource-health/refresh")
    def refresh_health(current_principal: Principal = Depends(get_current_principal),
                       session: Session = request_session) -> HealthReport:
        for permission in (*OVERVIEW_PERMISSIONS, DRIFT_READ, INVENTORY_READ, FILESYSTEM_ACCESS_VERIFY):
            require_permission_scope(session, current_principal, permission, request_root(app, session))
        from sftp_access_manager.core.findings import ingest
        service = read_only_management_service(app, session)
        report = resource_health(session, service, True)
        ingest(session, report, current_principal, service)
        return report

    @app.get("/drift-report", response_model=DriftReportResponse)
    def get_drift_report(
        current_principal: Principal = Depends(get_current_principal),
        session: Session = request_session,
    ) -> DriftReportResponse:
        require_permission_scope(session, current_principal, DRIFT_READ, request_root(app, session))
        try:
            report = read_only_management_service(app, session).generate_drift_report()
        except ReadOnlyManagementError as exc:
            raise read_only_management_error(exc) from exc
        return drift_report_response(report)

    @app.get("/reconcile/plan", response_model=ReconcilePlanResponse)
    def get_reconcile_plan(
        current_principal: Principal = Depends(get_current_principal),
        session: Session = request_session,
    ) -> ReconcilePlanResponse:
        require_permission_scope(session, current_principal, RECONCILE_PLAN_READ, request_root(app, session))
        try:
            plan = read_only_management_service(app, session).generate_reconcile_plan()
        except ReadOnlyManagementError as exc:
            raise read_only_management_error(exc) from exc
        return reconcile_plan_response(plan)

    @app.get("/audit-events", response_model=list[AuditEventResponse] | AuditPageResponse)
    def list_audit_events(
        view: AuditView | None = None,
        actor: str = Query("", max_length=255), action: str = Query("", max_length=128),
        resource: str = Query("", max_length=255), outcome: str = Query("", max_length=64),
        trace: str = Query("", max_length=255), start: datetime | None = None, end: datetime | None = None,
        offset: int = Query(0, ge=0), limit: int = Query(25, ge=1, le=100),
        current_principal: Principal = Depends(get_current_principal),
        session: Session = request_session,
    ) -> list[AuditEventResponse] | AuditPageResponse:
        require_permission_scope(session, current_principal, AUDIT_READ, request_root(app, session))
        if view is not None or actor or action or resource or trace or start or end or outcome or offset or limit != 25:
            from sftp_access_manager.core.audit_links import references, trace_ids
            if not session.info.get("root_id"):
                raise HTTPException(403, "Select a registered root")
            if any(d and not d.tzinfo for d in (start, end)) or (start and end and start >= end):
                raise HTTPException(422, "Use a valid time range with explicit offsets")
            result = evidence_page(session, view or "All events", actor, action, resource, outcome,
                start.astimezone(UTC).replace(tzinfo=None) if start else None,
                end.astimezone(UTC).replace(tzinfo=None) if end else None, offset, limit,
                trace_ids(session, trace) if trace else None)
            refs = references(session, result.events)
            return AuditPageResponse(root=session.info["root_path"], counts=result.counts,
                actors=result.actors, event_types=result.actions,
                items=[audit_event_response(event, refs.get(event.id)) for event in result.events])
        store = AuditEventStore(AuditEventRepository(session))
        from sftp_access_manager.core.audit_links import references
        events = store.list_events()
        links = references(session, events) if session.info.get("root_id") else {}
        return [audit_event_response(event, links.get(event.id)) for event in events]

    return app


def create_and_execute_policy_job(
    *,
    session: Session,
    job_type: JobType,
    payload: JobCreateRequest,
    default_managed_root: str,
    current_principal: Principal,
) -> JobResponse:
    """Create and execute a dry-run policy job."""
    job_payload = build_job_payload(payload, default_managed_root=default_managed_root)
    managed_root = str(job_payload["managed_root"])
    require_permission_scope(session, current_principal, JOB_CREATE, managed_root)
    require_permission_scope(session, current_principal, RECONCILE_PLAN_READ, managed_root)
    if "root_id" in session.info and managed_root != default_managed_root:
        raise HTTPException(403, "Select the job root first")
    service = JobService(session, managed_root=managed_root)
    job = service.create_job(job_type, payload=job_payload, dry_run=True, actor=current_principal.username)
    execution = service.execute_job(job.id, actor="worker")
    return job_response(execution.job)


def build_job_payload(payload: JobCreateRequest, *, default_managed_root: str) -> dict[str, object]:
    """Build a JobService payload from an API request."""
    managed_root = payload.managed_root or default_managed_root
    job_payload: dict[str, object] = {"managed_root": managed_root}
    if payload.user_id is not None:
        job_payload["user_id"] = payload.user_id
    return job_payload


def effective_access_service(session: Session) -> EffectiveAccessService:
    """Build effective-access service dependencies."""
    return EffectiveAccessService(
        EffectiveAccessRepositories(
            users=UserRepository(session),
            roles=RoleRepository(session),
            folders=FolderRepository(session),
            permission_grants=PermissionGrantRepository(session),
        )
    )


def ssh_key_management_service(session: Session) -> SshKeyManagementService:
    """Build SSH key management service dependencies."""
    return SshKeyManagementService(
        SshKeyManagementRepositories(
            users=UserRepository(session),
            inbound_authorized_keys=InboundAuthorizedKeyRepository(session),
            service_account_identity_keys=ServiceAccountIdentityKeyRepository(session),
        )
    )


def read_only_management_service(app: FastAPI, session: Session) -> ReadOnlyManagementService:
    """Build approved read-only management services for API routes."""
    return ReadOnlyManagementService(
        ReadOnlyManagementRepositories(
            users=UserRepository(session),
            roles=RoleRepository(session),
            folders=FolderRepository(session),
            permission_grants=PermissionGrantRepository(session),
            inbound_authorized_keys=InboundAuthorizedKeyRepository(session),
            job_actions=JobActionRepository(session),
            audit_events=AuditEventRepository(session),
        ),
        settings=app.state.settings,
        inventory_executor=app.state.inventory_executor,
        managed_root=request_root(app, session),
        expected_selinux_context=app.state.expected_selinux_context,
    )


CANCELLABLE = {"withdrawn", "pending", "approved", "refused"}


def request_retirement(
    app: FastAPI, session: Session, principal: Principal, user_id: str,
    payload: DeprovisionRequest, stage: ActionKind,
) -> JobResponse:
    """Queue one stage only. The worker applies both account and database changes."""
    root = request_root(app, session)
    users = UserRepository(session)
    user = users.lock_by_username(payload.confirm_username)
    if user is None or user.id != user_id:
        raise HTTPException(409, "Confirm the exact managed username")
    scopes = (root, *represented_user_scopes(user, default_managed_root=root))
    permission = {
        ActionKind.DISABLE_USER: USER_DISABLE, ActionKind.DELETE_USER: USER_DELETE,
        ActionKind.SUSPEND_USER: USER_SUSPEND, ActionKind.ENABLE_USER: USER_ENABLE,
        ActionKind.SET_USER_EXPIRY: USER_EXPIRY,
    }[stage]
    for required in (permission, JOB_CREATE, INVENTORY_READ):
        require_permission_scopes(session, principal, required, scopes)
    actions = JobActionRepository(session)
    if actions.pending_lifecycle(user.username, STAGE_NAMES) or actions.lifecycle_action(user.username, stage.value):
        raise HTTPException(409, "This operation already has a job")
    disable = actions.lifecycle_action(user.username, ActionKind.DISABLE_USER.value)
    conflict = transition_conflict(user, stage, disable)
    if conflict:
        raise HTTPException(409, conflict)
    expires_on = user.expires_on
    if isinstance(payload, (ExpiryRequest, EnableRequest)) and "expires_on" in payload.model_fields_set:
        if isinstance(payload, EnableRequest) and payload.expires_on != user.expires_on:
            require_permission_scopes(session, principal, USER_EXPIRY, scopes)
        expires_on = payload.expires_on
    try:
        inventory = read_only_management_service(app, session).get_inventory_users()
    except ReadOnlyManagementError as exc:
        raise read_only_management_error(exc) from exc
    if not inventory:
        raise HTTPException(503, "Live account inventory is required for deprovisioning")
    matches = [entry for entry in inventory if entry.username == user.username]
    if len(matches) > 1 or (matches and matches[0].shell not in ("/sbin/nologin", "/usr/sbin/nologin")):
        raise HTTPException(409, "Expected a unique SFTP account with a nologin shell")
    uid = matches[0].uid if matches else None
    if stage is ActionKind.SET_USER_EXPIRY and uid is None:
        raise HTTPException(409, "Provision the Linux user before changing expiration")
    if stage is ActionKind.ENABLE_USER:
        restriction = disable or actions.lifecycle_action(user.username, ActionKind.SUSPEND_USER.value)
        if restriction and not matches_disable(restriction, user, uid, root):
            raise HTTPException(409, "The restricted Linux account identity has changed")
        if not restriction and uid is not None:
            raise HTTPException(409, "Verify disablement through a disable job before restoring Linux access")
    if stage is ActionKind.DELETE_USER and not matches_disable(disable, user, uid, root):
        raise HTTPException(409, "The disabled Linux account identity has changed")
    try:
        may_remove = stage is ActionKind.DISABLE_USER and all(
            authorization_service(session).can(principal, ACCESS_ROLE_REMOVE_MEMBER, scope).allowed
            for scope in scopes
        )
        plan = retirement_plan(user, stage, uid, root, payload.reason, expires_on, may_remove=may_remove)
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc
    job, _ = persist_workflow_reconcile_job(
        session, managed_root=root, plan=plan, actor=principal.username,
        payload={"user_id": user.id, "username": user.username, "operation": stage.value,
                 "reason": payload.reason, "managed_root": root},
    )
    session.commit()
    return job_response(job)


def scoped_reconcile_plan(session: Session, principal: Principal, plans: list[ActionPlan]) -> ActionPlan:
    """A revoked path may no longer be covered by the user's current grants."""
    seen: set[str] = set()
    actions: list[PlannedAction] = []
    for plan in plans:
        for action in plan.actions:
            if action.kind in REMOVALS:
                key = planned_action_hash(action)
                if key in seen:
                    continue
                for permission in (RECONCILE_PLAN_READ, JOB_CREATE):
                    require_permission_scope(session, principal, permission, action.parameters["path"])
                seen.add(key)
            actions.append(action)
    return ActionPlan(actions=tuple(actions), dry_run=True)


def get_job_action_or_404(session: Session, *, job_id: str, action_id: str) -> JobAction:
    """Return one job action belonging to a job or raise 404."""
    if JobRepository(session).get(job_id) is None:
        raise not_found("job", job_id)
    action = JobActionRepository(session).get(action_id)
    if action is None or action.job_id != job_id:
        raise not_found("job action", action_id)
    return action


def authorization_service(session: Session) -> AuthorizationService:
    """Build the centralized administrative authorization service."""
    return AuthorizationService(AdministrativeRoleAssignmentRepository(session))


def require_permission_scope(session: Session, principal: Principal, permission: str, scope: str) -> None:
    """Require one administrative permission for an explicit path scope."""
    try:
        authorization_service(session).require(principal, permission, scope)
    except AuthorizationDenied as exc:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(exc)) from exc


def represented_access_role_scopes(role: Role, *, default_managed_root: str) -> tuple[str, ...]:
    """Return explicit folder scopes represented by an access role."""
    scopes = {grant.folder.path for grant in role.permission_grants}
    return tuple(sorted(scopes)) or (default_managed_root,)


def represented_user_scopes(user: User, *, default_managed_root: str) -> tuple[str, ...]:
    """Return explicit folder scopes represented by a managed user's access roles."""
    scopes = {
        grant.folder.path
        for role in user.roles
        for grant in role.permission_grants if grant.access_enabled
    }
    if user.sftp_root_folder is not None:
        scopes.add(user.sftp_root_folder.path)
    return tuple(sorted(scopes)) or (default_managed_root,)


def require_reconciliation_ownership(session: Session, actor: Principal, ids: list[str], workflow: str) -> None:
    from sftp_access_manager.identity.reconciliation import require_accounts
    if "root_id" in session.info:
        session.info["reconciliation_audit"] = (session.info["root_id"], actor.username, actor.id, workflow, len(ids))
    require_accounts(session, actor, ids)


def require_mutable_user(session: Session, user: User) -> None:
    locked = UserRepository(session).lock_by_username(user.username)
    if locked is None or JobActionRepository(session).lifecycle_action(user.username, ActionKind.DISABLE_USER.value):
        raise HTTPException(409, "Account retirement has started")


def require_user_permission_scope(
    session: Session,
    principal: Principal,
    permission: str,
    user_id: str,
    *,
    default_managed_root: str,
) -> None:
    """Require one permission for every represented scope of a managed user."""
    user = UserRepository(session).get(user_id)
    if user is None:
        raise not_found("user", user_id)
    require_permission_scopes(
        session,
        principal,
        permission,
        represented_user_scopes(user, default_managed_root=default_managed_root),
    )
    if permission in (AUTHORIZED_KEY_CREATE, AUTHORIZED_KEY_UPDATE, SERVICE_IDENTITY_KEY_CREATE, SERVICE_IDENTITY_KEY_UPDATE):
        require_mutable_user(session, user)


def require_permission_scopes(
    session: Session,
    principal: Principal,
    permission: str,
    scopes: tuple[str, ...],
) -> None:
    """Require one administrative permission for every represented scope."""
    for scope in scopes:
        require_permission_scope(session, principal, permission, scope)


def can_access_all_scopes(
    authorization: AuthorizationService,
    principal: Principal,
    permission: str,
    scopes: tuple[str, ...],
) -> bool:
    """Return whether one principal can access every represented scope."""
    return all(authorization.can(principal, permission, scope).allowed for scope in scopes)


def require_job_action_read(session: Session, principal: Principal, action: JobAction) -> None:
    """Require job.read for a persisted job action review scope."""
    require_permission_scopes(session, principal, JOB_READ, job_action_authorization_scopes(session, action))


def require_job_read(session: Session, principal: Principal, job: Job) -> list[JobAction]:
    """Require job.read for every persisted action scope represented by a job."""
    actions = JobActionRepository(session).list_for_job(job.id)
    if job.payload.get("workflow") == "grant_lifecycle":
        # A grant job is confined to its persisted folder. Check every action as well.
        path = job.payload.get("path")
        require_permission_scope(session, principal, JOB_READ, path if isinstance(path, str) else "")
        for action in actions:
            require_job_action_read(session, principal, action)
        return actions
    if actions:
        require_permission_scopes(session, principal, JOB_READ, job_authorization_scopes(actions, session=session))
        return actions

    managed_root = job.payload.get("managed_root")
    scope = managed_root if isinstance(managed_root, str) else ""
    require_permission_scope(session, principal, JOB_READ, scope)
    return actions


def require_job_action_approval(session: Session, principal: Principal, action: JobAction) -> None:
    """Require job.approve for a persisted job action review scope."""
    require_permission_scopes(session, principal, JOB_APPROVE, job_action_authorization_scopes(session, action))


def job_action_authorization_scopes(session: Session, action: JobAction) -> tuple[str, ...]:
    """Return scope paths that authorize a persisted job action.

    Some non-path actions, such as Linux group creation, intentionally do not
    carry their own filesystem scope. When those actions are part of a job that
    also has scoped actions, review authorization is inherited from the job's
    represented action scopes. A membership-only user reconciliation requires
    a matching tenant binding and root-wide permission. Other unscoped jobs fail closed.
    """
    membership_scopes = membership_review_scopes(action)
    if membership_scopes is not None:
        return membership_scopes
    direct_scope = action.resource_scope or action.managed_root
    if direct_scope:
        return (direct_scope,)
    return job_authorization_scopes(JobActionRepository(session).list_for_job(action.job_id), session=session)


def membership_review_scopes(action: JobAction) -> tuple[str, ...] | None:
    if action.action_kind not in (ActionKind.REMOVE_USER_FROM_GROUP.value, ActionKind.ADD_USER_TO_GROUP.value):
        return None
    params = action.action.get("parameters")
    if not isinstance(params, dict) or "review_scopes" not in params:
        return None
    scopes = params["review_scopes"]
    if not isinstance(scopes, list) or not scopes or not all(isinstance(s, str) and s for s in scopes):
        return ("",)
    return tuple(scopes)


def job_authorization_scopes(actions: list[JobAction], *, session: Session) -> tuple[str, ...]:
    """Return unique non-empty review scopes represented by job actions."""
    scopes: set[str] = set()
    for action in actions:
        review_scopes = membership_review_scopes(action)
        if review_scopes is not None:
            scopes.update(review_scopes)
        else:
            scopes.update(scope for scope in (action.resource_scope, action.managed_root) if scope)
    # Membership-only plans lack a sibling path. Require full root permission
    # and a persisted single-user workflow matching the current tenant.
    root = session.info.get("root_path")
    if not scopes and actions and isinstance(root, str) and root:
        job = JobRepository(session).get(actions[0].job_id)
        if (job and job.root_id and job.root_id == session.info.get("root_id")
                and job.kind == "reconcile" and not job.dry_run
                and job.payload.get("workflow") == "user_reconcile"
                and job.payload.get("managed_root") == root and job.payload.get("username")
                and all(a.job_id == job.id and a.canonical_action_kind == ActionKind.ADD_GROUP_MEMBERSHIP.value
                        and isinstance(params := a.action.get("parameters"), dict)
                        and params.get("username") == job.payload["username"]
                        and isinstance(params.get("group"), str) and params["group"].startswith("sftp_")
                        for a in actions)):
            return (root,)
    return tuple(sorted(scopes)) or ("",)


def approve_job_action_metadata(
    session: Session,
    *,
    job_id: str,
    action_id: str,
    approved_by: str,
    reason: str,
    reapprove: bool = False,
    reviewed_repair: bool = False,
) -> JobAction:
    """Record approval metadata without executing any Linux action."""
    if not approved_by.strip():
        raise HTTPException(status_code=422, detail="approver identity is required")
    if not reason.strip():
        raise HTTPException(status_code=422, detail="approval reason is required")
    action = get_job_action_or_404(session, job_id=job_id, action_id=action_id)
    session.refresh(action, with_for_update=True)
    job = session.get(Job, job_id)
    if job and job.payload.get("workflow") == "finding_repair" and not reviewed_repair:
        raise HTTPException(409, "Review the complete repair from Findings")
    if not reapprove and (action.approved or action.execution_attempts
                          or action.apply_status in ("failed", "refused", "withdrawn")):
        raise HTTPException(409, "Review the outcome and explicitly reapprove before retrying")
    if action.lifecycle_closed or action.apply_status in ("applying", "applied", "cancelled"):
        raise HTTPException(409, "Cannot repeat a closed or executing action")
    if session.info.get("root_id"):
        from sftp_access_manager.core.review_authority import ReviewDenied, attest
        reviewer = session.info.get("review_actor")
        if not job or not reviewer or reviewer.username != approved_by:
            raise HTTPException(403, "Authenticated reviewer required")
        try:
            attest(session, job, [action], reviewer, reapprove)
        except ReviewDenied as exc:
            raise HTTPException(409, str(exc)) from exc
    repository = JobActionRepository(session)
    service = ApplyService(
        executor=object(),  # Approval metadata does not execute commands.
        managed_roots=(),
        real_execution_enabled=False,
        audit=AuditLogger(AuditEventStore(AuditEventRepository(session))),
    )
    service.approve_persistent_action(
        action,
        repository=repository,
        approved_by=approved_by.strip(),
        approval_reason=reason.strip(),
    )
    return action


def read_only_management_error(error: ReadOnlyManagementError) -> HTTPException:
    """Convert read-only management errors into API errors."""
    return HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail=str(error))


def validate_or_422[T](callback: ValidatorCallback[T]) -> T:
    """Convert domain validation errors into HTTP 422 responses."""
    try:
        return callback()
    except ValidationError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


def not_found(resource: str, resource_id: str) -> HTTPException:
    """Return a standard not-found exception."""
    return HTTPException(
        status_code=status.HTTP_404_NOT_FOUND,
        detail=f"{resource} not found: {resource_id}",
    )


def not_found_from_message(error: Exception) -> HTTPException:
    """Return a not-found exception from a domain error message."""
    return HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(error))


def conflict(message: str) -> HTTPException:
    """Return a conflict exception."""
    return HTTPException(status_code=status.HTTP_409_CONFLICT, detail=message)


def assigned_role(session: Session, user_id: str, role_id: str, *, lock: bool = False) -> tuple[User, Role]:
    user = UserRepository(session).get(user_id)
    if user is None:
        raise not_found("user", user_id)
    if lock:
        require_mutable_user(session, user)
    role = next((candidate for candidate in user.roles if candidate.id == role_id), None)
    if role is None:
        raise HTTPException(404, "Role assignment not found")
    return user, role


def removal_requirements(user: User, role: Role, root: str) -> tuple[tuple[str, tuple[str, ...]], ...]:
    user_scopes = represented_user_scopes(user, default_managed_root=root)
    role_scopes = represented_access_role_scopes(role, default_managed_root=root)
    return (
        (PRINCIPAL_READ, user_scopes), (EFFECTIVE_ACCESS_READ, user_scopes),
        (ACCESS_ROLE_READ, role_scopes), (ACCESS_ROLE_REMOVE_MEMBER, role_scopes),
    )


def removal_preview(session: Session, user: User, role: Role) -> RoleRemovalPreview:
    service = effective_access_service(session)
    remaining = {item.folder_id: item for item in service.folders_for_user(user.id, exclude_role_id=role.id)}
    changes: list[FolderAccessChange] = []
    for item in service.folders_for_user(user.id):
        if role.name not in item.roles:
            continue
        after = remaining.get(item.folder_id)
        changes.append(FolderAccessChange(
            path=item.path, before=item.permission, after=after.permission if after else None,
            remaining_roles=after.roles if after else (),
        ))
    snapshot = [user.id, user.username, role.id, role.name, role.linux_group,
                sorted(grant.folder.path for grant in role.permission_grants if grant.access_enabled),
                [change.model_dump() for change in changes]]
    token = hashlib.sha256(json.dumps(snapshot, sort_keys=True).encode()).hexdigest()
    return RoleRemovalPreview(changes=changes, preview_token=token)


def user_response(
    user: User, authorization: AuthorizationService | None = None,
    principal: Principal | None = None, root: str = "",
) -> UserResponse:
    """Expose only role memberships visible to the requesting principal."""
    response = UserResponse(
        id=user.id, username=user.username, enabled=user.access_enabled,
        description=user.description, owner=user.owner, contact_email=user.contact_email,
        expires_on=user.expires_on, expired=user.expired, suspended=user.suspended,
        sftp_root_folder_id=user.sftp_root_folder_id, sftp_root_path=user.sftp_root_path,
    )
    if authorization is None or principal is None:
        return response
    for role in sorted(user.roles, key=lambda item: item.name):
        scopes = represented_access_role_scopes(role, default_managed_root=root)
        if not can_access_all_scopes(authorization, principal, ACCESS_ROLE_READ, scopes):
            continue
        requirements = (*removal_requirements(user, role, root), (JOB_CREATE, scopes))
        response.roles.append(AssignedRoleResponse(
            id=role.id, name=role.name, linux_group=role.linux_group,
            can_remove=all(can_access_all_scopes(authorization, principal, perm, paths)
                           for perm, paths in requirements),
        ))
    return response


def role_response(role: Role) -> RoleResponse:
    """Convert a role ORM row into an API response."""
    return RoleResponse.model_validate(role).model_copy(update={"member_count": len(role.users)})


def folder_response(folder: Folder) -> FolderResponse:
    """Convert a folder ORM row into an API response."""
    return FolderResponse.model_validate(folder)


def permission_grant_response(grant: PermissionGrant) -> PermissionGrantResponse:
    """Convert a permission grant ORM row into an API response."""
    return PermissionGrantResponse(
        id=grant.id,
        role_id=grant.role_id,
        folder_id=grant.folder_id,
        permission=grant.permission.value,
        recursive=grant.recursive,
        enabled=grant.enabled, disabled_at=grant.disabled_at,
        disabled_by=grant.disabled_by, disable_reason=grant.disable_reason,
        expires_at=grant.expiry_utc, scheduled_by=grant.scheduled_by,
        schedule_reason=grant.schedule_reason, access_enabled=grant.access_enabled,
    )


def inbound_authorized_key_response(key: InboundAuthorizedKey) -> InboundAuthorizedKeyResponse:
    """Convert an inbound authorized key row into an API response."""
    return InboundAuthorizedKeyResponse.model_validate(key)


def service_account_identity_key_response(key: ServiceAccountIdentityKey) -> ServiceAccountIdentityKeyResponse:
    """Convert a service account identity key row into an API response."""
    return ServiceAccountIdentityKeyResponse.model_validate(key)


def workflow_summary(job: Job, actions: list[JobAction], actor: Principal) -> WorkflowSummary:
    """Only call after authorizing the full job and its persisted scopes."""
    payload = job.payload
    submission = job.result.get("submission")
    workflow = str(payload.get("workflow") or payload.get("operation") or job.kind)
    whole = (workflow == "access_request" and bool(payload.get("approval_digest"))
             and job.status == "pending" and not job.dry_run and not job.result.get("request_decision")
             and bool(actions) and all(a.approval_required and not a.approved and not a.lifecycle_closed
                                       and a.apply_status == "pending" and not a.execution_attempts for a in actions))
    subject = payload.get("username") or payload.get("path")
    return WorkflowSummary(
        id=job.id, kind=job.kind, status=job.status, created_at=job.created_at, updated_at=job.updated_at,
        dry_run=job.dry_run, workflow=workflow, subject=subject if isinstance(subject, str) else None,
        finding_id=str(payload["finding_id"]) if workflow == "finding_repair" and payload.get("finding_id") else None,
        request_id=str(payload["access_request_id"]) if payload.get("access_request_id") else None,
        mine=isinstance(submission, dict) and submission.get("principal_id") == actor.id,
        automatic_removal=bool(payload.get("personal_removal")), whole_request=whole,
        actions=[WorkflowAction(id=a.id, kind=a.canonical_action_kind or a.action_kind,
                    scope=a.resource_scope or a.managed_root, status=a.apply_status, approved=a.approved,
                    required=a.approval_required, closed=a.lifecycle_closed, attempts=a.execution_attempts)
                 for a in actions])


def job_response(job: Job) -> JobResponse:
    """Convert a job ORM row into an API response."""
    return JobResponse(
        id=job.id,
        kind=job.kind,
        status=job.status,
        dry_run=job.dry_run,
        payload=job.payload,
        result=job.result,
        logs=job.logs,
        error=job.error,
        created_at=job.created_at,
        updated_at=job.updated_at,
    )


def job_action_response(action: JobAction) -> JobActionResponse:
    """Convert a persistent job action into an API response."""
    planned_action = deserialize_planned_action(action.action)
    return JobActionResponse(
        id=action.id,
        job_id=action.job_id,
        action_index=action.action_index,
        action_kind=action.action_kind,
        canonical_action_kind=action.canonical_action_kind,
        description=planned_action.description,
        parameters=redact_sensitive_values(planned_action.parameters),
        planned_action_hash=action.planned_action_hash,
        resource_type=action.resource_type,
        resource_scope=action.resource_scope,
        resource_id=action.resource_id,
        managed_root=action.managed_root,
        approval_required=action.approval_required,
        approved=action.approved,
        approved_by=action.approved_by,
        approved_at=action.approved_at,
        approval_reason=action.approval_reason,
        apply_status=action.apply_status,
        applied_by=action.applied_by,
        applied_at=action.applied_at,
        apply_error=action.apply_error,
        execution_attempts=action.execution_attempts,
        created_at=action.created_at,
        updated_at=action.updated_at,
    )


def redact_sensitive_values(value: Any) -> Any:
    """Return response-safe data with secret-like fields redacted."""
    if isinstance(value, dict):
        redacted: dict[str, Any] = {}
        for key, item in value.items():
            if str(key).lower() in SENSITIVE_ACTION_PARAMETER_NAMES:
                redacted[str(key)] = "<redacted>"
            else:
                redacted[str(key)] = redact_sensitive_values(item)
        return redacted
    if isinstance(value, list):
        return [redact_sensitive_values(item) for item in value]
    if isinstance(value, str) and is_sensitive_string(value):
        return "<redacted>"
    return value


def is_sensitive_string(value: str) -> bool:
    """Return whether a string looks like secret material rather than metadata."""
    lowered = value.lower()
    contains_private_key_header = "-----begin " in lowered and " private key-----" in lowered
    return contains_private_key_header or lowered.startswith(("secret://", "vault://"))


def audit_event_response(event: AuditEvent, links: dict[str, str] | None = None) -> AuditEventResponse:
    """Convert an audit event ORM row into an API response."""
    return AuditEventResponse(
        id=event.id,
        actor=event.actor,
        action=event.action,
        target_type=event.target_type,
        target_id=event.target_id,
        result=event.result,
        message=event.message,
        metadata={**event.metadata_json, "references": links} if links else event.metadata_json,
        details=event.details,
        timestamp=event.timestamp.replace(tzinfo=UTC),
    )


def folder_access_response(access: FolderAccess) -> FolderAccessResponse:
    """Convert folder access into an API response."""
    return FolderAccessResponse(
        folder_id=access.folder_id,
        path=access.path,
        permission=access.permission,
        roles=list(access.roles),
        explanations=list(access.explanations),
    )


def user_access_response(access: UserAccess) -> UserAccessResponse:
    """Convert user access into an API response."""
    return UserAccessResponse(
        user_id=access.user_id,
        username=access.username,
        permission=access.permission,
        roles=list(access.roles),
        explanations=list(access.explanations),
    )


def access_explanation_response(explanation: AccessExplanation) -> AccessExplanationResponse:
    """Convert an access explanation into an API response."""
    return AccessExplanationResponse(
        user_id=explanation.user_id,
        username=explanation.username,
        folder_id=explanation.folder_id,
        path=explanation.path,
        has_access=explanation.has_access,
        permission=explanation.permission,
        roles=list(explanation.roles),
        explanations=list(explanation.explanations),
        message=explanation.message,
    )


def inventory_user_response(user: Any) -> InventoryUserResponse:
    """Convert Linux user inventory into API response."""
    return InventoryUserResponse(
        username=user.username,
        uid=user.uid,
        gid=user.gid,
        gecos=user.gecos,
        home=user.home,
        shell=user.shell,
    )


def inventory_group_response(group: Any) -> InventoryGroupResponse:
    """Convert Linux group inventory into API response."""
    return InventoryGroupResponse(name=group.name, gid=group.gid, members=list(group.members))


def sftp_account_readiness_response(readiness: SftpAccountReadiness) -> SftpAccountReadinessResponse:
    """Convert structured account readiness into an API response."""
    return SftpAccountReadinessResponse(
        user_id=readiness.user_id,
        username=readiness.username,
        overall_status=readiness.overall_status.value,
        checks=[
            SftpAccountReadinessCheckResponse(
                name=item.name,
                status=item.status.value,
                severity=item.severity.value,
                details=item.details,
                issue_type=None if item.issue_type is None else item.issue_type.value,
                remediation_hint=None
                if item.remediation_hint is None
                else RemediationHintResponse(
                    issue_type=item.remediation_hint.issue_type.value,
                    title=item.remediation_hint.title,
                    description=item.remediation_hint.description,
                    recommended_action=item.remediation_hint.recommended_action,
                ),
            )
            for item in readiness.checks
        ],
    )


def sftp_fleet_readiness_response(readiness: SftpFleetReadiness) -> SftpFleetReadinessResponse:
    """Convert fleet readiness summaries into an API response."""
    return SftpFleetReadinessResponse(
        summary=SftpFleetReadinessCountsResponse(
            healthy=readiness.summary.healthy,
            warning=readiness.summary.warning,
            failed=readiness.summary.failed,
            unknown=readiness.summary.unknown,
            issue_counts={
                issue_type.value: count
                for issue_type, count in readiness.summary.issue_counts.items()
            },
        ),
        users=[
            SftpAccountReadinessSummaryResponse(
                user_id=item.user_id,
                username=item.username,
                overall_status=item.overall_status.value,
                blocking_issue_count=item.blocking_issue_count,
                warning_count=item.warning_count,
                pending_action_count=item.pending_action_count,
                pending_approval_count=item.pending_approval_count,
                managed_root=item.managed_root,
            )
            for item in readiness.users
        ],
    )


def admin_next_steps_response(next_steps: AdminNextSteps) -> AdminNextStepsResponse:
    """Convert read-only administrative next steps into an API response."""
    return AdminNextStepsResponse(
        user_id=next_steps.user_id,
        username=next_steps.username,
        next_steps=[
            AdminNextStepResponse(
                step_type=item.step_type.value,
                issue_type=item.issue_type.value,
                title=item.title,
                description=item.description,
                recommended_action=item.recommended_action,
                related_user_id=item.related_user_id,
                related_username=item.related_username,
                related_scope=item.related_scope,
                severity=item.severity.value,
                status=item.status.value,
                suggested_route=item.suggested_route,
                action_descriptor=AdminActionDescriptorResponse(
                    action_type=item.action_descriptor.action_type.value,
                    label=item.action_descriptor.label,
                    method=item.action_descriptor.method,
                    route=item.action_descriptor.route,
                    query_params=item.action_descriptor.query_params,
                    body_template=item.action_descriptor.body_template,
                    creates_state=item.action_descriptor.creates_state,
                    executes_linux=item.action_descriptor.executes_linux,
                    requires_confirmation=item.action_descriptor.requires_confirmation,
                    required_permission=item.action_descriptor.required_permission,
                ),
                creates_state=item.creates_state,
                executes_linux=item.executes_linux,
            )
            for item in next_steps.next_steps
        ],
    )


def user_workflow_events_response(timeline: UserWorkflowTimeline) -> UserWorkflowEventsResponse:
    """Convert a user workflow timeline into an API response."""
    return UserWorkflowEventsResponse(
        user_id=timeline.user_id,
        username=timeline.username,
        event_count=timeline.event_count,
        latest_event=timeline.latest_event,
        events=[workflow_event_response(item) for item in timeline.events],
    )


def workflow_event_response(event: WorkflowEvent) -> WorkflowEventResponse:
    """Convert one workflow event projection into an API response."""
    return WorkflowEventResponse(
        timestamp=event.timestamp,
        event_type=event.event_type.value,
        actor=event.actor,
        user_id=event.user_id,
        username=event.username,
        job_id=event.job_id,
        action_id=event.action_id,
        status=event.status,
        details=event.details,
        source=event.source,
    )


def fleet_workflow_summary_response(workflows: FleetWorkflowSummary) -> FleetWorkflowSummaryResponse:
    """Convert visible-fleet administrative workflows into an API response."""
    return FleetWorkflowSummaryResponse(
        totals=FleetWorkflowTotalsResponse(
            users_needing_attention=workflows.totals.users_needing_attention,
            users_with_pending_approvals=workflows.totals.users_with_pending_approvals,
            users_with_reconciliation_needed=workflows.totals.users_with_reconciliation_needed,
            healthy_users=workflows.totals.healthy_users,
        ),
        issue_counts={
            issue_type.value: count
            for issue_type, count in workflows.issue_counts.items()
        },
        action_counts={
            action_type.value: count
            for action_type, count in workflows.action_counts.items()
        },
        users=[
            UserWorkflowSummaryResponse(
                user_id=item.user_id,
                username=item.username,
                overall_status=item.overall_status.value,
                issue_count=item.issue_count,
                next_step_count=item.next_step_count,
                top_issue_type=None if item.top_issue_type is None else item.top_issue_type.value,
                top_action_type=None if item.top_action_type is None else item.top_action_type.value,
                priority=item.priority.value,
            )
            for item in workflows.users
        ],
    )


def inventory_filesystem_response(metadata: Any) -> InventoryFilesystemResponse:
    """Convert filesystem inventory into API response."""
    return InventoryFilesystemResponse(
        path=metadata.path,
        file_type=metadata.file_type,
        owner=metadata.owner,
        group=metadata.group,
        mode=metadata.mode,
        size=metadata.size,
    )


def inventory_acl_response(entry: Any) -> InventoryAclResponse:
    """Convert POSIX ACL inventory into API response."""
    return InventoryAclResponse(
        path=entry.path,
        entry_type=entry.entry_type,
        qualifier=entry.qualifier,
        permissions=entry.permissions,
        default=entry.default,
    )


def inventory_managed_sftp_root_response(root: Any) -> InventoryManagedSftpRootResponse:
    """Convert managed SFTP root inventory into an API response."""
    metadata = root.directory.metadata
    return InventoryManagedSftpRootResponse(
        user_id=root.user_id,
        username=root.username,
        folder_id=root.folder_id,
        path=root.directory.path,
        exists=root.directory.exists,
        file_type=None if metadata is None else metadata.file_type,
        owner=None if metadata is None else metadata.owner,
        group=None if metadata is None else metadata.group,
        mode=None if metadata is None else metadata.mode,
        acls=[inventory_acl_response(entry) for entry in root.directory.acl_entries],
        acl_error=root.directory.acl_error,
    )


def inventory_selinux_response(selinux: Any) -> InventorySelinuxResponse:
    """Convert SELinux inventory into API response."""
    return InventorySelinuxResponse(
        enabled=selinux.enabled,
        status=selinux.status,
        mode=selinux.mode,
        policy=selinux.policy,
        path=selinux.path,
        context=selinux.context,
    )


def inventory_authorized_keys_response(authorized_keys: Any) -> InventoryAuthorizedKeysResponse:
    """Convert authorized_keys inventory into API response."""
    return InventoryAuthorizedKeysResponse(
        username=authorized_keys.username,
        path=authorized_keys.path,
        file_exists=authorized_keys.file_exists,
        readable=authorized_keys.readable,
        keys=[
            InventoryAuthorizedKeyEntryResponse(
                line_number=key.line_number,
                key_type=key.key_type,
                public_key=key.public_key,
                fingerprint=key.fingerprint,
                comment=key.comment,
            )
            for key in authorized_keys.keys
        ],
        parse_errors=[
            InventoryAuthorizedKeyParseErrorResponse(
                line_number=error.line_number,
                line=error.line,
                message=error.message,
            )
            for error in authorized_keys.parse_errors
        ],
    )


def drift_report_response(report: DriftReport) -> DriftReportResponse:
    """Convert drift report into API response."""
    return DriftReportResponse(
        has_drift=report.has_drift,
        items=[drift_item_response(item) for item in report.items],
    )


def drift_item_response(item: DriftItem) -> DriftItemResponse:
    """Convert drift item into API response."""
    action = item.suggested_planned_action
    return DriftItemResponse(
        severity=item.severity,
        resource_type=item.resource_type,
        resource_id=item.resource_id,
        message=item.message,
        desired_state=item.desired_state,
        actual_state=item.actual_state,
        suggested_planned_action=None
        if action is None
        else planned_action_response(action),
    )


def reconcile_plan_response(plan: ActionPlan) -> ReconcilePlanResponse:
    """Convert a read-only reconciliation plan into API response."""
    return ReconcilePlanResponse(
        dry_run=plan.dry_run,
        actions=[planned_action_response(action) for action in plan.actions],
    )


def planned_action_response(action: PlannedAction) -> PlannedActionResponse:
    """Convert a planned action into API response."""
    return PlannedActionResponse(
        kind=action.kind.value,
        description=action.description,
        parameters=action.parameters,
        destructive=action.destructive,
        requires_approval=action.requires_approval,
    )
