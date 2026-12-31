"""Approval checks and controlled execution of planned actions."""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, replace
from datetime import UTC, date, datetime
from enum import StrEnum
from typing import Any

from sqlalchemy import select

from sftp_access_manager.audit.logger import AuditLogger
from sftp_access_manager.core.acl_removal import REMOVALS, apply_removal, removal_refusal, validate_removal
from sftp_access_manager.core.deprovision import STAGES, retirement_guard, validate_stage
from sftp_access_manager.core.host_layout import HostRoot
from sftp_access_manager.core.execution_policy import (
    ExecutionCapability,
    ExecutionPolicy,
    ExecutionPolicyDecision,
    capability_for_action_kind,
)
from sftp_access_manager.core.effective_access import strongest_grants
from sftp_access_manager.core.policy_engine import acl_permissions_for_permission
from sftp_access_manager.core.models import ActionKind, ActionPlan, PlannedAction
from sftp_access_manager.database.models import Folder, JobAction, Role
from sftp_access_manager.database.repositories import PermissionGrantRepository
from sftp_access_manager.database.repositories import JobActionRepository, RoleRepository, UserRepository
from sftp_access_manager.linux.acl import ensure_group_acl, ensure_group_default_acl
from sftp_access_manager.linux.authorized_keys import ensure_authorized_keys, remove_authorized_key
from sftp_access_manager.linux.deprovision import apply_deprovision
from sftp_access_manager.linux.executor import CommandExecutor
from sftp_access_manager.linux.filesystem import ensure_directory
from sftp_access_manager.linux.groups import ensure_group, ensure_group_membership, remove_group_membership
from sftp_access_manager.linux.identity import ensure_user
from sftp_access_manager.rbac.action_scope import ActionReviewMetadata, matching_managed_root, review_metadata_for_action


class ApplyStatus(StrEnum):
    """Apply lifecycle state for one approved action."""

    REJECTED = "rejected"
    RETIRED = "retired"
    WITHDRAWN = "withdrawn"
    CANCELLED = "cancelled"
    PENDING = "pending"
    APPROVED = "approved"
    REFUSED = "refused"
    APPLYING = "applying"
    APPLIED = "applied"
    FAILED = "failed"
    SKIPPED = "skipped"


@dataclass(frozen=True, slots=True)
class ApprovalMetadata:
    """Approval metadata bound to a deterministic planned-action hash."""

    action_hash: str
    approval_required: bool = True
    approved: bool = False
    approved_by: str | None = None
    approved_at: datetime | None = None
    approval_reason: str | None = None
    applied_at: datetime | None = None
    applied_by: str | None = None
    apply_status: ApplyStatus = ApplyStatus.PENDING


@dataclass(frozen=True, slots=True)
class ApplyResult:
    """Result of one controlled apply attempt."""

    action: PlannedAction
    approval: ApprovalMetadata
    status: ApplyStatus
    result: object | None = None
    error: str | None = None


class ApplyRefusedError(RuntimeError):
    """Raised when an apply attempt is refused before execution."""


class UnsupportedApplyActionError(ApplyRefusedError):
    """Raised when an action kind is not supported by the apply service."""


ACL_WRITES = frozenset({ActionKind.SET_ACL, ActionKind.SET_DEFAULT_ACL})

SUPPORTED_APPLY_ACTION_KINDS = frozenset(
    {
        ActionKind.CREATE_DIRECTORY,
        ActionKind.ENSURE_DIRECTORY,
        ActionKind.CREATE_FOLDER,
        ActionKind.RETIRE_FOLDER,
        ActionKind.DELETE_GROUP,
        ActionKind.CREATE_GROUP,
        *STAGES,
        *REMOVALS,
        ActionKind.TERMINATE_SFTP_SESSIONS,
        ActionKind.VERIFY_GRANT_ACCESS,
        ActionKind.CREATE_USER,
        ActionKind.ADD_GROUP_MEMBERSHIP,
        ActionKind.ADD_USER_TO_GROUP,
        ActionKind.REMOVE_USER_FROM_GROUP,
        ActionKind.SET_ACL,
        ActionKind.SET_DEFAULT_ACL,
        ActionKind.SYNC_AUTHORIZED_KEYS,
        ActionKind.REMOVE_AUTHORIZED_KEY,
    }
)
CANONICAL_ACTION_KIND_ALIASES = {
    ActionKind.CREATE_DIRECTORY: ActionKind.CREATE_DIRECTORY,
    ActionKind.ENSURE_DIRECTORY: ActionKind.CREATE_DIRECTORY,
    ActionKind.CREATE_FOLDER: ActionKind.CREATE_DIRECTORY,
    ActionKind.CREATE_GROUP: ActionKind.CREATE_GROUP,
    ActionKind.CREATE_USER: ActionKind.CREATE_USER,
    ActionKind.ADD_GROUP_MEMBERSHIP: ActionKind.ADD_GROUP_MEMBERSHIP,
    ActionKind.ADD_USER_TO_GROUP: ActionKind.ADD_GROUP_MEMBERSHIP,
    ActionKind.REMOVE_USER_FROM_GROUP: ActionKind.REMOVE_USER_FROM_GROUP,
    ActionKind.SET_ACL: ActionKind.SET_ACL,
    ActionKind.SET_DEFAULT_ACL: ActionKind.SET_DEFAULT_ACL,
    ActionKind.SYNC_AUTHORIZED_KEYS: ActionKind.SYNC_AUTHORIZED_KEYS,
    ActionKind.REMOVE_AUTHORIZED_KEY: ActionKind.REMOVE_AUTHORIZED_KEY,
}
CREATE_USER_ALLOWED_PARAMETERS = frozenset(
    {
        "username",
        "resource_type",
        "resource_scope",
        "resource_id",
        "resource_identifier",
        "managed_root",
    }
)
SYNC_AUTHORIZED_KEYS_ALLOWED_PARAMETERS = frozenset(
    {
        "action",
        "target_user",
        "target_path",
        "desired_keys",
        "resource_type",
        "resource_scope",
        "resource_id",
        "resource_identifier",
        "managed_root",
    }
)
SYNC_AUTHORIZED_KEYS_ALLOWED_KEY_FIELDS = frozenset({"public_key", "fingerprint", "label"})
REMOVE_AUTHORIZED_KEY_ALLOWED_PARAMETERS = frozenset(
    {
        "action",
        "target_user",
        "target_path",
        "public_key",
        "fingerprint",
        "label",
        "resource_type",
        "resource_scope",
        "resource_id",
        "resource_identifier",
        "managed_root",
    }
)


def planned_action_hash(
    action: PlannedAction,
    *,
    safety_metadata: dict[str, Any] | None = None,
) -> str:
    """Return a deterministic hash for a planned action and safety metadata."""
    payload = {
        "kind": action.kind.value,
        "description": action.description,
        **({"directory_review": action.directory_review} if action.directory_review is not None else {}),
        "parameters": normalize_hash_value(action.parameters),
        "destructive": action.destructive,
        "requires_approval": action.requires_approval,
        "safety_metadata": normalize_hash_value(safety_metadata or {}),
    }
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(encoded.encode("utf-8")).hexdigest()


def normalize_hash_value(value: Any) -> Any:
    """Return JSON-stable data for hashing without volatile object ordering."""
    if isinstance(value, dict):
        return {str(key): normalize_hash_value(value[key]) for key in sorted(value, key=str)}
    if isinstance(value, (list, tuple)):
        return [normalize_hash_value(item) for item in value]
    if isinstance(value, ActionKind):
        return value.value
    return value


def approval_for_action(
    action: PlannedAction,
    *,
    approved_by: str,
    approval_reason: str | None = None,
    safety_metadata: dict[str, Any] | None = None,
    approved_at: datetime | None = None,
) -> ApprovalMetadata:
    """Create approved metadata for one planned action."""
    return ApprovalMetadata(
        action_hash=planned_action_hash(action, safety_metadata=safety_metadata),
        approved=True,
        approved_by=approved_by,
        approved_at=approved_at or datetime.now(UTC),
        approval_reason=approval_reason,
    )


def serialize_planned_action(action: PlannedAction) -> dict[str, object]:
    """Serialize a planned action for durable approval/apply state."""
    return {
        "kind": action.kind.value,
        "description": action.description,
        **({"directory_review": action.directory_review} if action.directory_review is not None else {}),
        "parameters": action.parameters,
        "destructive": action.destructive,
        "requires_approval": action.requires_approval,
    }


def deserialize_planned_action(data: dict[str, object]) -> PlannedAction:
    """Deserialize one durable planned action."""
    review = data.get("directory_review")
    if review is not None and not isinstance(review, str):
        raise ValueError("Invalid directory review")
    kind = data.get("kind")
    description = data.get("description")
    parameters = data.get("parameters", {})
    destructive = data.get("destructive", False)
    requires_approval = data.get("requires_approval", False)
    if not isinstance(kind, str):
        raise ValueError("planned action kind is required")
    if not isinstance(description, str):
        raise ValueError("planned action description is required")
    if not isinstance(parameters, dict):
        raise ValueError("planned action parameters must be an object")
    if not isinstance(destructive, bool):
        raise ValueError("planned action destructive flag must be a boolean")
    if not isinstance(requires_approval, bool):
        raise ValueError("planned action approval flag must be a boolean")
    return PlannedAction(
        kind=ActionKind(kind),
        directory_review=review,
        description=description,
        parameters=parameters,
        destructive=destructive,
        requires_approval=requires_approval,
    )


def approval_from_job_action(job_action: JobAction) -> ApprovalMetadata:
    """Return approval metadata from a persistent job action."""
    return ApprovalMetadata(
        action_hash=job_action.planned_action_hash,
        approval_required=job_action.approval_required,
        approved=job_action.approved,
        approved_by=job_action.approved_by,
        approved_at=job_action.approved_at,
        approval_reason=job_action.approval_reason,
        applied_at=job_action.applied_at,
        applied_by=job_action.applied_by,
        apply_status=ApplyStatus(job_action.apply_status),
    )


class ApplyService:
    """Validate approval metadata and dispatch approved actions to safe Linux primitives."""

    def __init__(
        self,
        *,
        executor: CommandExecutor,
        managed_roots: tuple[str, ...],
        real_execution_enabled: bool = False,
        audit: AuditLogger | None = None,
        safety_metadata: dict[str, Any] | None = None,
        execution_policy: ExecutionPolicy | None = None,
    ) -> None:
        self.host_root: HostRoot | None = None
        self.executor = executor
        self.managed_roots = managed_roots
        self.real_execution_enabled = real_execution_enabled
        self.audit = audit
        self.safety_metadata = safety_metadata or {}
        self.execution_policy = execution_policy or ExecutionPolicy()

    def approve_action(
        self,
        action: PlannedAction,
        *,
        approved_by: str,
        approval_reason: str | None = None,
    ) -> ApprovalMetadata:
        """Record approval metadata for one planned action."""
        approval = approval_for_action(
            action,
            approved_by=approved_by,
            approval_reason=approval_reason,
            safety_metadata=self.safety_metadata,
        )
        if self.audit is not None:
            self.audit.apply_approval_recorded(
                actor=approved_by,
                action_hash=approval.action_hash,
                reason=approval_reason,
            )
        return approval

    def create_persistent_actions(
        self,
        *,
        job_id: str,
        plan: ActionPlan,
        repository: JobActionRepository,
    ) -> tuple[JobAction, ...]:
        """Persist planned actions for durable approval and apply tracking."""
        self._ensure_shared_audit_transaction(repository)
        records: list[JobAction] = []
        from sftp_access_manager.core.directory_review import CREATE, prepare
        creating: set[str] = set()
        for index, action in enumerate(plan.actions):
            canonical_kind = canonical_action_kind(action)
            review_metadata = review_metadata_for_action(action, managed_roots=self.managed_roots)
            validate_persistent_action(action, review_metadata=review_metadata, managed_roots=self.managed_roots)
            if review_metadata.managed_root:
                path = action.parameters.get("path")
                action = prepare(repository.session, review_metadata.managed_root, action,
                                 after_create=path in creating if isinstance(path, str) else False)
                if action.kind in CREATE and isinstance(path, str):
                    creating.add(path)
            records.append(
                repository.create(
                    job_id=job_id,
                    action_index=index,
                    action_kind=action.kind.value,
                    canonical_action_kind=canonical_kind.value,
                    action=serialize_planned_action(action),
                    planned_action_hash=planned_action_hash(action, safety_metadata=self.safety_metadata),
                    resource_type=review_metadata.resource_type,
                    resource_scope=review_metadata.resource_scope,
                    resource_id=review_metadata.resource_id,
                    managed_root=review_metadata.managed_root,
                    approval_required=True,
                )
            )
        return tuple(records)

    def approve_persistent_action(
        self,
        job_action: JobAction,
        *,
        repository: JobActionRepository,
        approved_by: str,
        approval_reason: str | None = None,
    ) -> ApprovalMetadata:
        """Persist explicit approval metadata for one durable job action."""
        self._ensure_shared_audit_transaction(repository)
        action = deserialize_planned_action(job_action.action)
        action_hash = planned_action_hash(action, safety_metadata=self.safety_metadata)
        changed = job_action.approved
        repository.record_approval(
            job_action,
            planned_action_hash=action_hash,
            approved_by=approved_by,
            approved_at=datetime.now(UTC),
            approval_reason=approval_reason,
        )
        if self.audit is not None:
            self.audit.apply_approval_recorded(
                actor=approved_by,
                action_hash=action_hash,
                reason=approval_reason,
                changed=changed,
            )
        return approval_from_job_action(job_action)

    def apply_action(
        self,
        action: PlannedAction,
        approval: ApprovalMetadata,
        *,
        actor: str,
    ) -> ApplyResult:
        """Apply one approved action or raise a refusal error."""
        current_hash = planned_action_hash(action, safety_metadata=self.safety_metadata)
        canonical_kind = canonical_action_kind(action)
        try:
            self._validate_apply_request(action, approval, current_hash=current_hash, actor=actor)
        except ApplyRefusedError:
            raise

        if self.audit is not None:
            self.audit.apply_started(actor=actor, action_hash=current_hash, action_kind=canonical_kind.value)
        try:
            result = self._dispatch(action, actor=actor)
        except Exception as exc:
            failed = replace(
                approval,
                apply_status=ApplyStatus.FAILED,
                applied_by=actor,
                applied_at=datetime.now(UTC),
            )
            if self.audit is not None:
                self.audit.apply_action_failed(
                    actor=actor,
                    action_hash=current_hash,
                    action_kind=canonical_kind.value,
                    error=str(exc),
                )
            return ApplyResult(action=action, approval=failed, status=ApplyStatus.FAILED, error=str(exc))

        applied = replace(
            approval,
            apply_status=ApplyStatus.APPLIED,
            applied_by=actor,
            applied_at=datetime.now(UTC),
        )
        if self.audit is not None:
            self.audit.apply_action_applied(actor=actor, action_hash=current_hash, action_kind=canonical_kind.value)
        return ApplyResult(action=action, approval=applied, status=ApplyStatus.APPLIED, result=result)

    def apply_plan(
        self,
        plan: ActionPlan,
        approvals_by_hash: dict[str, ApprovalMetadata],
        *,
        actor: str,
    ) -> tuple[ApplyResult, ...]:
        """Apply an existing action plan using hash-addressed approvals."""
        results: list[ApplyResult] = []
        for action in plan.actions:
            action_hash = planned_action_hash(action, safety_metadata=self.safety_metadata)
            approval = approvals_by_hash.get(action_hash, ApprovalMetadata(action_hash=action_hash))
            results.append(self.apply_action(action, approval, actor=actor))
        return tuple(results)

    def apply_persistent_action(
        self,
        job_action: JobAction,
        *,
        repository: JobActionRepository,
        actor: str,
        retry_failed: bool = False,
    ) -> ApplyResult:
        """Apply one durable approved action with persisted state transitions."""
        self._ensure_shared_audit_transaction(repository)
        action = deserialize_planned_action(job_action.action)
        current_hash = planned_action_hash(action, safety_metadata=self.safety_metadata)
        canonical_kind = canonical_action_kind(action)

        automatic = False
        if not job_action.approved and self.execution_policy.enforce_expiry:
            from sftp_access_manager.core.expiry_policy import authorized
            try:
                automatic = self.audit is not None and authorized(repository.session, job_action, action)
            except (TypeError, KeyError, ValueError):
                automatic = False
        refusal = self._persistent_refusal_reason(
            action,
            job_action,
            automatic=automatic,
            current_hash=current_hash,
            retry_failed=retry_failed,
            actor=actor,
        )
        if refusal is None and repository.session.info.get("root_id"):
            from sftp_access_manager.database.models import Job
            from sftp_access_manager.core.remediation import check_repair
            linked = repository.session.get(Job, job_action.job_id)
            if linked:
                try:
                    from sftp_access_manager.core.review_authority import verify
                    verify(repository.session, linked, job_action)
                    from sftp_access_manager.core.grant_cutoff import recheck
                    recheck(repository.session, linked, job_action, action, self.executor)
                    check_repair(repository.session, linked, job_action)
                except (ValueError, KeyError, TypeError):
                    refusal = "Review current authority, scope and evidence"
        if refusal is None:
            refusal = retirement_guard(action, job_action, repository, self.managed_roots)
        if refusal is None:
            refusal = membership_refusal(action, repository)
        if (refusal is None and job_action.approved_by == "portal-removal-policy"
                and action.kind != ActionKind.REMOVE_AUTHORIZED_KEY):
            refusal = "Personal removal policy cannot authorize this operation"
        if refusal is None and action.kind in (ActionKind.SYNC_AUTHORIZED_KEYS, ActionKind.REMOVE_AUTHORIZED_KEY):
            from sftp_access_manager.core.individual_key_guard import individual_key_refusal
            refusal = individual_key_refusal(repository.session, action, job_action.job_id,
                                             policy_enrolled=job_action.approved_by == "portal-enrollment-policy",
                                             policy_removed=job_action.approved_by == "portal-removal-policy")
        if refusal is None and canonical_kind is ActionKind.CREATE_DIRECTORY:
            target = repository.session.scalar(select(Folder).where(
                Folder.path == action.parameters.get("path")).with_for_update().execution_options(populate_existing=True))
            if target and (not target.enabled or target.retired):
                refusal = "Folder management is disabled"
        if refusal is None and action.kind in ACL_WRITES:
            refusal = acl_write_refusal(action, job_action, repository)
        if refusal is None and action.kind in REMOVALS:
            refusal = ("ACL removal requires auditing" if self.audit is None else
                       removal_refusal(action, job_action, repository.session, self.managed_roots))
        if refusal is not None:
            self._persist_refusal(job_action, repository=repository, action=action, action_hash=current_hash, actor=actor, reason=refusal)

        if job_action.apply_status == ApplyStatus.FAILED.value and retry_failed and self.audit is not None:
            self.audit.apply_retried(
                actor=actor,
                action_hash=current_hash,
                action_kind=canonical_kind.value,
                attempt=job_action.execution_attempts + 1,
            )

        allowed_statuses = {ApplyStatus.APPROVED.value}
        if automatic:
            assert self.audit is not None
            self.audit.log(actor=actor, action="expiry_removal_authorized", target_type="job_action",
                           target_id=job_action.id, result="authorized",
                           metadata={"policy": "remove-v1", "hash": current_hash, "job_id": job_action.job_id})
            allowed_statuses = {ApplyStatus.PENDING.value}
        if job_action.apply_status == ApplyStatus.FAILED.value and retry_failed:
            allowed_statuses = {ApplyStatus.FAILED.value}
        if not repository.claim_for_apply(job_action, actor=actor, allowed_statuses=allowed_statuses):
            reason = f"action is already {job_action.apply_status}"
            self._persist_refusal(
                job_action,
                repository=repository,
                action=action,
                action_hash=current_hash,
                actor=actor,
                reason=reason,
            )
        if self.audit is not None:
            self.audit.apply_started(actor=actor, action_hash=current_hash, action_kind=canonical_kind.value)
        try:
            from sftp_access_manager.core.directory_review import execution
            with execution(repository.session, job_action, action, self.executor, automatic):
                if self.host_root:
                    from sftp_access_manager.linux.host_accounts import account, check_role
                    if canonical_kind in (ActionKind.CREATE_GROUP, ActionKind.ADD_GROUP_MEMBERSHIP,
                                          ActionKind.REMOVE_USER_FROM_GROUP):
                        check_role(self.executor, group_parameter(action), creating=canonical_kind == ActionKind.CREATE_GROUP)
                    if action.kind in STAGES or canonical_kind in (ActionKind.ADD_GROUP_MEMBERSHIP,
                                                                   ActionKind.REMOVE_USER_FROM_GROUP):
                        existing = account(self.executor, self.host_root, required_parameter(action, "username"))
                        if not existing and action.kind not in STAGES:
                            raise ValueError("Missing local account")
                        if existing and canonical_kind is ActionKind.ADD_GROUP_MEMBERSHIP and "review_scopes" in action.parameters:
                            if existing.uid != action.parameters["uid"]:
                                raise ValueError("Managed UID changed after review")
                            check_role(self.executor, group_parameter(action), creating=False,
                                       expected_gid=action.parameters["gid"])
                        if existing and canonical_kind is ActionKind.REMOVE_USER_FROM_GROUP:
                            disabled = repository.lifecycle_action(existing.username, ActionKind.DISABLE_USER.value)
                            if disabled:
                                from sftp_access_manager.linux.executor import AccountExpiryReader
                                group = group_parameter(action)
                                pinned = RoleRepository(repository.session).get_by_group(group)
                                if (not pinned or pinned.managed_gid is None
                                        or disabled.action["parameters"].get("uid") != existing.uid
                                        or not isinstance(self.executor, AccountExpiryReader)
                                        or self.executor.account_expiry_days(existing.username) != 1):
                                    raise ValueError("Verify disabled account and group identity before cleanup")
                                check_role(self.executor, group, creating=False, expected_gid=pinned.managed_gid)
                if action.kind is ActionKind.RETIRE_FOLDER:
                    from sftp_access_manager.core.folder_lifecycle import retire
                    if not self.audit:
                        raise ValueError("Folder retirement requires auditing")
                    retire(repository.session, action, job_action, self.managed_roots)
                    result = None
                elif action.kind is ActionKind.DELETE_GROUP:
                    from sftp_access_manager.core.role_lifecycle import retiring_role
                    from sftp_access_manager.linux.group_retirement import retire_group
                    if not self.host_root or not self.audit:
                        raise ValueError("Group retirement requires the audited managed host helper")
                    retiring = retiring_role(repository.session, action, job_action, self.host_root.path)
                    retire_group(self.executor, retiring.linux_group, retiring.managed_gid, root=self.host_root)
                    retiring.retired = True
                    if not repository.session.info.get("protected_execution"):
                        job_action.lifecycle_closed = True
                    result = None
                elif action.kind in (ActionKind.TERMINATE_SFTP_SESSIONS, ActionKind.VERIFY_GRANT_ACCESS):
                    from sftp_access_manager.core.grant_cutoff import execute
                    if not self.audit or not repository.session.info.get("root_id") or not linked:
                        raise ValueError("Missing audited withdrawal job")
                    execute(repository.session, linked, job_action, action, self.executor, self.host_root, actor)
                    self.audit.log(actor=actor, action=action.kind.value, target_type="job_action",
                                   target_id=job_action.id, result="verified",
                                   metadata={"job_id": linked.id, "user_id": action.parameters.get("user_id"),
                                             "folder_id": action.parameters["folder_id"]})
                    result = None
                elif action.kind in REMOVALS:
                    assert self.audit is not None
                    result = apply_removal(action, self.executor, self.managed_roots, actor, self.audit, current_hash)
                elif action.kind in STAGES:
                    cleanup = self.execution_policy.decide(ExecutionCapability.GROUP_MEMBERSHIP_REMOVE).allowed
                    apply_deprovision(action, self.executor, host_root=self.host_root, actor=actor,
                                      audit=self.audit, cleanup=cleanup)
                    if self.audit and (action.parameters.get("defer_memberships") or
                                       (action.parameters.get("remove_groups") and not cleanup)):
                        self.audit.log(actor=actor, action="membership_cleanup_deferred", target_type="user",
                                       target_id=action.parameters["user_id"], result="review_required")
                    result = None
                elif self.host_root and canonical_kind is ActionKind.CREATE_GROUP:
                    from sftp_access_manager.linux.gid_reservations import allocate
                    from sftp_access_manager.linux.group_retirement import lookup
                    roles = RoleRepository(repository.session)
                    group = group_parameter(action)
                    candidate = roles.get_by_group(group)
                    role = roles.lock(candidate.id) if candidate else None
                    if not role or not role.enabled or role.linux_group != group or role.managed_gid is not None:
                        raise ValueError("Cannot establish new group ownership")
                    gid = allocate(self.executor, roles.reserved_gids())
                    result = ensure_group(group, executor=self.executor, actor=actor, audit=self.audit, gid=gid)
                    if not result.created or lookup(self.executor, group) != gid:
                        raise ValueError("Cannot verify created group ownership")
                    role.managed_gid = gid
                else:
                    result = self._dispatch(action, actor=actor)
                    if action.kind in (ActionKind.SYNC_AUTHORIZED_KEYS, ActionKind.REMOVE_AUTHORIZED_KEY):
                        from sftp_access_manager.database.models import Job
                        job = repository.session.get(Job, job_action.job_id)
                        if job and job.payload.get("operation") == "portal_key":
                            from sftp_access_manager.linux.authorized_keys import verify_personal_key
                            verify_personal_key(result.path, action.parameters, executor=self.executor)
        except Exception as exc:
            repository.mark_failed(job_action, actor=actor, failed_at=datetime.now(UTC), error=str(exc))
            if self.audit is not None:
                self.audit.apply_action_failed(
                    actor=actor,
                    action_hash=current_hash,
                    action_kind=canonical_kind.value,
                    error=str(exc),
                )
            return ApplyResult(
                action=action,
                approval=approval_from_job_action(job_action),
                status=ApplyStatus.FAILED,
                error=str(exc),
            )

        if action.kind in STAGES:
            users = UserRepository(repository.session)
            user = users.get(action.parameters["user_id"])
            if user is None:
                raise RuntimeError("Locked account disappeared")
            if action.kind is ActionKind.DELETE_USER:
                users.delete(user)
            elif action.kind in (ActionKind.ENABLE_USER, ActionKind.SET_USER_EXPIRY):
                expiry = action.parameters["expires_on"]
                user.expires_on = date.fromisoformat(expiry) if expiry else None
                if action.kind is ActionKind.ENABLE_USER:
                    user.enabled = True
                    user.suspended = False
                    for kind in (ActionKind.DISABLE_USER, ActionKind.SUSPEND_USER):
                        restriction = repository.lifecycle_action(user.username, kind.value)
                        if restriction is not None and not repository.session.info.get("protected_execution"):
                            restriction.lifecycle_closed = True
                if not repository.session.info.get("protected_execution"):
                    job_action.lifecycle_closed = True
            else:
                user.suspended = action.kind is ActionKind.SUSPEND_USER
                users.update(user, enabled=False)
        repository.mark_applied(job_action, actor=actor, applied_at=datetime.now(UTC))
        if self.audit is not None:
            self.audit.apply_action_applied(actor=actor, action_hash=current_hash, action_kind=canonical_kind.value)
        return ApplyResult(
            action=action,
            approval=approval_from_job_action(job_action),
            status=ApplyStatus.APPLIED,
            result=result,
        )

    def _persistent_refusal_reason(
        self,
        action: PlannedAction,
        job_action: JobAction,
        *,
        current_hash: str,
        retry_failed: bool,
        actor: str,
        automatic: bool = False,
    ) -> str | None:
        if not self.real_execution_enabled or not bool(getattr(self.executor, "enable_real_execution", False)):
            return "real execution is disabled"
        if not job_action.approved and not automatic:
            return "action is not approved"
        if job_action.planned_action_hash != current_hash:
            return "approval hash does not match planned action"
        policy_decision = self._evaluate_execution_policy(action, current_hash, actor=actor)
        if not policy_decision.allowed:
            return policy_decision.reason or "execution capability is not allowed"
        if canonical_action_kind(action) not in SUPPORTED_APPLY_ACTION_KINDS:
            return f"unsupported action kind: {action.kind.value}"
        parameter_refusal = parameter_refusal_reason(action)
        if parameter_refusal is not None:
            return parameter_refusal
        if job_action.apply_status == ApplyStatus.APPLIED.value:
            return "action is already applied"
        if job_action.apply_status == ApplyStatus.APPLYING.value:
            return "action is already applying"
        if job_action.apply_status == ApplyStatus.FAILED.value and not retry_failed:
            return "failed action retry requires explicit retry"
        return None

    def _ensure_shared_audit_transaction(self, repository: JobActionRepository) -> None:
        if self.audit is None:
            return
        audit_session = self.audit.store.repository.session
        if audit_session is not repository.session:
            raise RuntimeError("apply state and audit events must use the same database session")

    def _persist_refusal(
        self,
        job_action: JobAction,
        *,
        repository: JobActionRepository,
        action: PlannedAction,
        action_hash: str,
        actor: str,
        reason: str,
    ) -> None:
        preserve_statuses = {ApplyStatus.APPLIED.value, ApplyStatus.APPLYING.value,
                             ApplyStatus.FAILED.value, ApplyStatus.CANCELLED.value}
        if action.kind in STAGES:
            repository.session.refresh(job_action, with_for_update=True)
        if not job_action.lifecycle_closed and job_action.apply_status not in preserve_statuses | {"withdrawn"}:
            repository.mark_refused(job_action, reason=reason)
        self._refuse(
            action,
            action_hash,
            actor=actor,
            reason=reason,
            policy_decision=self._policy_decision_for_action(action),
        )

    def _validate_apply_request(
        self,
        action: PlannedAction,
        approval: ApprovalMetadata,
        *,
        current_hash: str,
        actor: str,
    ) -> None:
        if not self.real_execution_enabled or not bool(getattr(self.executor, "enable_real_execution", False)):
            self._refuse(action, current_hash, actor=actor, reason="real execution is disabled")
        if action.kind is ActionKind.RETIRE_FOLDER:
            self._refuse(action, current_hash, actor=actor, reason="Folder retirement requires a persisted job")
        if action.kind is ActionKind.DELETE_GROUP:
            self._refuse(action, current_hash, actor=actor, reason="Group retirement requires a persisted job")
        if action.kind in REMOVALS:
            self._refuse(action, current_hash, actor=actor, reason="ACL removal requires a persisted job")
        if action.kind in STAGES:
            self._refuse(action, current_hash, actor=actor, reason="Account retirement requires a persisted job")
        if not approval.approved:
            self._refuse(action, current_hash, actor=actor, reason="action is not approved")
        if approval.action_hash != current_hash:
            self._refuse(action, current_hash, actor=actor, reason="approval hash does not match planned action")
        policy_decision = self._evaluate_execution_policy(action, current_hash, actor=actor)
        if not policy_decision.allowed:
            self._refuse(
                action,
                current_hash,
                actor=actor,
                reason=policy_decision.reason or "execution capability is not allowed",
                policy_decision=policy_decision,
            )
        if canonical_action_kind(action) not in SUPPORTED_APPLY_ACTION_KINDS:
            self._refuse(action, current_hash, actor=actor, reason=f"unsupported action kind: {action.kind.value}")
        if action.kind in ACL_WRITES:
            self._refuse(action, current_hash, actor=actor, reason="ACL writes require a persisted job")
        parameter_refusal = parameter_refusal_reason(action)
        if parameter_refusal is not None:
            self._refuse(action, current_hash, actor=actor, reason=parameter_refusal)

    def _refuse(
        self,
        action: PlannedAction,
        action_hash: str,
        *,
        actor: str,
        reason: str,
        policy_decision: ExecutionPolicyDecision | None = None,
    ) -> None:
        canonical_kind = canonical_action_kind(action)
        capability = policy_decision.capability.value if policy_decision is not None else None
        decision = None
        if policy_decision is not None:
            decision = "allowed" if policy_decision.allowed else "denied"
        if self.audit is not None:
            self.audit.apply_refused(
                actor=actor,
                action_hash=action_hash,
                action_kind=canonical_kind.value,
                reason=reason,
                capability=capability,
                policy_decision=decision,
            )
        if canonical_kind not in SUPPORTED_APPLY_ACTION_KINDS:
            raise UnsupportedApplyActionError(reason)
        raise ApplyRefusedError(reason)

    def _evaluate_execution_policy(
        self,
        action: PlannedAction,
        action_hash: str,
        *,
        actor: str,
    ) -> ExecutionPolicyDecision:
        policy_decision = self._policy_decision_for_action(action)
        if self.audit is not None:
            self.audit.apply_policy_decision(
                actor=actor,
                action_hash=action_hash,
                action_kind=canonical_action_kind(action).value,
                capability=policy_decision.capability.value,
                decision="allowed" if policy_decision.allowed else "denied",
                reason=policy_decision.reason,
            )
        return policy_decision

    def _policy_decision_for_action(self, action: PlannedAction) -> ExecutionPolicyDecision:
        canonical_kind = canonical_action_kind(action)
        capability = capability_for_action_kind(canonical_kind)
        if capability is None:
            capability = capability_for_action_kind(action.kind)
        if capability is None:
            return ExecutionPolicyDecision(
                allowed=False,
                capability=ExecutionCapability.AUTHORIZED_KEYS_SYNC,
                mode=self.execution_policy.mode,
                reason=f"no execution capability is mapped for action kind: {action.kind.value}",
            )
        return self.execution_policy.decide(capability)

    def _dispatch(self, action: PlannedAction, *, actor: str) -> object:
        canonical_kind = canonical_action_kind(action)
        if self.host_root:
            from sftp_access_manager.linux.host_accounts import manage_key, provision_user
            if canonical_kind == ActionKind.CREATE_USER:
                return provision_user(self.executor, self.host_root, required_parameter(action, "username"))
            if canonical_kind in (ActionKind.SYNC_AUTHORIZED_KEYS, ActionKind.REMOVE_AUTHORIZED_KEY):
                sync = canonical_kind == ActionKind.SYNC_AUTHORIZED_KEYS
                return manage_key(self.executor, self.host_root, required_parameter(action, "target_user"),
                                  target=optional_string_parameter(action, "target_path"),
                                  keys=desired_keys_parameter(action) if sync else None,
                                  remove=None if sync else required_parameter(action, "public_key"))
        if canonical_kind is ActionKind.CREATE_DIRECTORY:
            return ensure_directory(
                required_parameter(action, "path"),
                executor=self.executor,
                managed_roots=self.managed_roots,
                mode=optional_int_parameter(action, "mode"),
                actor=actor,
                audit=self.audit,
            )
        if canonical_kind is ActionKind.CREATE_GROUP:
            if self.host_root:
                raise ValueError("Managed group allocation requires a persisted role")
            return ensure_group(
                group_parameter(action),
                executor=self.executor,
                actor=actor,
                audit=self.audit,
            )
        if canonical_kind is ActionKind.CREATE_USER:
            return ensure_user(
                required_parameter(action, "username"),
                executor=self.executor,
                actor=actor,
                audit=self.audit,
            )
        if canonical_kind is ActionKind.ADD_GROUP_MEMBERSHIP:
            return ensure_group_membership(
                required_parameter(action, "username"),
                group_parameter(action),
                executor=self.executor,
                actor=actor,
                audit=self.audit,
            )
        if canonical_kind is ActionKind.REMOVE_USER_FROM_GROUP:
            return remove_group_membership(
                required_parameter(action, "username"),
                group_parameter(action),
                verify_absence="review_scopes" in action.parameters,
                executor=self.executor,
                actor=actor,
                audit=self.audit,
            )
        if canonical_kind is ActionKind.SET_ACL:
            require_group_acl_target(action)
            return ensure_group_acl(
                required_parameter(action, "path"),
                group_parameter(action),
                required_parameter(action, "permissions"),
                executor=self.executor,
                managed_roots=self.managed_roots,
                actor=actor,
                audit=self.audit,
            )
        if canonical_kind is ActionKind.SET_DEFAULT_ACL:
            require_group_acl_target(action)
            return ensure_group_default_acl(
                required_parameter(action, "path"),
                group_parameter(action),
                required_parameter(action, "permissions"),
                executor=self.executor,
                managed_roots=self.managed_roots,
                actor=actor,
                audit=self.audit,
            )
        if canonical_kind is ActionKind.SYNC_AUTHORIZED_KEYS:
            return ensure_authorized_keys(
                required_parameter(action, "target_user"),
                desired_keys_parameter(action),
                target_path=optional_string_parameter(action, "target_path"),
                executor=self.executor,
                managed_roots=self.managed_roots,
                actor=actor,
                audit=self.audit,
            )
        if canonical_kind is ActionKind.REMOVE_AUTHORIZED_KEY:
            return remove_authorized_key(
                required_parameter(action, "target_user"),
                required_parameter(action, "public_key"),
                target_path=optional_string_parameter(action, "target_path"),
                executor=self.executor,
                managed_roots=self.managed_roots,
                actor=actor,
                audit=self.audit,
            )
        raise UnsupportedApplyActionError(f"unsupported action kind: {action.kind.value}")


def canonical_action_kind(action: PlannedAction) -> ActionKind:
    """Return the single internal dispatch kind for a supported action alias."""
    return CANONICAL_ACTION_KIND_ALIASES.get(action.kind, action.kind)


def required_parameter(action: PlannedAction, name: str) -> str:
    """Return one required string action parameter."""
    value = action.parameters.get(name)
    if not isinstance(value, str) or not value:
        raise ValueError(f"{action.kind.value} action requires string parameter: {name}")
    return value


def optional_int_parameter(action: PlannedAction, name: str) -> int | None:
    """Return one optional integer action parameter."""
    value = action.parameters.get(name)
    if value is None:
        return None
    if not isinstance(value, int):
        raise ValueError(f"{action.kind.value} action requires integer parameter: {name}")
    return value


def optional_string_parameter(action: PlannedAction, name: str) -> str | None:
    """Return one optional string action parameter."""
    value = action.parameters.get(name)
    if value is None:
        return None
    if not isinstance(value, str) or not value:
        raise ValueError(f"{action.kind.value} action requires string parameter: {name}")
    return value


def desired_keys_parameter(action: PlannedAction) -> tuple[object, ...]:
    """Return the desired authorized_keys payload."""
    value = action.parameters.get("desired_keys")
    if not isinstance(value, list | tuple):
        raise ValueError(f"{action.kind.value} action requires list parameter: desired_keys")
    return tuple(value)


def group_parameter(action: PlannedAction) -> str:
    """Return the group name parameter used by existing action shapes."""
    value = action.parameters.get("group_name", action.parameters.get("group", action.parameters.get("target")))
    if not isinstance(value, str) or not value:
        raise ValueError(f"{action.kind.value} action requires group parameter")
    return value


def require_group_acl_target(action: PlannedAction) -> None:
    """Reject non-group ACL target shapes in this apply phase."""
    target_type = action.parameters.get("target_type", "group")
    if target_type != "group":
        raise UnsupportedApplyActionError("only group ACL apply actions are supported")


def acl_write_refusal(action: PlannedAction, record: JobAction, repository: JobActionRepository) -> str | None:
    """Revalidate both access and default writes under the same locks as grant mutations."""
    try:
        path = required_parameter(action, "path")
        group = group_parameter(action)
        permissions = required_parameter(action, "permissions")
    except ValueError as exc:
        return str(exc)
    if record.resource_scope != path or action.parameters.get("target_type", "group") != "group":
        return "Invalid ACL target or scope"
    session = repository.session
    role = session.scalar(select(Role).where(Role.linux_group == group).with_for_update())
    folder = session.scalar(select(Folder).where(Folder.path == path).with_for_update())
    if not role or not folder or not folder.enabled or folder.retired:
        return "ACL target is no longer managed"
    grants = strongest_grants(PermissionGrantRepository(session).list_for_folder(folder.id))
    current = next((grant for grant in grants if grant.role_id == role.id), None)
    if current is None or acl_permissions_for_permission(current.permission.value) != permissions:
        return "ACL write no longer matches current grants"
    return None


def membership_refusal(action: PlannedAction, repository: JobActionRepository) -> str | None:
    """Check current desired membership while the worker holds the managed user lock."""
    kind = canonical_action_kind(action)
    if kind not in (ActionKind.ADD_GROUP_MEMBERSHIP, ActionKind.REMOVE_USER_FROM_GROUP):
        return None
    try:
        group = group_parameter(action)
        username = required_parameter(action, "username")
    except ValueError as exc:
        return str(exc)
    role = RoleRepository(repository.session).get_by_group(group)
    user = UserRepository(repository.session).get_by_username(username)
    if kind is ActionKind.ADD_GROUP_MEMBERSHIP and "review_scopes" in action.parameters:
        from sftp_access_manager.core.membership_repair import addition_parameters
        root = repository.session.info.get("root_path")
        if not user or not role or not root or user.root_id != repository.session.info.get("root_id"):
            return "Missing scoped account or role"
        try:
            expected = addition_parameters(user, role, root, action.parameters.get("uid"), action.parameters.get("gid"))
        except ValueError as exc:
            return str(exc)
        if expected != action.parameters or not action.requires_approval:
            return "Membership scope or identity changed after review"
    if "role_id" in action.parameters and (
        user is None or user.id != action.parameters.get("user_id")
        or role is None or role.id != action.parameters["role_id"]
    ):
        return "User or role identity changed after review"
    if kind is ActionKind.REMOVE_USER_FROM_GROUP and "review_scopes" in action.parameters:
        if role is None or not action.destructive or not action.requires_approval:
            return "Missing managed role or required removal approval"
        scopes = action.parameters["review_scopes"]
        if not isinstance(scopes, list) or any(grant.folder.path not in scopes for grant in role.permission_grants if grant.access_enabled):
            return "Role scopes changed after review"
    if user is not None and role is not None:
        desired = user.access_enabled and role in user.roles
        if desired != (kind is ActionKind.ADD_GROUP_MEMBERSHIP):
            return "Approved action conflicts with current role membership"
    return None


def validate_persistent_action(
    action: PlannedAction,
    *,
    review_metadata: ActionReviewMetadata,
    managed_roots: tuple[str, ...],
) -> None:
    """Reject unsafe durable actions before they can be approved."""
    if action.kind is ActionKind.RETIRE_FOLDER:
        from sftp_access_manager.core.folder_lifecycle import validate_retirement
        validate_retirement(action, review_metadata, managed_roots)
        return
    if action.kind is ActionKind.DELETE_GROUP:
        from sftp_access_manager.core.role_lifecycle import validate_delete
        validate_delete(action, managed_roots)
        return
    if action.kind in REMOVALS:
        validate_removal(action, review_metadata)
        return
    if action.kind in STAGES:
        validate_stage(action, managed_roots)
        return
    if canonical_action_kind(action) in (ActionKind.SYNC_AUTHORIZED_KEYS, ActionKind.REMOVE_AUTHORIZED_KEY):
        validate_persistent_authorized_keys_action(action, review_metadata=review_metadata, managed_roots=managed_roots)
        return
    if canonical_action_kind(action) is not ActionKind.CREATE_USER:
        return
    parameter_refusal = parameter_refusal_reason(action)
    if parameter_refusal is not None:
        raise ValueError(parameter_refusal)
    username = action.parameters["username"]
    if review_metadata.resource_type != "user":
        raise ValueError("create_user resource_type must be user")
    if review_metadata.resource_id != username:
        raise ValueError("create_user resource_id must match username")
    if review_metadata.resource_scope is None:
        raise ValueError("create_user actions require an explicit unambiguous resource_scope")
    matched_root = matching_managed_root(review_metadata.resource_scope, managed_roots)
    if matched_root is None:
        raise ValueError("create_user resource_scope must be inside one configured managed root")
    if review_metadata.managed_root != matched_root:
        raise ValueError("create_user managed_root must match the configured managed root")


def validate_persistent_authorized_keys_action(
    action: PlannedAction,
    *,
    review_metadata: ActionReviewMetadata,
    managed_roots: tuple[str, ...],
) -> None:
    """Reject unsafe durable authorized_keys actions before approval."""
    if canonical_action_kind(action) is ActionKind.REMOVE_AUTHORIZED_KEY:
        parameter_refusal = remove_authorized_key_parameter_refusal_reason(action)
        action_name = "remove_authorized_key"
    else:
        parameter_refusal = sync_authorized_keys_parameter_refusal_reason(action)
        action_name = "sync_authorized_keys"
    if parameter_refusal is not None:
        raise ValueError(parameter_refusal)
    target_user = action.parameters["target_user"]
    if review_metadata.resource_type != "authorized_keys":
        raise ValueError(f"{action_name} resource_type must be authorized_keys")
    if review_metadata.resource_id != target_user:
        raise ValueError(f"{action_name} resource_id must match target_user")
    if review_metadata.resource_scope is None:
        raise ValueError(f"{action_name} actions require an explicit unambiguous resource_scope")
    matched_root = matching_managed_root(review_metadata.resource_scope, managed_roots)
    if matched_root is None:
        raise ValueError(f"{action_name} resource_scope must be inside one configured managed root")
    if review_metadata.managed_root != matched_root:
        raise ValueError(f"{action_name} managed_root must match the configured managed root")


def parameter_refusal_reason(action: PlannedAction) -> str | None:
    """Return a refusal reason for unsupported action parameter shapes."""
    if canonical_action_kind(action) is ActionKind.SYNC_AUTHORIZED_KEYS:
        return sync_authorized_keys_parameter_refusal_reason(action)
    if canonical_action_kind(action) is ActionKind.REMOVE_AUTHORIZED_KEY:
        return remove_authorized_key_parameter_refusal_reason(action)
    if canonical_action_kind(action) is not ActionKind.CREATE_USER:
        return None
    unsupported = sorted(set(action.parameters) - CREATE_USER_ALLOWED_PARAMETERS)
    if unsupported:
        return f"create_user action contains unsupported parameters: {', '.join(unsupported)}"
    username = action.parameters.get("username")
    if not isinstance(username, str) or not username:
        return "create_user action requires string parameter: username"
    return None


def remove_authorized_key_parameter_refusal_reason(action: PlannedAction) -> str | None:
    """Return refusal reason for unsafe authorized_keys removal payloads."""
    unsupported = sorted(set(action.parameters) - REMOVE_AUTHORIZED_KEY_ALLOWED_PARAMETERS)
    if unsupported:
        return f"remove_authorized_key action contains unsupported parameters: {', '.join(unsupported)}"
    target_user = action.parameters.get("target_user")
    if not isinstance(target_user, str) or not target_user:
        return "remove_authorized_key action requires string parameter: target_user"
    target_path = action.parameters.get("target_path")
    if target_path is not None and (not isinstance(target_path, str) or not target_path):
        return "remove_authorized_key action requires string parameter: target_path"
    public_key = action.parameters.get("public_key")
    if not isinstance(public_key, str) or not public_key:
        return "remove_authorized_key action requires string parameter: public_key"
    forbidden = sorted(
        str(key)
        for key in action.parameters
        if "private" in str(key).lower() or "secret" in str(key).lower() or str(key).lower() == "password"
    )
    if forbidden:
        return f"remove_authorized_key action contains unsupported sensitive parameters: {', '.join(forbidden)}"
    return None


def sync_authorized_keys_parameter_refusal_reason(action: PlannedAction) -> str | None:
    """Return refusal reason for unsafe authorized_keys sync payloads."""
    unsupported = sorted(set(action.parameters) - SYNC_AUTHORIZED_KEYS_ALLOWED_PARAMETERS)
    if unsupported:
        return f"sync_authorized_keys action contains unsupported parameters: {', '.join(unsupported)}"
    target_user = action.parameters.get("target_user")
    if not isinstance(target_user, str) or not target_user:
        return "sync_authorized_keys action requires string parameter: target_user"
    target_path = action.parameters.get("target_path")
    if target_path is not None and (not isinstance(target_path, str) or not target_path):
        return "sync_authorized_keys action requires string parameter: target_path"
    desired_keys = action.parameters.get("desired_keys")
    if not isinstance(desired_keys, list | tuple):
        return "sync_authorized_keys action requires list parameter: desired_keys"
    for index, desired_key in enumerate(desired_keys):
        if not isinstance(desired_key, dict):
            return f"sync_authorized_keys desired_keys[{index}] must be an object"
        unsupported_key_fields = sorted(set(desired_key) - SYNC_AUTHORIZED_KEYS_ALLOWED_KEY_FIELDS)
        if unsupported_key_fields:
            return (
                f"sync_authorized_keys desired_keys[{index}] contains unsupported fields: "
                f"{', '.join(str(field) for field in unsupported_key_fields)}"
            )
        public_key = desired_key.get("public_key")
        if not isinstance(public_key, str) or not public_key:
            return f"sync_authorized_keys desired_keys[{index}] requires string public_key"
    return None
