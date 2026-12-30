"""Read-only administrative workflow guidance derived from readiness."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import StrEnum

from sftp_access_manager.core.readiness import (
    ReadinessIssueType,
    ReadinessSeverity,
    ReadinessStatus,
    SftpAccountReadiness,
    remediation_hint_for_issue,
)
from sftp_access_manager.rbac.permissions import (
    AUTHORIZED_KEY_READ,
    DRIFT_READ,
    INVENTORY_READ,
    PRINCIPAL_READ,
    RECONCILE_PLAN_READ,
)


class AdminNextStepType(StrEnum):
    """Stable advisory workflow step identifiers."""

    DESIRED_STATE_REVIEW = "desired_state_review"
    CREATE_USER = "create_user"
    ADD_GROUP_MEMBERSHIP = "add_group_membership"
    DRIFT_REVIEW = "drift_review"
    MANAGED_ROOT_CONFIGURATION = "managed_root_configuration"
    CREATE_DIRECTORY = "create_directory"
    SET_ACL = "set_acl"
    SET_DEFAULT_ACL = "set_default_acl"
    METADATA_ENTRY = "metadata_entry"
    AUTHORIZED_KEYS_REVIEW = "authorized_keys_review"
    RECONCILIATION_REVIEW = "reconciliation_review"
    APPROVAL_REVIEW = "approval_review"
    INVENTORY_REVIEW = "inventory_review"


class AdminActionType(StrEnum):
    """Stable read-only UI action identifiers."""

    OPEN_READINESS = "open_readiness"
    OPEN_RECONCILE_PLAN = "open_reconcile_plan"
    OPEN_PENDING_APPROVALS = "open_pending_approvals"
    OPEN_KEY_METADATA = "open_key_metadata"
    OPEN_USER_DETAILS = "open_user_details"
    OPEN_DRIFT_REPORT = "open_drift_report"
    OPEN_INVENTORY = "open_inventory"


@dataclass(frozen=True, slots=True)
class AdminActionDescriptor:
    """One advisory UI navigation target with no mutation behavior."""

    action_type: AdminActionType
    label: str
    route: str
    query_params: dict[str, str]
    required_permission: str
    method: str = field(default="GET", init=False)
    body_template: dict[str, object] | None = field(default=None, init=False)
    creates_state: bool = field(default=False, init=False)
    executes_linux: bool = field(default=False, init=False)
    requires_confirmation: bool = field(default=False, init=False)


@dataclass(frozen=True, slots=True)
class AdminNextStep:
    """One non-mutating operator workflow suggestion."""

    step_type: AdminNextStepType
    issue_type: ReadinessIssueType
    title: str
    description: str
    recommended_action: str
    related_user_id: str
    related_username: str
    related_scope: str | None
    severity: ReadinessSeverity
    status: ReadinessStatus
    suggested_route: str | None
    action_descriptor: AdminActionDescriptor
    creates_state: bool = field(default=False, init=False)
    executes_linux: bool = field(default=False, init=False)


@dataclass(frozen=True, slots=True)
class AdminNextSteps:
    """Advisory next steps for one managed SFTP account."""

    user_id: str
    username: str
    next_steps: tuple[AdminNextStep, ...]


@dataclass(frozen=True, slots=True)
class AdminNextStepDefinition:
    """Catalog entry for one readiness issue workflow projection."""

    step_type: AdminNextStepType
    suggested_route: str | None
    action_type: AdminActionType
    action_label: str
    required_permission: str
    query_params: tuple[tuple[str, str], ...] = ()


class WorkflowPriority(StrEnum):
    """Stable advisory dashboard priority values."""

    CRITICAL = "critical"
    HIGH = "high"
    NORMAL = "normal"
    LOW = "low"


@dataclass(frozen=True, slots=True)
class UserWorkflowSummary:
    """Lightweight workflow summary for one visible managed user."""

    user_id: str
    username: str
    overall_status: ReadinessStatus
    issue_count: int
    next_step_count: int
    top_issue_type: ReadinessIssueType | None
    top_action_type: AdminActionType | None
    priority: WorkflowPriority


@dataclass(frozen=True, slots=True)
class FleetWorkflowTotals:
    """Workflow totals for caller-visible managed users."""

    users_needing_attention: int
    users_with_pending_approvals: int
    users_with_reconciliation_needed: int
    healthy_users: int


@dataclass(frozen=True, slots=True)
class FleetWorkflowSummary:
    """Dashboard workflow totals and optionally filtered visible-user rows."""

    totals: FleetWorkflowTotals
    issue_counts: dict[ReadinessIssueType, int]
    action_counts: dict[AdminActionType, int]
    users: tuple[UserWorkflowSummary, ...]


def admin_next_steps_from_readiness(readiness: SftpAccountReadiness) -> AdminNextSteps:
    """Project unique readiness issues into read-only operator workflow guidance."""
    seen: set[ReadinessIssueType] = set()
    next_steps: list[AdminNextStep] = []
    for readiness_check in readiness.checks:
        issue_type = readiness_check.issue_type
        if issue_type is None or issue_type in seen:
            continue
        seen.add(issue_type)
        hint = readiness_check.remediation_hint or remediation_hint_for_issue(issue_type)
        definition = ADMIN_NEXT_STEP_DEFINITIONS[issue_type]
        next_steps.append(
            AdminNextStep(
                step_type=definition.step_type,
                issue_type=issue_type,
                title=hint.title,
                description=hint.description,
                recommended_action=hint.recommended_action,
                related_user_id=readiness.user_id,
                related_username=readiness.username,
                related_scope=readiness.managed_root,
                severity=readiness_check.severity,
                status=readiness_check.status,
                suggested_route=resolved_suggested_route(definition.suggested_route, readiness.user_id),
                action_descriptor=action_descriptor_for_definition(definition, readiness),
            )
        )
    return AdminNextSteps(
        user_id=readiness.user_id,
        username=readiness.username,
        next_steps=tuple(next_steps),
    )


def fleet_workflow_summary_for_assessments(
    assessments: tuple[SftpAccountReadiness, ...],
    *,
    status_filter: ReadinessStatus | None = None,
    action_type_filter: AdminActionType | None = None,
    issue_type_filter: ReadinessIssueType | None = None,
) -> FleetWorkflowSummary:
    """Return visible-fleet workflow totals and optionally filtered user rows."""
    workflow_rows = tuple(user_workflow_summary(readiness) for readiness in assessments)
    next_steps = tuple(admin_next_steps_from_readiness(readiness) for readiness in assessments)
    filtered = tuple(
        row
        for row, user_next_steps in zip(workflow_rows, next_steps, strict=True)
        if (status_filter is None or row.overall_status is status_filter)
        and (
            action_type_filter is None
            or any(
                step.action_descriptor.action_type is action_type_filter
                for step in user_next_steps.next_steps
            )
        )
        and (
            issue_type_filter is None
            or any(step.issue_type is issue_type_filter for step in user_next_steps.next_steps)
        )
    )
    return FleetWorkflowSummary(
        totals=FleetWorkflowTotals(
            users_needing_attention=sum(
                readiness.overall_status is not ReadinessStatus.HEALTHY
                for readiness in assessments
            ),
            users_with_pending_approvals=sum(
                readiness.pending_approval_count > 0
                for readiness in assessments
            ),
            users_with_reconciliation_needed=sum(
                readiness.pending_action_count > 0
                for readiness in assessments
            ),
            healthy_users=sum(
                readiness.overall_status is ReadinessStatus.HEALTHY
                for readiness in assessments
            ),
        ),
        issue_counts=count_issue_types(next_steps),
        action_counts=count_action_types(next_steps),
        users=filtered,
    )


def user_workflow_summary(readiness: SftpAccountReadiness) -> UserWorkflowSummary:
    """Project one detailed readiness assessment into a dashboard workflow row."""
    next_steps = admin_next_steps_from_readiness(readiness).next_steps
    ordered_steps = tuple(
        sorted(
            next_steps,
            key=lambda step: (
                WORKFLOW_PRIORITY_ORDER[WORKFLOW_PRIORITIES[step.issue_type]],
                step.issue_type.value,
            ),
        )
    )
    top_step = None if not ordered_steps else ordered_steps[0]
    return UserWorkflowSummary(
        user_id=readiness.user_id,
        username=readiness.username,
        overall_status=readiness.overall_status,
        issue_count=len(next_steps),
        next_step_count=len(next_steps),
        top_issue_type=None if top_step is None else top_step.issue_type,
        top_action_type=None if top_step is None else top_step.action_descriptor.action_type,
        priority=WorkflowPriority.LOW if top_step is None else WORKFLOW_PRIORITIES[top_step.issue_type],
    )


def count_issue_types(next_steps: tuple[AdminNextSteps, ...]) -> dict[ReadinessIssueType, int]:
    """Return visible-user counts for unique workflow issue types."""
    counts: dict[ReadinessIssueType, int] = {}
    for user_next_steps in next_steps:
        for issue_type in {step.issue_type for step in user_next_steps.next_steps}:
            counts[issue_type] = counts.get(issue_type, 0) + 1
    return dict(sorted(counts.items(), key=lambda item: item[0].value))


def count_action_types(next_steps: tuple[AdminNextSteps, ...]) -> dict[AdminActionType, int]:
    """Return visible-user counts for unique recommended UI action types."""
    counts: dict[AdminActionType, int] = {}
    for user_next_steps in next_steps:
        action_types = {
            step.action_descriptor.action_type
            for step in user_next_steps.next_steps
        }
        for action_type in action_types:
            counts[action_type] = counts.get(action_type, 0) + 1
    return dict(sorted(counts.items(), key=lambda item: item[0].value))


def resolved_suggested_route(route: str | None, user_id: str) -> str | None:
    """Resolve a managed-user route template without invoking it."""
    return None if route is None else route.replace("{user_id}", user_id)


def action_descriptor_for_definition(
    definition: AdminNextStepDefinition,
    readiness: SftpAccountReadiness,
) -> AdminActionDescriptor:
    """Return one deterministic GET-only UI navigation descriptor."""
    route = resolved_suggested_route(definition.suggested_route, readiness.user_id)
    if route is None:
        raise ValueError(f"admin next-step descriptor route is required: {definition.step_type.value}")
    return AdminActionDescriptor(
        action_type=definition.action_type,
        label=definition.action_label,
        route=route,
        query_params={
            key: resolve_descriptor_template(value, readiness)
            for key, value in definition.query_params
        },
        required_permission=definition.required_permission,
    )


def resolve_descriptor_template(value: str, readiness: SftpAccountReadiness) -> str:
    """Resolve supported descriptor metadata placeholders."""
    return (
        value.replace("{user_id}", readiness.user_id)
        .replace("{username}", readiness.username)
        .replace("{scope}", readiness.managed_root or "")
    )


ADMIN_NEXT_STEP_DEFINITIONS = {
    ReadinessIssueType.DESIRED_USER_DISABLED: AdminNextStepDefinition(
        step_type=AdminNextStepType.DESIRED_STATE_REVIEW,
        suggested_route="/users/{user_id}",
        action_type=AdminActionType.OPEN_USER_DETAILS,
        action_label="Open user details",
        required_permission=PRINCIPAL_READ,
    ),
    ReadinessIssueType.MISSING_USER: AdminNextStepDefinition(
        step_type=AdminNextStepType.CREATE_USER,
        suggested_route="/reconcile/plan",
        action_type=AdminActionType.OPEN_RECONCILE_PLAN,
        action_label="Open reconcile plan",
        required_permission=RECONCILE_PLAN_READ,
    ),
    ReadinessIssueType.MISSING_MEMBERSHIP: AdminNextStepDefinition(
        step_type=AdminNextStepType.ADD_GROUP_MEMBERSHIP,
        suggested_route="/reconcile/plan",
        action_type=AdminActionType.OPEN_RECONCILE_PLAN,
        action_label="Open reconcile plan",
        required_permission=RECONCILE_PLAN_READ,
    ),
    ReadinessIssueType.UNEXPECTED_MEMBERSHIP: AdminNextStepDefinition(
        step_type=AdminNextStepType.DRIFT_REVIEW,
        suggested_route="/drift-report",
        action_type=AdminActionType.OPEN_DRIFT_REPORT,
        action_label="Open drift report",
        required_permission=DRIFT_READ,
    ),
    ReadinessIssueType.MISSING_MANAGED_ROOT_CONFIGURATION: AdminNextStepDefinition(
        step_type=AdminNextStepType.MANAGED_ROOT_CONFIGURATION,
        suggested_route="/users/{user_id}",
        action_type=AdminActionType.OPEN_USER_DETAILS,
        action_label="Open user details",
        required_permission=PRINCIPAL_READ,
    ),
    ReadinessIssueType.MISSING_MANAGED_ROOT: AdminNextStepDefinition(
        step_type=AdminNextStepType.CREATE_DIRECTORY,
        suggested_route="/reconcile/plan",
        action_type=AdminActionType.OPEN_RECONCILE_PLAN,
        action_label="Open reconcile plan",
        required_permission=RECONCILE_PLAN_READ,
    ),
    ReadinessIssueType.MANAGED_ROOT_NOT_DIRECTORY: AdminNextStepDefinition(
        step_type=AdminNextStepType.DRIFT_REVIEW,
        suggested_route="/drift-report",
        action_type=AdminActionType.OPEN_DRIFT_REPORT,
        action_label="Open drift report",
        required_permission=DRIFT_READ,
    ),
    ReadinessIssueType.MANAGED_ROOT_METADATA_MISMATCH: AdminNextStepDefinition(
        step_type=AdminNextStepType.DRIFT_REVIEW,
        suggested_route="/drift-report",
        action_type=AdminActionType.OPEN_DRIFT_REPORT,
        action_label="Open drift report",
        required_permission=DRIFT_READ,
    ),
    ReadinessIssueType.UNEXPECTED_ACL: AdminNextStepDefinition(
        step_type=AdminNextStepType.DRIFT_REVIEW,
        suggested_route="/drift-report",
        action_type=AdminActionType.OPEN_DRIFT_REPORT,
        action_label="Open drift report",
        required_permission=DRIFT_READ,
    ),
    ReadinessIssueType.MISSING_ACL: AdminNextStepDefinition(
        step_type=AdminNextStepType.SET_ACL,
        suggested_route="/reconcile/plan",
        action_type=AdminActionType.OPEN_RECONCILE_PLAN,
        action_label="Open reconcile plan",
        required_permission=RECONCILE_PLAN_READ,
    ),
    ReadinessIssueType.MISSING_DEFAULT_ACL: AdminNextStepDefinition(
        step_type=AdminNextStepType.SET_DEFAULT_ACL,
        suggested_route="/reconcile/plan",
        action_type=AdminActionType.OPEN_RECONCILE_PLAN,
        action_label="Open reconcile plan",
        required_permission=RECONCILE_PLAN_READ,
    ),
    ReadinessIssueType.MISSING_KEY_METADATA: AdminNextStepDefinition(
        step_type=AdminNextStepType.METADATA_ENTRY,
        suggested_route="/users/{user_id}/authorized-keys",
        action_type=AdminActionType.OPEN_KEY_METADATA,
        action_label="Open authorized keys",
        required_permission=AUTHORIZED_KEY_READ,
    ),
    ReadinessIssueType.AUTHORIZED_KEYS_DRIFT: AdminNextStepDefinition(
        step_type=AdminNextStepType.AUTHORIZED_KEYS_REVIEW,
        suggested_route="/inventory/authorized-keys",
        action_type=AdminActionType.OPEN_INVENTORY,
        action_label="Open authorized keys inventory",
        required_permission=INVENTORY_READ,
        query_params=(("username", "{username}"),),
    ),
    ReadinessIssueType.OUTSTANDING_DRIFT: AdminNextStepDefinition(
        step_type=AdminNextStepType.DRIFT_REVIEW,
        suggested_route="/drift-report",
        action_type=AdminActionType.OPEN_DRIFT_REPORT,
        action_label="Open drift report",
        required_permission=DRIFT_READ,
    ),
    ReadinessIssueType.PENDING_RECONCILIATION: AdminNextStepDefinition(
        step_type=AdminNextStepType.RECONCILIATION_REVIEW,
        suggested_route="/reconcile/plan",
        action_type=AdminActionType.OPEN_RECONCILE_PLAN,
        action_label="Open reconcile plan",
        required_permission=RECONCILE_PLAN_READ,
    ),
    ReadinessIssueType.PENDING_APPROVAL: AdminNextStepDefinition(
        step_type=AdminNextStepType.APPROVAL_REVIEW,
        suggested_route="/users/{user_id}/readiness",
        action_type=AdminActionType.OPEN_PENDING_APPROVALS,
        action_label="Open pending approvals",
        required_permission=PRINCIPAL_READ,
    ),
    ReadinessIssueType.INVENTORY_UNAVAILABLE: AdminNextStepDefinition(
        step_type=AdminNextStepType.INVENTORY_REVIEW,
        suggested_route="/inventory/users",
        action_type=AdminActionType.OPEN_INVENTORY,
        action_label="Open inventory",
        required_permission=INVENTORY_READ,
    ),
}

WORKFLOW_PRIORITIES = {
    ReadinessIssueType.DESIRED_USER_DISABLED: WorkflowPriority.NORMAL,
    ReadinessIssueType.MISSING_USER: WorkflowPriority.CRITICAL,
    ReadinessIssueType.MISSING_MEMBERSHIP: WorkflowPriority.HIGH,
    ReadinessIssueType.UNEXPECTED_MEMBERSHIP: WorkflowPriority.NORMAL,
    ReadinessIssueType.MISSING_MANAGED_ROOT_CONFIGURATION: WorkflowPriority.CRITICAL,
    ReadinessIssueType.MISSING_MANAGED_ROOT: WorkflowPriority.CRITICAL,
    ReadinessIssueType.MANAGED_ROOT_NOT_DIRECTORY: WorkflowPriority.CRITICAL,
    ReadinessIssueType.MANAGED_ROOT_METADATA_MISMATCH: WorkflowPriority.HIGH,
    ReadinessIssueType.UNEXPECTED_ACL: WorkflowPriority.HIGH,
    ReadinessIssueType.MISSING_ACL: WorkflowPriority.HIGH,
    ReadinessIssueType.MISSING_DEFAULT_ACL: WorkflowPriority.HIGH,
    ReadinessIssueType.MISSING_KEY_METADATA: WorkflowPriority.LOW,
    ReadinessIssueType.AUTHORIZED_KEYS_DRIFT: WorkflowPriority.HIGH,
    ReadinessIssueType.OUTSTANDING_DRIFT: WorkflowPriority.HIGH,
    ReadinessIssueType.PENDING_RECONCILIATION: WorkflowPriority.NORMAL,
    ReadinessIssueType.PENDING_APPROVAL: WorkflowPriority.HIGH,
    ReadinessIssueType.INVENTORY_UNAVAILABLE: WorkflowPriority.NORMAL,
}

WORKFLOW_PRIORITY_ORDER = {
    WorkflowPriority.CRITICAL: 0,
    WorkflowPriority.HIGH: 1,
    WorkflowPriority.NORMAL: 2,
    WorkflowPriority.LOW: 3,
}
