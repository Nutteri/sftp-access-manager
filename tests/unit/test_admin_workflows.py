"""Unit tests for read-only administrative workflow guidance."""

from __future__ import annotations

import pytest

from sftp_access_manager.core.admin_workflows import (
    ADMIN_NEXT_STEP_DEFINITIONS,
    AdminActionType,
    AdminNextStepType,
    WorkflowPriority,
    admin_next_steps_from_readiness,
    fleet_workflow_summary_for_assessments,
)
from sftp_access_manager.core.readiness import (
    ReadinessIssueType,
    ReadinessStatus,
    SftpAccountReadiness,
    check,
)
from sftp_access_manager.api.rbac_route_inventory import RBAC_ROUTE_INVENTORY, RouteClassification
from sftp_access_manager.rbac.permissions import AUTHORIZED_KEY_READ, PRINCIPAL_READ, RECONCILE_PLAN_READ


@pytest.mark.parametrize(
    ("issue_type", "expected_step_type", "expected_route", "expected_action_type", "required_permission"),
    [
        (
            ReadinessIssueType.MISSING_USER,
            AdminNextStepType.CREATE_USER,
            "/reconcile/plan",
            AdminActionType.OPEN_RECONCILE_PLAN,
            RECONCILE_PLAN_READ,
        ),
        (
            ReadinessIssueType.MISSING_MANAGED_ROOT,
            AdminNextStepType.CREATE_DIRECTORY,
            "/reconcile/plan",
            AdminActionType.OPEN_RECONCILE_PLAN,
            RECONCILE_PLAN_READ,
        ),
        (
            ReadinessIssueType.MISSING_ACL,
            AdminNextStepType.SET_ACL,
            "/reconcile/plan",
            AdminActionType.OPEN_RECONCILE_PLAN,
            RECONCILE_PLAN_READ,
        ),
        (
            ReadinessIssueType.MISSING_DEFAULT_ACL,
            AdminNextStepType.SET_DEFAULT_ACL,
            "/reconcile/plan",
            AdminActionType.OPEN_RECONCILE_PLAN,
            RECONCILE_PLAN_READ,
        ),
        (
            ReadinessIssueType.MISSING_KEY_METADATA,
            AdminNextStepType.METADATA_ENTRY,
            "/users/alice-id/authorized-keys",
            AdminActionType.OPEN_KEY_METADATA,
            AUTHORIZED_KEY_READ,
        ),
        (
            ReadinessIssueType.PENDING_APPROVAL,
            AdminNextStepType.APPROVAL_REVIEW,
            "/users/alice-id/readiness",
            AdminActionType.OPEN_PENDING_APPROVALS,
            PRINCIPAL_READ,
        ),
    ],
)
def test_readiness_issue_projects_expected_advisory_step(
    issue_type: ReadinessIssueType,
    expected_step_type: AdminNextStepType,
    expected_route: str,
    expected_action_type: AdminActionType,
    required_permission: str,
) -> None:
    steps = admin_next_steps_from_readiness(readiness_with_issue(issue_type))

    assert len(steps.next_steps) == 1
    step = steps.next_steps[0]
    assert step.step_type is expected_step_type
    assert step.issue_type is issue_type
    assert step.related_user_id == "alice-id"
    assert step.related_username == "alice"
    assert step.related_scope == "/sftp/alice"
    assert step.suggested_route == expected_route
    assert step.creates_state is False
    assert step.executes_linux is False
    assert step.action_descriptor.action_type is expected_action_type
    assert step.action_descriptor.route == expected_route
    assert step.action_descriptor.required_permission == required_permission
    assert step.action_descriptor.method == "GET"
    assert step.action_descriptor.body_template is None
    assert step.action_descriptor.creates_state is False
    assert step.action_descriptor.executes_linux is False
    assert step.action_descriptor.requires_confirmation is False


def test_healthy_readiness_projects_no_next_steps() -> None:
    readiness = SftpAccountReadiness(
        user_id="alice-id",
        username="alice",
        overall_status=ReadinessStatus.HEALTHY,
        checks=(check("linux_user", ReadinessStatus.HEALTHY, "Linux user exists"),),
        managed_root="/sftp/alice",
    )

    assert admin_next_steps_from_readiness(readiness).next_steps == ()


def test_duplicate_issue_type_projects_one_grouped_step() -> None:
    readiness = SftpAccountReadiness(
        user_id="alice-id",
        username="alice",
        overall_status=ReadinessStatus.WARNING,
        checks=(
            check(
                "inbound_key_metadata",
                ReadinessStatus.WARNING,
                "No key metadata",
                issue_type=ReadinessIssueType.MISSING_KEY_METADATA,
            ),
            check(
                "authorized_keys_inventory",
                ReadinessStatus.WARNING,
                "No key metadata",
                issue_type=ReadinessIssueType.MISSING_KEY_METADATA,
            ),
        ),
        managed_root="/sftp/alice",
    )

    steps = admin_next_steps_from_readiness(readiness)

    assert [item.issue_type for item in steps.next_steps] == [ReadinessIssueType.MISSING_KEY_METADATA]


def test_every_readiness_issue_has_an_advisory_workflow_definition() -> None:
    assert set(ADMIN_NEXT_STEP_DEFINITIONS) == set(ReadinessIssueType)


def test_every_descriptor_points_to_existing_protected_get_route() -> None:
    protected_get_routes = {
        entry.path
        for entry in RBAC_ROUTE_INVENTORY
        if entry.method == "GET" and entry.classification is RouteClassification.PROTECTED
    }

    assert {
        definition.suggested_route
        for definition in ADMIN_NEXT_STEP_DEFINITIONS.values()
    }.issubset(protected_get_routes)


def test_authorized_keys_inventory_descriptor_includes_username_query_param() -> None:
    steps = admin_next_steps_from_readiness(readiness_with_issue(ReadinessIssueType.AUTHORIZED_KEYS_DRIFT))

    assert steps.next_steps[0].action_descriptor.query_params == {"username": "alice"}


def test_healthy_fleet_workflow_summary_contains_no_recommendations() -> None:
    summary = fleet_workflow_summary_for_assessments((healthy_readiness("alice"), healthy_readiness("bob")))

    assert summary.totals.healthy_users == 2
    assert summary.totals.users_needing_attention == 0
    assert summary.issue_counts == {}
    assert summary.action_counts == {}
    assert [item.username for item in summary.users] == ["alice", "bob"]
    assert all(item.next_step_count == 0 for item in summary.users)


def test_fleet_workflow_summary_counts_visible_users_per_unique_issue_and_action() -> None:
    summary = fleet_workflow_summary_for_assessments(
        (
            readiness_with_issues(
                "alice",
                (
                    ReadinessIssueType.MISSING_USER,
                    ReadinessIssueType.PENDING_RECONCILIATION,
                    ReadinessIssueType.PENDING_APPROVAL,
                ),
                pending_action_count=2,
                pending_approval_count=1,
            ),
            readiness_with_issues("bob", (ReadinessIssueType.MISSING_KEY_METADATA,)),
        )
    )

    assert summary.totals.users_needing_attention == 2
    assert summary.totals.users_with_pending_approvals == 1
    assert summary.totals.users_with_reconciliation_needed == 1
    assert summary.totals.healthy_users == 0
    assert summary.issue_counts == {
        ReadinessIssueType.MISSING_KEY_METADATA: 1,
        ReadinessIssueType.MISSING_USER: 1,
        ReadinessIssueType.PENDING_APPROVAL: 1,
        ReadinessIssueType.PENDING_RECONCILIATION: 1,
    }
    assert summary.action_counts == {
        AdminActionType.OPEN_KEY_METADATA: 1,
        AdminActionType.OPEN_PENDING_APPROVALS: 1,
        AdminActionType.OPEN_RECONCILE_PLAN: 1,
    }
    assert summary.users[0].top_issue_type is ReadinessIssueType.MISSING_USER
    assert summary.users[0].top_action_type is AdminActionType.OPEN_RECONCILE_PLAN
    assert summary.users[0].priority is WorkflowPriority.CRITICAL


@pytest.mark.parametrize(
    ("filter_name", "filter_value", "expected_username"),
    [
        ("status_filter", ReadinessStatus.WARNING, "bob"),
        ("action_type_filter", AdminActionType.OPEN_KEY_METADATA, "bob"),
        ("issue_type_filter", ReadinessIssueType.MISSING_USER, "alice"),
    ],
)
def test_fleet_workflow_filters_rows_but_keep_visible_totals(
    filter_name: str,
    filter_value: object,
    expected_username: str,
) -> None:
    assessments = (
        readiness_with_issues("alice", (ReadinessIssueType.MISSING_USER,), status=ReadinessStatus.FAILED),
        readiness_with_issues("bob", (ReadinessIssueType.MISSING_KEY_METADATA,)),
    )

    summary = fleet_workflow_summary_for_assessments(assessments, **{filter_name: filter_value})

    assert [item.username for item in summary.users] == [expected_username]
    assert summary.totals.users_needing_attention == 2


@pytest.mark.parametrize(
    ("issue_type", "expected_priority"),
    [
        (ReadinessIssueType.MISSING_USER, WorkflowPriority.CRITICAL),
        (ReadinessIssueType.MISSING_MANAGED_ROOT, WorkflowPriority.CRITICAL),
        (ReadinessIssueType.MISSING_ACL, WorkflowPriority.HIGH),
        (ReadinessIssueType.PENDING_APPROVAL, WorkflowPriority.HIGH),
        (ReadinessIssueType.PENDING_RECONCILIATION, WorkflowPriority.NORMAL),
        (ReadinessIssueType.MISSING_KEY_METADATA, WorkflowPriority.LOW),
    ],
)
def test_fleet_workflow_priority_mapping(
    issue_type: ReadinessIssueType,
    expected_priority: WorkflowPriority,
) -> None:
    summary = fleet_workflow_summary_for_assessments((readiness_with_issue(issue_type),))

    assert summary.users[0].priority is expected_priority


def readiness_with_issue(issue_type: ReadinessIssueType) -> SftpAccountReadiness:
    """Return one non-healthy readiness assessment for projection tests."""
    return readiness_with_issues("alice", (issue_type,))


def healthy_readiness(username: str) -> SftpAccountReadiness:
    """Return one healthy workflow assessment."""
    return SftpAccountReadiness(
        user_id=f"{username}-id",
        username=username,
        overall_status=ReadinessStatus.HEALTHY,
        checks=(check("healthy", ReadinessStatus.HEALTHY, "Healthy"),),
        managed_root=f"/sftp/{username}",
    )


def readiness_with_issues(
    username: str,
    issue_types: tuple[ReadinessIssueType, ...],
    *,
    status: ReadinessStatus = ReadinessStatus.WARNING,
    pending_action_count: int = 0,
    pending_approval_count: int = 0,
) -> SftpAccountReadiness:
    """Return one non-healthy workflow assessment."""
    return SftpAccountReadiness(
        user_id=f"{username}-id",
        username=username,
        overall_status=status,
        checks=tuple(
            check(
                f"test_check_{index}",
                status,
                "Test readiness issue",
                issue_type=issue_type,
            )
            for index, issue_type in enumerate(issue_types)
        ),
        managed_root=f"/sftp/{username}",
        pending_action_count=pending_action_count,
        pending_approval_count=pending_approval_count,
    )
