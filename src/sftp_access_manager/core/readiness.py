"""Structured read-only readiness assessment for managed SFTP accounts."""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum

from sftp_access_manager.core.drift import DriftItem, DriftReport
from sftp_access_manager.core.reconciler import ReconcilerService
from sftp_access_manager.database.models import JobAction, User
from sftp_access_manager.database.repositories import (
    InboundAuthorizedKeyRepository,
    JobActionRepository,
    UserRepository,
)
from sftp_access_manager.linux.executor import CommandExecutionError
from sftp_access_manager.linux.inventory import LinuxInventoryError, LinuxInventoryService
from sftp_access_manager.rbac.scopes import InvalidScopeError, path_scope_contains


class ReadinessStatus(StrEnum):
    """Supported readiness outcomes."""

    HEALTHY = "healthy"
    WARNING = "warning"
    FAILED = "failed"
    UNKNOWN = "unknown"


class ReadinessSeverity(StrEnum):
    """UI-oriented importance for a readiness check."""

    INFO = "info"
    WARNING = "warning"
    ERROR = "error"


class ReadinessIssueType(StrEnum):
    """Stable machine-readable readiness issue identifiers."""

    DESIRED_USER_DISABLED = "desired_user_disabled"
    MISSING_USER = "missing_user"
    MISSING_MEMBERSHIP = "missing_membership"
    UNEXPECTED_MEMBERSHIP = "unexpected_membership"
    MISSING_MANAGED_ROOT_CONFIGURATION = "missing_managed_root_configuration"
    MISSING_MANAGED_ROOT = "missing_managed_root"
    MANAGED_ROOT_NOT_DIRECTORY = "managed_root_not_directory"
    MANAGED_ROOT_METADATA_MISMATCH = "managed_root_metadata_mismatch"
    UNEXPECTED_ACL = "unexpected_acl"
    MISSING_ACL = "missing_acl"
    MISSING_DEFAULT_ACL = "missing_default_acl"
    MISSING_KEY_METADATA = "missing_key_metadata"
    AUTHORIZED_KEYS_DRIFT = "authorized_keys_drift"
    OUTSTANDING_DRIFT = "outstanding_drift"
    PENDING_RECONCILIATION = "pending_reconciliation"
    PENDING_APPROVAL = "pending_approval"
    INVENTORY_UNAVAILABLE = "inventory_unavailable"


@dataclass(frozen=True, slots=True)
class RemediationHint:
    """Read-only UI guidance for one readiness issue."""

    issue_type: ReadinessIssueType
    title: str
    description: str
    recommended_action: str


@dataclass(frozen=True, slots=True)
class SftpAccountReadinessCheck:
    """One structured account readiness check."""

    name: str
    status: ReadinessStatus
    severity: ReadinessSeverity
    details: str
    issue_type: ReadinessIssueType | None = None
    remediation_hint: RemediationHint | None = None


@dataclass(frozen=True, slots=True)
class SftpAccountReadiness:
    """Consolidated operational readiness for one desired managed user."""

    user_id: str
    username: str
    overall_status: ReadinessStatus
    checks: tuple[SftpAccountReadinessCheck, ...]
    managed_root: str | None = None
    pending_action_count: int = 0
    pending_approval_count: int = 0


@dataclass(frozen=True, slots=True)
class SftpAccountReadinessSummary:
    """Lightweight UI-oriented readiness summary for one managed user."""

    user_id: str
    username: str
    overall_status: ReadinessStatus
    blocking_issue_count: int
    warning_count: int
    pending_action_count: int
    pending_approval_count: int
    managed_root: str | None


@dataclass(frozen=True, slots=True)
class SftpFleetReadinessCounts:
    """Readiness totals for caller-visible managed users."""

    healthy: int
    warning: int
    failed: int
    unknown: int
    issue_counts: dict[ReadinessIssueType, int]


@dataclass(frozen=True, slots=True)
class SftpFleetReadiness:
    """Filtered fleet rows plus unfiltered caller-visible readiness totals."""

    summary: SftpFleetReadinessCounts
    users: tuple[SftpAccountReadinessSummary, ...]


@dataclass(frozen=True, slots=True)
class SftpAccountReadinessRepositories:
    """Repository dependencies for account readiness aggregation."""

    users: UserRepository
    inbound_authorized_keys: InboundAuthorizedKeyRepository
    job_actions: JobActionRepository


class SftpAccountReadinessService:
    """Aggregate desired state, inventory, drift, plans, and approvals read-only."""

    def __init__(
        self,
        repositories: SftpAccountReadinessRepositories,
        inventory: LinuxInventoryService,
        *,
        managed_roots: tuple[str, ...],
    ) -> None:
        self.repositories = repositories
        self.inventory = inventory
        self.managed_roots = managed_roots

    def _default_jail(self, user: User) -> str | None:
        if (user.sftp_root_folder_id is None and user.sftp_root_folder is None
                and len(self.managed_roots) == 1 and self.inventory.managed_host is True):
            return self.managed_roots[0]
        return None

    def assess(
        self,
        user_id: str,
        *,
        drift_report: DriftReport | None,
        drift_error: str | None = None,
        linux_usernames: set[str] | None = None,
        linux_user_inventory_error: str | None = None,
        job_actions: list[JobAction] | None = None,
    ) -> SftpAccountReadiness | None:
        """Return structured readiness for one desired managed user."""
        user = self.repositories.users.get(user_id)
        if user is None:
            return None

        relevant_drift = () if drift_report is None else drift_items_for_user(user, drift_report)
        pending_action_count = reconciliation_action_count(relevant_drift, drift_error=drift_error)
        pending_approval_count = pending_approval_count_for_user(
            user,
            self.repositories.job_actions.list() if job_actions is None else job_actions,
        )
        checks = [
            check(
                "desired_user",
                ReadinessStatus.HEALTHY if user.access_enabled else ReadinessStatus.WARNING,
                "Desired managed user exists and is enabled"
                if user.access_enabled
                else "Desired managed user exists but is disabled",
                issue_type=None if user.access_enabled else ReadinessIssueType.DESIRED_USER_DISABLED,
            ),
            self._linux_user_check(
                user,
                linux_usernames=linux_usernames,
                inventory_error=linux_user_inventory_error,
            ),
            drift_check(
                "group_memberships",
                relevant_drift,
                blocking_types={"group", "group_membership"},
                drift_error=drift_error,
                healthy_details="Expected Linux group memberships are present",
                warning_details="Unexpected Linux group membership drift is present",
                failed_details="Expected Linux group membership state is incomplete",
                failed_issue_type=ReadinessIssueType.MISSING_MEMBERSHIP,
                warning_issue_type=ReadinessIssueType.UNEXPECTED_MEMBERSHIP,
            ),
            self._managed_root_configured_check(user),
            self._managed_root_inventory_check(user),
            drift_check(
                "acl",
                relevant_drift,
                blocking_types={"acl"},
                drift_error=drift_error,
                healthy_details="Expected access ACL entries match desired state",
                failed_details="Expected access ACL entries do not match desired state",
                failed_issue_type=ReadinessIssueType.MISSING_ACL,
                warning_issue_type=ReadinessIssueType.MISSING_ACL,
            ),
            drift_check(
                "default_acl",
                relevant_drift,
                blocking_types={"default_acl"},
                drift_error=drift_error,
                healthy_details="Expected default ACL entries match desired state",
                failed_details="Expected default ACL entries do not match desired state",
                failed_issue_type=ReadinessIssueType.MISSING_DEFAULT_ACL,
                warning_issue_type=ReadinessIssueType.MISSING_DEFAULT_ACL,
            ),
            self._inbound_key_metadata_check(user),
            self._authorized_keys_inventory_check(user, relevant_drift, drift_error=drift_error),
            outstanding_drift_check(relevant_drift, drift_error=drift_error),
            reconciliation_plan_check(pending_action_count, drift_error=drift_error),
            pending_approvals_check(pending_approval_count),
        ]
        return SftpAccountReadiness(
            user_id=user.id,
            username=user.username,
            overall_status=overall_status_for_checks(checks),
            checks=tuple(checks),
            managed_root=self._default_jail(user) if user.sftp_root_folder is None else user.sftp_root_folder.path,
            pending_action_count=pending_action_count,
            pending_approval_count=pending_approval_count,
        )

    def list_summaries(
        self,
        user_ids: tuple[str, ...],
        *,
        drift_report: DriftReport | None,
        drift_error: str | None = None,
        status_filter: ReadinessStatus | None = None,
        needs_attention: bool | None = None,
    ) -> SftpFleetReadiness:
        """Return filtered summary rows and totals for authorized managed users."""
        assessments = self.list_assessments(
            user_ids,
            drift_report=drift_report,
            drift_error=drift_error,
        )
        return fleet_readiness_for_assessments(
            assessments,
            status_filter=status_filter,
            needs_attention=needs_attention,
        )

    def list_assessments(
        self,
        user_ids: tuple[str, ...],
        *,
        drift_report: DriftReport | None,
        drift_error: str | None = None,
    ) -> tuple[SftpAccountReadiness, ...]:
        """Return detailed readiness for authorized users with shared inventory reads."""
        if not user_ids:
            return ()
        job_actions = self.repositories.job_actions.list()
        linux_user_inventory_error: str | None = None
        try:
            linux_usernames = {user.username for user in self.inventory.users()}
        except (LinuxInventoryError, CommandExecutionError) as exc:
            linux_usernames = None
            linux_user_inventory_error = str(exc)
        return tuple(
            readiness
            for user_id in user_ids
            if (
                readiness := self.assess(
                    user_id,
                    drift_report=drift_report,
                    drift_error=drift_error,
                    linux_usernames=linux_usernames,
                    linux_user_inventory_error=linux_user_inventory_error,
                    job_actions=job_actions,
                )
            )
            is not None
        )

    def _linux_user_check(
        self,
        user: User,
        *,
        linux_usernames: set[str] | None = None,
        inventory_error: str | None = None,
    ) -> SftpAccountReadinessCheck:
        if inventory_error is not None:
            return check(
                "linux_user",
                ReadinessStatus.UNKNOWN,
                f"Linux user inventory unavailable: {inventory_error}",
                issue_type=ReadinessIssueType.INVENTORY_UNAVAILABLE,
            )
        if linux_usernames is None:
            try:
                linux_usernames = {inventory_user.username for inventory_user in self.inventory.users()}
            except (LinuxInventoryError, CommandExecutionError) as exc:
                return check(
                    "linux_user",
                    ReadinessStatus.UNKNOWN,
                    f"Linux user inventory unavailable: {exc}",
                    issue_type=ReadinessIssueType.INVENTORY_UNAVAILABLE,
                )
        if user.username not in linux_usernames:
            return check(
                "linux_user",
                ReadinessStatus.FAILED,
                f"Linux user is missing: {user.username}",
                issue_type=ReadinessIssueType.MISSING_USER,
            )
        return check("linux_user", ReadinessStatus.HEALTHY, f"Linux user exists: {user.username}")

    def _managed_root_configured_check(self, user: User) -> SftpAccountReadinessCheck:
        if jail := self._default_jail(user):
            return check("managed_root_configured", ReadinessStatus.HEALTHY, f"Using registered jail: {jail}")
        if user.sftp_root_folder is None:
            return check(
                "managed_root_configured",
                ReadinessStatus.FAILED,
                "Managed SFTP root is not configured",
                issue_type=ReadinessIssueType.MISSING_MANAGED_ROOT_CONFIGURATION,
            )
        return check(
            "managed_root_configured",
            ReadinessStatus.HEALTHY,
            f"Managed SFTP root is configured: {user.sftp_root_folder.path}",
        )

    def _managed_root_inventory_check(self, user: User) -> SftpAccountReadinessCheck:
        if jail := self._default_jail(user):
            from sftp_access_manager.core.host_layout import HostRoot

            expected = HostRoot(jail)
            try:
                metadata = self.inventory.filesystem(jail)
            except (LinuxInventoryError, CommandExecutionError):
                return check("managed_root", ReadinessStatus.UNKNOWN, "Jail inventory unavailable",
                             issue_type=ReadinessIssueType.INVENTORY_UNAVAILABLE)
            if (metadata.file_type, metadata.owner, metadata.group, metadata.mode) != (
                    "directory", "root", expected.group, 0o750):
                return check("managed_root", ReadinessStatus.FAILED, "Registered jail metadata mismatch",
                             issue_type=ReadinessIssueType.MANAGED_ROOT_METADATA_MISMATCH)
            return check("managed_root", ReadinessStatus.HEALTHY, f"Verified registered jail: {jail}")
        folder = user.sftp_root_folder
        if folder is None:
            return check(
                "managed_root",
                ReadinessStatus.FAILED,
                "Managed SFTP root cannot be inventoried until configured",
                issue_type=ReadinessIssueType.MISSING_MANAGED_ROOT_CONFIGURATION,
            )
        try:
            directory = self.inventory.managed_directory(folder.path, managed_roots=self.managed_roots)
        except (LinuxInventoryError, CommandExecutionError) as exc:
            return check(
                "managed_root",
                ReadinessStatus.UNKNOWN,
                f"Managed SFTP root inventory unavailable: {exc}",
                issue_type=ReadinessIssueType.INVENTORY_UNAVAILABLE,
            )
        if not directory.exists or directory.metadata is None:
            return check(
                "managed_root",
                ReadinessStatus.FAILED,
                f"Managed SFTP root is missing: {folder.path}",
                issue_type=ReadinessIssueType.MISSING_MANAGED_ROOT,
            )
        if directory.metadata.file_type != "directory":
            return check(
                "managed_root",
                ReadinessStatus.FAILED,
                f"Managed SFTP root is not a directory: {folder.path}",
                issue_type=ReadinessIssueType.MANAGED_ROOT_NOT_DIRECTORY,
            )
        if directory.metadata.owner != folder.owner or directory.metadata.group != folder.group:
            return check(
                "managed_root",
                ReadinessStatus.FAILED,
                f"Managed SFTP root ownership does not match: {folder.path}",
                issue_type=ReadinessIssueType.MANAGED_ROOT_METADATA_MISMATCH,
            )
        if directory.metadata.mode != folder.mode:
            return check(
                "managed_root",
                ReadinessStatus.FAILED,
                f"Managed SFTP root mode does not match: {folder.path}",
                issue_type=ReadinessIssueType.MANAGED_ROOT_METADATA_MISMATCH,
            )
        if directory.acl_error:
            return check(
                "managed_root",
                ReadinessStatus.UNKNOWN,
                f"Managed SFTP root ACL inventory unavailable: {folder.path}",
                issue_type=ReadinessIssueType.INVENTORY_UNAVAILABLE,
            )
        return check("managed_root", ReadinessStatus.HEALTHY, f"Managed SFTP root exists with expected metadata: {folder.path}")

    def _inbound_key_metadata_check(self, user: User) -> SftpAccountReadinessCheck:
        keys = [key for key in self.repositories.inbound_authorized_keys.list_for_user(user.id) if key.authorized]
        if not keys:
            return check(
                "inbound_key_metadata",
                ReadinessStatus.WARNING,
                "No enabled inbound SSH key metadata is configured",
                issue_type=ReadinessIssueType.MISSING_KEY_METADATA,
            )
        return check("inbound_key_metadata", ReadinessStatus.HEALTHY, f"Enabled inbound SSH key metadata records: {len(keys)}")

    def _authorized_keys_inventory_check(
        self,
        user: User,
        relevant_drift: tuple[DriftItem, ...],
        *,
        drift_error: str | None,
    ) -> SftpAccountReadinessCheck:
        keys = [key for key in self.repositories.inbound_authorized_keys.list_for_user(user.id) if key.authorized]
        if not keys:
            return check(
                "authorized_keys_inventory",
                ReadinessStatus.WARNING,
                "authorized_keys matching is not required until inbound key metadata is configured",
                issue_type=ReadinessIssueType.MISSING_KEY_METADATA,
            )
        if drift_error is not None:
            return check(
                "authorized_keys_inventory",
                ReadinessStatus.UNKNOWN,
                f"authorized_keys inventory state is unavailable: {drift_error}",
                issue_type=ReadinessIssueType.INVENTORY_UNAVAILABLE,
            )
        key_drift = tuple(item for item in relevant_drift if item.resource_type == "authorized_keys")
        if any(item.severity == "high" for item in key_drift):
            return check(
                "authorized_keys_inventory",
                ReadinessStatus.FAILED,
                "authorized_keys does not match inbound key metadata",
                issue_type=ReadinessIssueType.AUTHORIZED_KEYS_DRIFT,
            )
        if key_drift:
            return check(
                "authorized_keys_inventory",
                ReadinessStatus.WARNING,
                "authorized_keys contains unmanaged entries",
                issue_type=ReadinessIssueType.AUTHORIZED_KEYS_DRIFT,
            )
        return check("authorized_keys_inventory", ReadinessStatus.HEALTHY, "authorized_keys matches inbound key metadata")


def check(
    name: str,
    status: ReadinessStatus,
    details: str,
    *,
    issue_type: ReadinessIssueType | None = None,
) -> SftpAccountReadinessCheck:
    """Build one readiness check with severity derived from status."""
    severity = {
        ReadinessStatus.HEALTHY: ReadinessSeverity.INFO,
        ReadinessStatus.WARNING: ReadinessSeverity.WARNING,
        ReadinessStatus.FAILED: ReadinessSeverity.ERROR,
        ReadinessStatus.UNKNOWN: ReadinessSeverity.WARNING,
    }[status]
    if status is ReadinessStatus.HEALTHY:
        issue_type = None
    elif issue_type is None:
        raise ValueError(f"non-healthy readiness check requires issue type: {name}")
    return SftpAccountReadinessCheck(
        name=name,
        status=status,
        severity=severity,
        details=details,
        issue_type=issue_type,
        remediation_hint=None if issue_type is None else remediation_hint_for_issue(issue_type),
    )


def drift_check(
    name: str,
    relevant_drift: tuple[DriftItem, ...],
    *,
    blocking_types: set[str],
    drift_error: str | None,
    healthy_details: str,
    failed_details: str,
    warning_details: str | None = None,
    failed_issue_type: ReadinessIssueType,
    warning_issue_type: ReadinessIssueType,
) -> SftpAccountReadinessCheck:
    """Summarize drift items for one readiness dimension."""
    if drift_error is not None:
        return check(
            name,
            ReadinessStatus.UNKNOWN,
            f"Drift state is unavailable: {drift_error}",
            issue_type=ReadinessIssueType.INVENTORY_UNAVAILABLE,
        )
    matching = tuple(item for item in relevant_drift if item.resource_type in blocking_types)
    if name in {"acl", "default_acl"}:
        unexpected = next((item for item in matching if item.desired_state.get("present") is False), None)
        if unexpected:
            return check(
                name,
                ReadinessStatus.FAILED,
                "A managed group has an ACL entry without a corresponding permission grant",
                issue_type=ReadinessIssueType.UNEXPECTED_ACL,
            )
        if any(item.resource_type == "acl_inventory" for item in relevant_drift) and not matching:
            return check(name, ReadinessStatus.UNKNOWN, "ACL inventory unavailable",
                         issue_type=ReadinessIssueType.INVENTORY_UNAVAILABLE)
    if any(item.severity == "high" for item in matching):
        return check(name, ReadinessStatus.FAILED, failed_details, issue_type=failed_issue_type)
    if matching:
        return check(name, ReadinessStatus.WARNING, warning_details or failed_details, issue_type=warning_issue_type)
    return check(name, ReadinessStatus.HEALTHY, healthy_details)


def outstanding_drift_check(
    relevant_drift: tuple[DriftItem, ...],
    *,
    drift_error: str | None,
) -> SftpAccountReadinessCheck:
    """Summarize all user-relevant drift."""
    if drift_error is not None:
        return check(
            "outstanding_drift",
            ReadinessStatus.UNKNOWN,
            f"Drift state is unavailable: {drift_error}",
            issue_type=ReadinessIssueType.INVENTORY_UNAVAILABLE,
        )
    if any(item.severity == "high" for item in relevant_drift):
        return check(
            "outstanding_drift",
            ReadinessStatus.FAILED,
            f"Blocking drift findings: {len(relevant_drift)}",
            issue_type=ReadinessIssueType.OUTSTANDING_DRIFT,
        )
    if relevant_drift:
        return check(
            "outstanding_drift",
            ReadinessStatus.WARNING,
            f"Non-blocking drift findings: {len(relevant_drift)}",
            issue_type=ReadinessIssueType.OUTSTANDING_DRIFT,
        )
    return check("outstanding_drift", ReadinessStatus.HEALTHY, "No outstanding drift findings")


def reconciliation_action_count(
    relevant_drift: tuple[DriftItem, ...],
    *,
    drift_error: str | None,
) -> int:
    """Return the count of planned reconciliation actions for user-relevant drift."""
    if drift_error is not None:
        return 0
    plan = ReconcilerService().plan_from_drift_report(DriftReport(items=relevant_drift))
    return len(plan.actions)


def reconciliation_plan_check(
    pending_action_count: int,
    *,
    drift_error: str | None,
) -> SftpAccountReadinessCheck:
    """Summarize planned reconciliation actions for user-relevant drift."""
    if drift_error is not None:
        return check(
            "reconciliation_plan",
            ReadinessStatus.UNKNOWN,
            f"Reconciliation plan is unavailable: {drift_error}",
            issue_type=ReadinessIssueType.INVENTORY_UNAVAILABLE,
        )
    if pending_action_count:
        return check(
            "reconciliation_plan",
            ReadinessStatus.WARNING,
            f"Pending reconciliation actions: {pending_action_count}",
            issue_type=ReadinessIssueType.PENDING_RECONCILIATION,
        )
    return check("reconciliation_plan", ReadinessStatus.HEALTHY, "No pending reconciliation actions")


def pending_approval_count_for_user(user: User, actions: list[JobAction]) -> int:
    """Return the count of persisted pending approvals affecting one managed user."""
    return len(
        [
        action
        for action in actions
        if action.approval_required
        and not action.approved
        and action.apply_status == "pending"
        and job_action_affects_user(action, user)
        ]
    )


def pending_approvals_check(pending_approval_count: int) -> SftpAccountReadinessCheck:
    """Summarize persisted pending approvals affecting one managed user."""
    if pending_approval_count:
        return check(
            "pending_approvals",
            ReadinessStatus.WARNING,
            f"Pending approvals affecting this user: {pending_approval_count}",
            issue_type=ReadinessIssueType.PENDING_APPROVAL,
        )
    return check("pending_approvals", ReadinessStatus.HEALTHY, "No pending approvals affecting this user")


def drift_items_for_user(user: User, report: DriftReport) -> tuple[DriftItem, ...]:
    """Return findings that directly affect one user's expected operation."""
    role_ids = {role.id for role in user.roles}
    role_groups = {role.linux_group for role in user.roles}
    represented_paths = user_represented_paths(user)
    items: list[DriftItem] = []
    for item in report.items:
        desired_username = item.desired_state.get("username")
        desired_path = item.desired_state.get("path")
        if item.resource_id == user.id:
            items.append(item)
        elif item.resource_type == "group" and item.resource_id in role_ids:
            items.append(item)
        elif (
            item.resource_type in {"acl", "default_acl"}
            and item.desired_state.get("present") is False
            and item.desired_state.get("group") in role_groups
        ):
            items.append(item)
        elif desired_username == user.username:
            items.append(item)
        elif isinstance(desired_path, str) and any(path_scope_contains(path, desired_path) for path in represented_paths):
            items.append(item)
    return tuple(items)


def user_represented_paths(user: User) -> tuple[str, ...]:
    """Return desired filesystem paths represented by one managed user."""
    paths = {
        grant.folder.path
        for role in user.roles
        for grant in role.permission_grants if grant.access_enabled
    }
    if user.sftp_root_folder is not None:
        paths.add(user.sftp_root_folder.path)
    return tuple(sorted(paths))


def job_action_affects_user(action: JobAction, user: User) -> bool:
    """Return whether persisted review metadata associates an action with a user."""
    if action.resource_id in {user.id, user.username}:
        return True
    if action.resource_id is not None and (
        action.resource_id.startswith(f"{user.id}:") or action.resource_id.startswith(f"{user.username}:")
    ):
        return True
    if action.resource_scope is None:
        return False
    try:
        return any(
            path_scope_contains(path, action.resource_scope) or path_scope_contains(action.resource_scope, path)
            for path in user_represented_paths(user)
        )
    except InvalidScopeError:
        return False


def overall_status_for_checks(checks: list[SftpAccountReadinessCheck]) -> ReadinessStatus:
    """Return overall readiness using blocking-first precedence."""
    statuses = {item.status for item in checks}
    if ReadinessStatus.FAILED in statuses:
        return ReadinessStatus.FAILED
    if ReadinessStatus.UNKNOWN in statuses:
        return ReadinessStatus.UNKNOWN
    if ReadinessStatus.WARNING in statuses:
        return ReadinessStatus.WARNING
    return ReadinessStatus.HEALTHY


def readiness_summary(readiness: SftpAccountReadiness) -> SftpAccountReadinessSummary:
    """Project a detailed readiness assessment into one fleet summary row."""
    return SftpAccountReadinessSummary(
        user_id=readiness.user_id,
        username=readiness.username,
        overall_status=readiness.overall_status,
        blocking_issue_count=sum(item.status is ReadinessStatus.FAILED for item in readiness.checks),
        warning_count=sum(item.status is ReadinessStatus.WARNING for item in readiness.checks),
        pending_action_count=readiness.pending_action_count,
        pending_approval_count=readiness.pending_approval_count,
        managed_root=readiness.managed_root,
    )


def fleet_readiness_for_assessments(
    assessments: tuple[SftpAccountReadiness, ...],
    *,
    status_filter: ReadinessStatus | None = None,
    needs_attention: bool | None = None,
) -> SftpFleetReadiness:
    """Return fleet totals and optionally filtered rows from detailed assessments."""
    summaries = tuple(readiness_summary(item) for item in assessments)
    filtered = tuple(
        item
        for item in summaries
        if (status_filter is None or item.overall_status is status_filter)
        and (needs_attention is None or (item.overall_status is not ReadinessStatus.HEALTHY) is needs_attention)
    )
    return SftpFleetReadiness(
        summary=SftpFleetReadinessCounts(
            healthy=sum(item.overall_status is ReadinessStatus.HEALTHY for item in summaries),
            warning=sum(item.overall_status is ReadinessStatus.WARNING for item in summaries),
            failed=sum(item.overall_status is ReadinessStatus.FAILED for item in summaries),
            unknown=sum(item.overall_status is ReadinessStatus.UNKNOWN for item in summaries),
            issue_counts=issue_counts_for_assessments(assessments),
        ),
        users=filtered,
    )


def issue_counts_for_assessments(
    assessments: tuple[SftpAccountReadiness, ...],
) -> dict[ReadinessIssueType, int]:
    """Return visible-user counts for each unique issue type."""
    counts: dict[ReadinessIssueType, int] = {}
    for readiness in assessments:
        user_issue_types = {item.issue_type for item in readiness.checks if item.issue_type is not None}
        for issue_type in user_issue_types:
            counts[issue_type] = counts.get(issue_type, 0) + 1
    return dict(sorted(counts.items(), key=lambda item: item[0].value))


def remediation_hint_for_issue(issue_type: ReadinessIssueType) -> RemediationHint:
    """Return read-only management-plane guidance for one stable issue code."""
    return REMEDIATION_HINTS[issue_type]


REMEDIATION_HINTS = {
    ReadinessIssueType.DESIRED_USER_DISABLED: RemediationHint(
        issue_type=ReadinessIssueType.DESIRED_USER_DISABLED,
        title="Managed user disabled",
        description="The desired managed account is disabled.",
        recommended_action="Review desired account state and enable the managed user if access is expected.",
    ),
    ReadinessIssueType.MISSING_USER: RemediationHint(
        issue_type=ReadinessIssueType.MISSING_USER,
        title="Managed user missing",
        description="The desired managed account is absent from user inventory.",
        recommended_action="Generate a reconcile plan and review the create_user action for approval.",
    ),
    ReadinessIssueType.MISSING_MEMBERSHIP: RemediationHint(
        issue_type=ReadinessIssueType.MISSING_MEMBERSHIP,
        title="Expected membership missing",
        description="An expected access-role membership is absent from inventory.",
        recommended_action="Generate a reconcile plan and review the add_group_membership action for approval.",
    ),
    ReadinessIssueType.UNEXPECTED_MEMBERSHIP: RemediationHint(
        issue_type=ReadinessIssueType.UNEXPECTED_MEMBERSHIP,
        title="Unexpected membership present",
        description="Inventory includes an access-role membership not represented in desired state.",
        recommended_action="Generate a reconcile plan and review the remove_user_from_group action for approval.",
    ),
    ReadinessIssueType.MISSING_MANAGED_ROOT_CONFIGURATION: RemediationHint(
        issue_type=ReadinessIssueType.MISSING_MANAGED_ROOT_CONFIGURATION,
        title="Managed root not configured",
        description="The managed account has no desired SFTP root folder link.",
        recommended_action="Configure a managed SFTP root folder in desired state and refresh readiness.",
    ),
    ReadinessIssueType.MISSING_MANAGED_ROOT: RemediationHint(
        issue_type=ReadinessIssueType.MISSING_MANAGED_ROOT,
        title="Managed root missing",
        description="The configured SFTP root does not exist.",
        recommended_action="Generate a reconcile plan and review the create_directory action for approval.",
    ),
    ReadinessIssueType.MANAGED_ROOT_NOT_DIRECTORY: RemediationHint(
        issue_type=ReadinessIssueType.MANAGED_ROOT_NOT_DIRECTORY,
        title="Managed root is not a directory",
        description="The configured SFTP root exists but is not a directory.",
        recommended_action="Review the drift finding. Destructive replacement is not automated.",
    ),
    ReadinessIssueType.MANAGED_ROOT_METADATA_MISMATCH: RemediationHint(
        issue_type=ReadinessIssueType.MANAGED_ROOT_METADATA_MISMATCH,
        title="Managed root metadata mismatch",
        description="The configured SFTP root ownership or mode does not match desired state.",
        recommended_action="Review desired root metadata and the drift finding. Automated metadata repair is not supported.",
    ),
    ReadinessIssueType.UNEXPECTED_ACL: RemediationHint(
        issue_type=ReadinessIssueType.UNEXPECTED_ACL,
        title="Unexpected group ACL",
        description="A managed Linux group has an ACL entry without a matching grant.",
        recommended_action="Verify the source of the ACL before approving its removal in the reconciliation plan.",
    ),
    ReadinessIssueType.MISSING_ACL: RemediationHint(
        issue_type=ReadinessIssueType.MISSING_ACL,
        title="Access ACL missing or mismatched",
        description="An expected access ACL entry does not match desired state.",
        recommended_action="Generate a reconcile plan and review the set_acl action for approval.",
    ),
    ReadinessIssueType.MISSING_DEFAULT_ACL: RemediationHint(
        issue_type=ReadinessIssueType.MISSING_DEFAULT_ACL,
        title="Default ACL missing or mismatched",
        description="An expected default ACL entry does not match desired state.",
        recommended_action="Generate a reconcile plan and review the set_default_acl action for approval.",
    ),
    ReadinessIssueType.MISSING_KEY_METADATA: RemediationHint(
        issue_type=ReadinessIssueType.MISSING_KEY_METADATA,
        title="Inbound key metadata missing",
        description="No enabled inbound SSH key metadata is configured for the managed account.",
        recommended_action="Add approved inbound public-key metadata if this account should accept inbound access.",
    ),
    ReadinessIssueType.AUTHORIZED_KEYS_DRIFT: RemediationHint(
        issue_type=ReadinessIssueType.AUTHORIZED_KEYS_DRIFT,
        title="authorized_keys drift detected",
        description="Read-only authorized_keys inventory does not match inbound key metadata.",
        recommended_action="Generate a reconcile plan and review the authorized_keys action for approval.",
    ),
    ReadinessIssueType.OUTSTANDING_DRIFT: RemediationHint(
        issue_type=ReadinessIssueType.OUTSTANDING_DRIFT,
        title="Outstanding drift detected",
        description="Desired state and read-only inventory contain unresolved differences.",
        recommended_action="Review detailed drift findings and generate a reconcile plan for supported actions.",
    ),
    ReadinessIssueType.PENDING_RECONCILIATION: RemediationHint(
        issue_type=ReadinessIssueType.PENDING_RECONCILIATION,
        title="Reconciliation actions available",
        description="Supported drift findings can be represented as planned reconciliation actions.",
        recommended_action="Generate and review a reconcile plan. Planning does not approve or execute actions.",
    ),
    ReadinessIssueType.PENDING_APPROVAL: RemediationHint(
        issue_type=ReadinessIssueType.PENDING_APPROVAL,
        title="Approval pending",
        description="Persisted job actions affecting this account are waiting for approval.",
        recommended_action="Review the pending job actions and record approval decisions separately from execution.",
    ),
    ReadinessIssueType.INVENTORY_UNAVAILABLE: RemediationHint(
        issue_type=ReadinessIssueType.INVENTORY_UNAVAILABLE,
        title="Inventory unavailable",
        description="Read-only inventory visibility is insufficient to determine readiness.",
        recommended_action="Restore read-only inventory visibility and refresh the readiness assessment.",
    ),
}
