"""Application services for management workflows."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from sftp_access_manager.config.settings import Settings, get_settings
from sftp_access_manager.core.admin_workflows import (
    AdminActionType,
    AdminNextSteps,
    FleetWorkflowSummary,
    admin_next_steps_from_readiness,
    fleet_workflow_summary_for_assessments,
)
from sftp_access_manager.core.drift import (
    DriftDetectionService, DriftReport, DriftRepositories, ProjectedGrant, acl_drift_item, default_acl_drift_item, unexpected_acl_item,
)
from sftp_access_manager.core.effective_access import strongest_grants
from sftp_access_manager.core.filesystem_access import Assessment, FilesystemVerification
from sftp_access_manager.core.access_checks import verify_reconciled_access
from sqlalchemy.orm import Session
from sftp_access_manager.core.models import ActionPlan
from sftp_access_manager.core.models.permission_grant import Permission
from sftp_access_manager.core.readiness import (
    ReadinessIssueType,
    ReadinessStatus,
    SftpAccountReadiness,
    SftpFleetReadiness,
    SftpAccountReadinessRepositories,
    SftpAccountReadinessService,
    drift_items_for_user,
)
from sftp_access_manager.core.reconciler import ReconcilerService
from sftp_access_manager.core.workflow_events import (
    UserWorkflowTimeline,
    workflow_event_type_from_value,
    workflow_timeline_for_user,
)
from sftp_access_manager.database.repositories import (
    AuditEventRepository,
    FolderRepository,
    InboundAuthorizedKeyRepository,
    JobActionRepository,
    PermissionGrantRepository,
    RoleRepository,
    ServiceAccountIdentityKeyRepository,
    UserRepository,
)
from sftp_access_manager.database.models import Folder, InboundAuthorizedKey, Job, Role, ServiceAccountIdentityKey, User
from sftp_access_manager.linux.executor import (
    AUTHORIZED_KEYS_READ_COMMAND_ALLOWLIST,
    AuthorizedKeysReadOnlyExecutor,
    CommandExecutionError,
    DryRunCommandExecutor,
    RealCommandExecutor,
)
from sftp_access_manager.linux.inventory import (
    FilesystemMetadata,
    AuthorizedKeysInventory,
    LinuxGroupInventory,
    LinuxInventoryError,
    MissingInventoryPath,
    LinuxInventoryService,
    LinuxUserInventory,
    ManagedDirectoryInventory,
    PosixAclEntry,
    SelinuxInventory,
)


class ReadOnlyManagementError(Exception):
    """Raised when a read-only management query cannot be completed."""


class SshKeyManagementError(Exception):
    """Raised when SSH key management cannot be completed."""


class SshKeyDuplicateError(SshKeyManagementError):
    """Raised when an SSH key already exists for a managed user."""


class SshKeyNotFoundError(SshKeyManagementError):
    """Raised when a user or SSH key does not exist."""


@dataclass(frozen=True, slots=True)
class ManagedSftpRootInventory:
    """Desired user root identity with current read-only directory state."""

    user_id: str
    username: str
    folder_id: str
    directory: ManagedDirectoryInventory


@dataclass(frozen=True, slots=True)
class ReadOnlyManagementRepositories:
    """Repository dependencies for read-only management services."""

    users: UserRepository
    roles: RoleRepository
    folders: FolderRepository
    permission_grants: PermissionGrantRepository
    inbound_authorized_keys: InboundAuthorizedKeyRepository | None = None
    job_actions: JobActionRepository | None = None
    audit_events: AuditEventRepository | None = None


@dataclass(frozen=True, slots=True)
class SshKeyManagementRepositories:
    """Repository dependencies for SSH key management."""

    users: UserRepository
    inbound_authorized_keys: InboundAuthorizedKeyRepository
    service_account_identity_keys: ServiceAccountIdentityKeyRepository


class ReadOnlyManagementService:
    """Approved application service for inventory, drift, and reconciliation planning."""

    def __init__(
        self,
        repositories: ReadOnlyManagementRepositories,
        *,
        settings: Settings | None = None,
        inventory_executor: Any | None = None,
        managed_root: str = "/srv/sftp",
        expected_selinux_context: str | None = None,
    ) -> None:
        self.repositories = repositories
        self.settings = settings or get_settings()
        self.inventory_executor = inventory_executor
        self.inventory = create_linux_inventory_service(
            self.settings,
            inventory_executor=inventory_executor,
        )
        self.managed_root = managed_root
        self.expected_selinux_context = expected_selinux_context

    def get_inventory_users(self) -> tuple[LinuxUserInventory, ...]:
        """Return read-only Linux user inventory."""
        try:
            return self.inventory.users()
        except (LinuxInventoryError, CommandExecutionError) as exc:
            raise ReadOnlyManagementError(str(exc)) from exc

    def get_inventory_groups(self) -> tuple[LinuxGroupInventory, ...]:
        """Return read-only Linux group inventory."""
        try:
            return self.inventory.groups()
        except (LinuxInventoryError, CommandExecutionError) as exc:
            raise ReadOnlyManagementError(str(exc)) from exc

    def get_inventory_filesystem(self, path: str | None = None) -> FilesystemMetadata:
        """Return read-only filesystem metadata."""
        try:
            return self.inventory.filesystem(path or self.managed_root)
        except (LinuxInventoryError, CommandExecutionError) as exc:
            raise ReadOnlyManagementError(str(exc)) from exc

    def health_metadata(self, path: str) -> FilesystemMetadata | None:
        """Only explicit absence is evidence of a missing directory."""
        try:
            return self.inventory.filesystem(path)
        except MissingInventoryPath:
            return None
        except (LinuxInventoryError, CommandExecutionError) as exc:
            raise ReadOnlyManagementError("Metadata unavailable") from exc

    def require_provisioning_parent(self, path: str) -> None:
        from sftp_access_manager.core.provisioning_parent import require_parent
        require_parent(self.inventory, self.managed_root, path)

    def directory_present(self, path: str) -> bool:
        """Only explicit ENOENT permits planning a new directory."""
        try:
            metadata = self.inventory.filesystem(path)
        except MissingInventoryPath:
            return False
        except (LinuxInventoryError, CommandExecutionError) as exc:
            raise ReadOnlyManagementError("Directory inventory unavailable") from exc
        if metadata.file_type != "directory":
            raise ReadOnlyManagementError("A directory is required")
        return True

    def get_inventory_acls(self, path: str | None = None, *, compare_masks: bool = False) -> tuple[PosixAclEntry, ...]:
        """Return read-only POSIX ACL inventory."""
        try:
            if compare_masks:
                return self.inventory.acls(path or self.managed_root, compare_masks=True)
            return self.inventory.acls(path or self.managed_root)
        except (LinuxInventoryError, CommandExecutionError) as exc:
            raise ReadOnlyManagementError(str(exc)) from exc

    def get_inventory_managed_sftp_roots(self) -> tuple[ManagedSftpRootInventory, ...]:
        """Return observed directory state for configured managed-user roots."""
        try:
            return tuple(
                ManagedSftpRootInventory(
                    user_id=user.id,
                    username=user.username,
                    folder_id=user.sftp_root_folder.id,
                    directory=self.inventory.managed_directory(
                        user.sftp_root_folder.path,
                        managed_roots=[self.managed_root],
                    ),
                )
                for user in self.repositories.users.list()
                if user.sftp_root_folder is not None
            )
        except (LinuxInventoryError, CommandExecutionError) as exc:
            raise ReadOnlyManagementError(str(exc)) from exc

    def get_inventory_selinux(self, path: str | None = None) -> SelinuxInventory:
        """Return read-only SELinux inventory."""
        try:
            return self.inventory.selinux(path)
        except (LinuxInventoryError, CommandExecutionError) as exc:
            raise ReadOnlyManagementError(str(exc)) from exc

    def get_inventory_authorized_keys(self, username: str) -> AuthorizedKeysInventory:
        """Return read-only authorized_keys inventory for a managed user."""
        try:
            inventory = create_authorized_keys_inventory_service(
                self.settings,
                inventory_executor=self.inventory_executor,
                managed_root=self.managed_root,
            )
            return inventory.authorized_keys(username, managed_roots=[self.managed_root])
        except (LinuxInventoryError, CommandExecutionError) as exc:
            raise ReadOnlyManagementError(str(exc)) from exc

    def generate_drift_report(self) -> DriftReport:
        """Generate a read-only drift report."""
        try:
            return DriftDetectionService(
                DriftRepositories(
                    users=self.repositories.users,
                    roles=self.repositories.roles,
                    folders=self.repositories.folders,
                    permission_grants=self.repositories.permission_grants,
                    inbound_authorized_keys=self.repositories.inbound_authorized_keys,
                ),
                self.inventory,
                authorized_keys_inventory=create_authorized_keys_inventory_service(
                    self.settings,
                    inventory_executor=self.inventory_executor,
                    managed_root=self.managed_root,
                ),
                managed_roots=(self.managed_root,),
                expected_selinux_context=self.expected_selinux_context,
            ).generate_report()
        except (LinuxInventoryError, CommandExecutionError) as exc:
            raise ReadOnlyManagementError(str(exc)) from exc

    def verify_filesystem(
        self, session: Session, user: User, folder: Folder, actor: str,
    ) -> Assessment:
        verifier = FilesystemVerification(session, self.inventory.executor, (self.managed_root,))
        return verifier.verify(user, folder, actor=actor)

    def verify_unchanged(self, session: Session, job: Job, actor: str) -> None:
        verify_reconciled_access(session, self.inventory.executor, (self.managed_root,), job, (), actor)

    def grant_inventory(self, folder: Folder) -> tuple[PosixAclEntry, ...]:
        """Read one managed directory even when the role has no users or remaining grants."""
        try:
            directory = self.inventory.managed_directory(folder.path, managed_roots=[self.managed_root])
        except (LinuxInventoryError, CommandExecutionError) as exc:
            raise ReadOnlyManagementError("Grant inventory unavailable") from exc
        entries = directory.acl_entries
        if (directory.acl_error is not None or not directory.metadata
                or directory.metadata.file_type != "directory" or not entries
                or any(entry.path != folder.path for entry in entries)):
            raise ReadOnlyManagementError("Grant inventory unavailable")
        return entries

    def grant_plan(self, role: Role, folder: Folder) -> ActionPlan:
        entries = self.grant_inventory(folder)
        grants = strongest_grants(self.repositories.permission_grants.list_for_folder(folder.id))
        current = next((grant for grant in grants if grant.role_id == role.id), None)
        return self.project_grant(role, folder, entries, current.permission.value if current else None)

    @staticmethod
    def project_grant(
        role: Role, folder: Folder, entries: tuple[PosixAclEntry, ...], level: str | None,
    ) -> ActionPlan:
        if level:
            current = ProjectedGrant(role.id, role, folder, Permission(level))
            items = tuple(item for item in (acl_drift_item(current, entries), default_acl_drift_item(current, entries))
                          if item is not None)
        else:
            items = tuple(unexpected_acl_item(folder, entry, role) for entry in entries
                          if entry.entry_type == "group" and entry.qualifier == role.linux_group)
        return ReconcilerService().plan_from_drift_report(DriftReport(items=items))

    def generate_reconcile_plan(self) -> ActionPlan:
        """Generate a read-only reconciliation plan."""
        return ReconcilerService().plan_from_drift_report(self.generate_drift_report())

    def generate_reconcile_plan_for_user(self, user_id: str) -> ActionPlan | None:
        """Generate a read-only reconciliation plan for one managed user."""
        user = self.repositories.users.get(user_id)
        if user is None:
            return None
        report = self.generate_drift_report()
        return ReconcilerService().plan_from_drift_report(
            DriftReport(items=drift_items_for_user(user, report))
        )

    def get_sftp_account_readiness(self, user_id: str) -> SftpAccountReadiness | None:
        """Return consolidated read-only operational readiness for one managed user."""
        drift_report, drift_error = self._readiness_drift_report()
        return self._sftp_account_readiness_service().assess(
            user_id,
            drift_report=drift_report,
            drift_error=drift_error,
        )

    def get_sftp_account_next_steps(self, user_id: str) -> AdminNextSteps | None:
        """Return read-only workflow guidance derived from one readiness assessment."""
        readiness = self.get_sftp_account_readiness(user_id)
        return None if readiness is None else admin_next_steps_from_readiness(readiness)

    def get_user_workflow_timeline(
        self,
        user_id: str,
        *,
        event_type: str | None = None,
        job_id: str | None = None,
    ) -> UserWorkflowTimeline | None:
        """Return a newest-first workflow audit projection for one managed user."""
        user = self.repositories.users.get(user_id)
        if user is None:
            return None
        if self.repositories.audit_events is None or self.repositories.job_actions is None:
            raise ReadOnlyManagementError("workflow event repositories are not configured")
        try:
            workflow_event_type = workflow_event_type_from_value(event_type)
        except ValueError as exc:
            raise ReadOnlyManagementError(str(exc)) from exc
        return workflow_timeline_for_user(
            user,
            audit_events=self.repositories.audit_events.list(),
            job_actions=self.repositories.job_actions.list(),
            event_type=workflow_event_type,
            job_id=job_id,
        )

    def list_sftp_account_readiness(
        self,
        user_ids: tuple[str, ...],
        *,
        status_filter: ReadinessStatus | None = None,
        needs_attention: bool | None = None,
    ) -> SftpFleetReadiness:
        """Return summary readiness for caller-visible managed users only."""
        service = self._sftp_account_readiness_service()
        if not user_ids:
            return service.list_summaries(
                (),
                drift_report=None,
                status_filter=status_filter,
                needs_attention=needs_attention,
            )
        drift_report, drift_error = self._readiness_drift_report()
        return service.list_summaries(
            user_ids,
            drift_report=drift_report,
            drift_error=drift_error,
            status_filter=status_filter,
            needs_attention=needs_attention,
        )

    def list_sftp_account_workflows(
        self,
        user_ids: tuple[str, ...],
        *,
        status_filter: ReadinessStatus | None = None,
        action_type_filter: AdminActionType | None = None,
        issue_type_filter: ReadinessIssueType | None = None,
    ) -> FleetWorkflowSummary:
        """Return workflow summaries for caller-visible managed users only."""
        service = self._sftp_account_readiness_service()
        if not user_ids:
            assessments = ()
        else:
            drift_report, drift_error = self._readiness_drift_report()
            assessments = service.list_assessments(
                user_ids,
                drift_report=drift_report,
                drift_error=drift_error,
            )
        return fleet_workflow_summary_for_assessments(
            assessments,
            status_filter=status_filter,
            action_type_filter=action_type_filter,
            issue_type_filter=issue_type_filter,
        )

    def _readiness_drift_report(self) -> tuple[DriftReport | None, str | None]:
        """Return drift visibility or a structured readiness unknown-state reason."""
        try:
            return self.generate_drift_report(), None
        except ReadOnlyManagementError as exc:
            return None, str(exc)

    def _sftp_account_readiness_service(self) -> SftpAccountReadinessService:
        """Build the shared detailed and fleet readiness engine."""
        if self.repositories.inbound_authorized_keys is None or self.repositories.job_actions is None:
            raise ReadOnlyManagementError("readiness repositories are not configured")
        return SftpAccountReadinessService(
            SftpAccountReadinessRepositories(
                users=self.repositories.users,
                inbound_authorized_keys=self.repositories.inbound_authorized_keys,
                job_actions=self.repositories.job_actions,
            ),
            self.inventory,
            managed_roots=(self.managed_root,),
        )


class SshKeyManagementService:
    """Application service for database-only SSH key metadata management."""

    def __init__(self, repositories: SshKeyManagementRepositories) -> None:
        self.repositories = repositories

    def create_inbound_authorized_key(
        self,
        *,
        user_id: str,
        public_key: str,
        fingerprint: str,
        label: str | None = None,
        enabled: bool = True,
    ) -> InboundAuthorizedKey:
        """Create an inbound authorized key for a managed user."""
        self._require_user(user_id)
        try:
            return self.repositories.inbound_authorized_keys.create(
                user_id=user_id,
                public_key=public_key,
                fingerprint=fingerprint,
                label=label,
                enabled=enabled,
            )
        except ValueError as exc:
            raise SshKeyDuplicateError(str(exc)) from exc

    def list_inbound_authorized_keys(self, *, user_id: str) -> list[InboundAuthorizedKey]:
        """List inbound authorized keys for a managed user."""
        self._require_user(user_id)
        return self.repositories.inbound_authorized_keys.list_for_user(user_id)

    def get_inbound_authorized_key(self, *, user_id: str, key_id: str) -> InboundAuthorizedKey:
        """Return one inbound authorized key for a managed user."""
        self._require_user(user_id)
        key = self.repositories.inbound_authorized_keys.get(key_id)
        if key is None or key.user_id != user_id:
            raise SshKeyNotFoundError(f"inbound authorized key not found: {key_id}")
        return key

    def set_inbound_authorized_key_enabled(
        self,
        *,
        user_id: str,
        key_id: str,
        enabled: bool,
    ) -> InboundAuthorizedKey:
        """Enable or disable an inbound authorized key."""
        key = self.get_inbound_authorized_key(user_id=user_id, key_id=key_id)
        if key.entitlement_id:
            raise SshKeyNotFoundError("Individual keys are managed through their entitlement")
        if enabled and self.repositories.inbound_authorized_keys.session.info.get("root_id"):
            raise SshKeyNotFoundError("Enroll keys through the assigned end user")
        return self.repositories.inbound_authorized_keys.update(key, enabled=enabled)

    def create_service_account_identity_key(
        self,
        *,
        user_id: str,
        public_key: str,
        private_key_reference: str,
        fingerprint: str,
        label: str | None = None,
        algorithm: str | None = None,
        enabled: bool = True,
    ) -> ServiceAccountIdentityKey:
        """Create a service account identity key reference for a managed user."""
        self._require_user(user_id)
        try:
            return self.repositories.service_account_identity_keys.create(
                user_id=user_id,
                public_key=public_key,
                private_key_reference=private_key_reference,
                fingerprint=fingerprint,
                label=label,
                algorithm=algorithm,
                enabled=enabled,
            )
        except ValueError as exc:
            raise SshKeyDuplicateError(str(exc)) from exc

    def list_service_account_identity_keys(self, *, user_id: str) -> list[ServiceAccountIdentityKey]:
        """List service account identity keys for a managed user."""
        self._require_user(user_id)
        return self.repositories.service_account_identity_keys.list_for_user(user_id)

    def get_service_account_identity_key(self, *, user_id: str, key_id: str) -> ServiceAccountIdentityKey:
        """Return one service account identity key for a managed user."""
        self._require_user(user_id)
        key = self.repositories.service_account_identity_keys.get(key_id)
        if key is None or key.user_id != user_id:
            raise SshKeyNotFoundError(f"service account identity key not found: {key_id}")
        return key

    def set_service_account_identity_key_enabled(
        self,
        *,
        user_id: str,
        key_id: str,
        enabled: bool,
    ) -> ServiceAccountIdentityKey:
        """Enable or disable a service account identity key."""
        key = self.get_service_account_identity_key(user_id=user_id, key_id=key_id)
        return self.repositories.service_account_identity_keys.update(key, enabled=enabled)

    def _require_user(self, user_id: str) -> None:
        if self.repositories.users.get(user_id) is None:
            raise SshKeyNotFoundError(f"user not found: {user_id}")


def create_linux_inventory_service(
    settings: Settings | None = None,
    *,
    inventory_executor: Any | None = None,
) -> LinuxInventoryService:
    """Create read-only Linux inventory service from runtime settings."""
    resolved_settings = settings or get_settings()
    if inventory_executor is not None:
        return LinuxInventoryService(inventory_executor, managed_host=resolved_settings.managed_host)

    if resolved_settings.enable_real_inventory and (resolved_settings.real_execution_enabled or resolved_settings.managed_host):
        return LinuxInventoryService(
            RealCommandExecutor(enable_real_execution=True), managed_host=resolved_settings.managed_host
        )
    return LinuxInventoryService(DryRunCommandExecutor(), managed_host=resolved_settings.managed_host)


def create_authorized_keys_inventory_service(
    settings: Settings | None = None,
    *,
    inventory_executor: Any | None = None,
    managed_root: str,
) -> LinuxInventoryService:
    """Create inventory service with cat scoped to managed authorized_keys paths."""
    if inventory_executor is not None:
        return LinuxInventoryService(
            AuthorizedKeysReadOnlyExecutor(inventory_executor, managed_roots=[managed_root])
        )

    resolved_settings = settings or get_settings()
    if resolved_settings.enable_real_inventory and (resolved_settings.real_execution_enabled or resolved_settings.managed_host):
        from sftp_access_manager.core.host_layout import HostRoot
        key_root = HostRoot(managed_root).keys if resolved_settings.managed_host else managed_root
        return LinuxInventoryService(
            AuthorizedKeysReadOnlyExecutor(
                RealCommandExecutor(
                    enable_real_execution=True,
                    allowed_commands=AUTHORIZED_KEYS_READ_COMMAND_ALLOWLIST,
                ),
                managed_roots=[key_root],
            ), managed_host=resolved_settings.managed_host,
        )
    return LinuxInventoryService(
        AuthorizedKeysReadOnlyExecutor(DryRunCommandExecutor(), managed_roots=[managed_root])
    )
