"""Repository layer for database access."""

from sftp_access_manager.database.repositories.audit_events import AuditEventRepository
from sftp_access_manager.database.repositories.administrative_rbac import (
    AdministrativePermissionRepository,
    AdministrativeRbacError,
    AdministrativeRoleAssignmentRepository,
    AdministrativeRoleRepository,
    AdministrativeScopeRepository,
    PrincipalRepository,
)
from sftp_access_manager.database.repositories.folders import FolderRepository
from sftp_access_manager.database.repositories.job_actions import JobActionRepository
from sftp_access_manager.database.repositories.jobs import JobRepository
from sftp_access_manager.database.repositories.permission_grants import PermissionGrantRepository
from sftp_access_manager.database.repositories.roles import RoleRepository
from sftp_access_manager.database.repositories.ssh_keys import (
    InboundAuthorizedKeyRepository,
    ServiceAccountIdentityKeyRepository,
)
from sftp_access_manager.database.repositories.users import UserRepository

__all__ = [
    "AuditEventRepository",
    "AdministrativePermissionRepository",
    "AdministrativeRbacError",
    "AdministrativeRoleAssignmentRepository",
    "AdministrativeRoleRepository",
    "AdministrativeScopeRepository",
    "FolderRepository",
    "JobActionRepository",
    "JobRepository",
    "InboundAuthorizedKeyRepository",
    "PermissionGrantRepository",
    "PrincipalRepository",
    "RoleRepository",
    "ServiceAccountIdentityKeyRepository",
    "UserRepository",
]
