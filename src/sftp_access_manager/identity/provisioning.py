"""Installer-only registration and delegation of existing customer roots."""
from collections.abc import Sequence

from sqlalchemy import select, text
from sqlalchemy.orm import Session

from sftp_access_manager.database.models import (
    AdministratorRoot, DbPrincipalType, ManagedSftpRoot, PasswordCredential, Principal,
)
from sftp_access_manager.database.repositories import (
    PrincipalRepository,
)
from sftp_access_manager.identity.auth import audit, set_password
from sftp_access_manager.identity.delegation import delegate as delegate
from sftp_access_manager.rbac.bootstrap import bootstrap_rbac
from sftp_access_manager.rbac.scopes import normalize_path_scope, path_scope_contains


def install(db: Session, paths: Sequence[str], username: str, password: str) -> Principal:
    if db.get_bind().dialect.name == "postgresql":
        db.execute(text("LOCK TABLE managed_sftp_roots IN EXCLUSIVE MODE"))
    existing = set(db.scalars(select(ManagedSftpRoot.path)))
    if not paths or len(username) > 255:
        raise ValueError("Provide at least one root and a valid username")
    for path in sorted(set(paths)):
        if (str(normalize_path_scope(path)) != path or path == "/" or path.startswith("//")
                or len(path) > 4096 or path.strip() != path):
            raise ValueError("Expected a canonical absolute non-system root")
        if path in existing:
            continue
        if any(path_scope_contains(p, path) or path_scope_contains(path, p) for p in existing):
            raise ValueError("Customer roots must not overlap")
        existing.add(path)
        db.add(ManagedSftpRoot(path=path))
        audit(db, None, "root_registered", None, path=path)
    previous = db.scalar(select(Principal).where(Principal.principal_type == DbPrincipalType.SUPERUSER))
    if previous and previous.username != username:
        raise ValueError("A different superuser already exists")
    bootstrap_rbac(db, managed_roots=paths, bootstrap_username=username)
    principal = PrincipalRepository(db).get_by_username(username)
    if not principal or principal.deleted_at:
        raise ValueError("Invalid bootstrap principal")
    if not db.get(PasswordCredential, principal.id):
        set_password(db, principal, password, temporary=True)
        audit(db, None, "superuser_initialized", principal)
    return principal


def roots_for(db: Session, actor: Principal) -> list[ManagedSftpRoot]:
    statement = select(ManagedSftpRoot).order_by(ManagedSftpRoot.path)
    if actor.principal_type == DbPrincipalType.ADMINISTRATIVE_USER:
        statement = statement.join(AdministratorRoot).where(AdministratorRoot.principal_id == actor.id)
    elif actor.principal_type != DbPrincipalType.SUPERUSER:
        return []
    return list(db.scalars(statement))


def adopt_single_root(db: Session, path: str) -> None:
    """Explicit, all-or-nothing adoption for a reviewed single-customer database."""
    from sftp_access_manager.database.models import Folder, Job, PermissionGrant, Role, User
    roots = list(db.scalars(select(ManagedSftpRoot)))
    if len(roots) != 1 or roots[0].path != path:
        raise ValueError("Adoption requires exactly one matching root")
    root = roots[0]
    folders = list(db.scalars(select(Folder)))
    if any(not path_scope_contains(path, folder.path) or folder.path.startswith("//") for folder in folders):
        raise ValueError("Existing folders fall outside the selected root")
    if db.scalar(select(Job.id).where(Job.root_id.is_(None), Job.status.in_(("pending", "running"))).limit(1)):
        raise ValueError("Resolve legacy pending jobs before adoption")
    counts: dict[str, int] = {}
    for model in (Folder, User, Role, PermissionGrant):
        records = list(db.scalars(select(model).where(model.root_id.is_(None))))
        counts[model.__tablename__] = len(records)
        for record in records:
            record.root_id = root.id
    audit(db, None, "single_root_adoption", None, counts=counts, path=path)
    db.flush()
