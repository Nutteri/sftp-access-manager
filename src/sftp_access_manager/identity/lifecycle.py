"""Human login lifecycle, independent of Linux target lifetimes."""
from typing import Literal

from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from sftp_access_manager.database.models import (
    AdministratorRoot, DbPrincipalType, EndUserRoot, Entitlement, PasswordCredential, Principal,
)
from sftp_access_manager.database.repositories import AdministrativeRoleAssignmentRepository, PrincipalRepository
from sftp_access_manager.identity.auth import audit, invalidate, now, set_password
from sftp_access_manager.identity.entitlements import AccessConflict, disable

Transition = Literal["disable", "restore", "delete"]


def end_users(db: Session, identifier: str | None = None) -> list[Principal]:
    statement = select(Principal).join(EndUserRoot).where(
        Principal.principal_type == DbPrincipalType.END_USER, Principal.deleted_at.is_(None),
        EndUserRoot.root_id == db.info["root_id"])
    if identifier:
        statement = statement.where(Principal.id == identifier).with_for_update(of=Principal)
    return list(db.scalars(statement.order_by(Principal.username)))


def create_end_user(db: Session, actor: Principal, username: str, password: str,
                    enrollment_policy: str = "automatic", provisioning_policy: str = "generate") -> Principal:
    if provisioning_policy not in {"generate", "import", "choice"}:
        raise ValueError("Invalid provisioning policy")
    if enrollment_policy not in {"automatic", "manual"}:
        raise ValueError("Invalid enrollment policy")
    principal = PrincipalRepository(db).create(username=username, principal_type=DbPrincipalType.END_USER)
    principal.created_by_id = actor.id
    db.add(EndUserRoot(principal_id=principal.id, root_id=db.info["root_id"], enrollment_policy=enrollment_policy, provisioning_policy=provisioning_policy))
    set_password(db, principal, password, temporary=True)
    audit(db, actor, "end_user_created", principal, enrollment_policy=enrollment_policy, provisioning_policy=provisioning_policy)
    return principal


def transition(db: Session, actor: Principal, principal: Principal, action: Transition,
               confirmation: str) -> list[str]:
    admin = principal.principal_type == DbPrincipalType.ADMINISTRATIVE_USER
    if principal.deleted_at or principal.id == actor.id or confirmation != principal.username:
        raise AccessConflict("Confirm the exact username")
    if admin:
        if actor.principal_type != DbPrincipalType.SUPERUSER:
            raise AccessConflict("Superuser required")
    elif (actor.principal_type != DbPrincipalType.ADMINISTRATIVE_USER
          or principal.principal_type != DbPrincipalType.END_USER
          or principal not in end_users(db, principal.id)):
        raise AccessConflict("Invalid end user")
    if action not in ("disable", "delete", "restore") or (action == "disable") != principal.is_active:
        raise AccessConflict("Disable an active account before removal or restoration")
    if admin:
        from sqlalchemy import text
        if db.get_bind().dialect.name == "postgresql":
            for root in db.scalars(select(AdministratorRoot.root_id).where(
                    AdministratorRoot.principal_id == principal.id).order_by(AdministratorRoot.root_id)):
                db.execute(text("SELECT pg_advisory_xact_lock(hashtextextended(:key, 0))"),
                           {"key": "ownership:" + root})
    jobs: list[str] = []
    if action == "restore":
        principal.is_active = True
        principal.disabled_at = None
        if admin:
            from sftp_access_manager.identity.delegation import renew
            renew(db, principal)
    else:
        if not admin:
            grants = db.scalars(select(Entitlement).where(
                Entitlement.principal_id == principal.id, Entitlement.deleted_at.is_(None)
            ).order_by(Entitlement.id).with_for_update())
            for grant in grants:
                if not grant.disabled_at:
                    if action == "delete":
                        raise AccessConflict("Disable outstanding entitlements before removal")
                    job_id = disable(db, actor.username, grant)
                    if job_id:
                        jobs.append(job_id)
                if action == "delete":
                    grant.deleted_at = now()
        if action == "disable":
            credential = db.get(PasswordCredential, principal.id)
            if credential:
                credential.login_guard = {k: v for k, v in credential.login_guard.items() if k not in ("lease", "ticket")}
            PrincipalRepository(db).disable(principal)
        else:
            if not principal.disabled_at:
                raise AccessConflict("A recorded disable is required")
            if admin:
                assignments = AdministrativeRoleAssignmentRepository(db)
                for assignment in assignments.list_for_principal(principal.id, active_only=True):
                    assignments.revoke(assignment)
            for model in (PasswordCredential, AdministratorRoot, EndUserRoot):
                db.execute(delete(model).where(model.principal_id == principal.id))
            principal.deleted_at = now()
            principal.display_name = None
            principal.email = None
    invalidate(db, principal)
    audit(db, actor, f"{principal.principal_type.value}_{action}", principal, removal_jobs=jobs)
    return jobs
