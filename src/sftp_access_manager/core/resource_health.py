"""Project current root policy over the latest bounded inventory snapshot."""
from datetime import UTC, datetime

from sqlalchemy import select
from sqlalchemy.orm import Session

from sftp_access_manager.core.application_services import ReadOnlyManagementService
from sftp_access_manager.core.effective_access import strongest_grants
from sftp_access_manager.core.health import Check, Evidence, HealthReport, Values, compare, record, summarize
from sftp_access_manager.core.health_inventory import Observations, attempt, fingerprint
from sftp_access_manager.core.login_evidence import latest, observed
from sftp_access_manager.core.models.permission_grant import Permission
from sftp_access_manager.core.policy_engine import acl_permissions_for_permission
from sftp_access_manager.database.models import (
    Entitlement, Folder, HealthSnapshot, PermissionGrant, Responsibility, Role, Team, User,
)
from sftp_access_manager.identity.ownership import resources
from sftp_access_manager.rbac.scopes import path_scope_contains


def resource_health(db: Session, service: ReadOnlyManagementService, refresh: bool, *, persist: bool = True) -> HealthReport:
    root = db.info["root_id"]
    snapshot = db.get(HealthSnapshot, root)
    old = snapshot.evidence if snapshot else {}
    names = resources(db)
    teams = {t.id: t.name for t in db.scalars(select(Team))}
    owners = {(r.kind, r.resource_id): teams.get(r.team_id, "Root administrators")
              for r in db.scalars(select(Responsibility)) if r.team_id}
    users = list(db.scalars(select(User)))
    roles = list(db.scalars(select(Role).where(Role.retired.is_(False))))
    folders = list(db.scalars(select(Folder).where(Folder.enabled.is_(True), Folder.retired.is_(False))))
    grants = strongest_grants(db.scalars(select(PermissionGrant)))
    observations = Observations()
    started = datetime.now(UTC)
    if refresh:
        if users or roles:
            observations.accounts(service, users, roles)
        for folder in folders:
            if path_scope_contains(db.info["root_path"], folder.path) and not folder.path.startswith("//"):
                observations.folder(service, folder, roles)
    checks: list[Check] = []

    def add(kind: str, identifier: str, prop: str, source: str, expected: Values, revision: str) -> None:
        key = (kind, identifier)
        checks.append(Check(kind, identifier, names[key], owners.get(key, "Root administrators"),
                            prop, source, expected, revision))

    expiry_times: dict[str, datetime] = {}
    for user in users:
        version = user.updated_at.isoformat()
        if user.access_enabled:
            add("account", user.id, "Account", "passwd", ("present",), version)
        else:
            add("account", user.id, "Login blocked", "host expiry", ("blocked",), version)
            uid = observations.uids.get(user.username)
            if refresh and uid is not None:
                event = latest(db, user)
                value = observed(event, user, uid, started) if event else None
                if event and value:
                    observations.values[user.id, "Login blocked"] = value
                    expiry_times[user.id] = event.timestamp.replace(tzinfo=UTC)
        assigned = tuple(sorted(r.name for r in user.roles if not r.retired and
                                (user.enabled or user.suspended)))
        add("account", user.id, "Roles", "group", assigned, version)
        expected = attempt(lambda: tuple(sorted(
            fingerprint(k.public_key) for k in user.inbound_authorized_keys if k.entitlement_id and k.authorized)))
        if expected is None:
            add("account", user.id, "Authorized keys", "unsupported", ("Invalid key policy",), version)
            observations.values.pop((user.id, "Authorized keys"), None)
        else:
            add("account", user.id, "Authorized keys", "authorized_keys", expected, version)
    for role in roles:
        version = role.updated_at.isoformat() + role.linux_group
        if role.enabled:
            add("role", role.id, "Group", "group", ("present",), version)
        if role.managed_gid is not None:
            add("role", role.id, "Group ID", "group", (str(role.managed_gid),), version)
        members = tuple(sorted(u.username for u in users if role in u.roles and
                               (u.enabled or u.suspended)))
        add("role", role.id, "Assigned accounts", "group", members, version)
    for folder in folders:
        version = folder.updated_at.isoformat()
        add("folder", folder.id, "Directory", "stat", ("directory",), version)
        from sftp_access_manager.core.directory_review import confined_execution, observation
        if confined_execution() and folder.path.startswith(db.info["root_path"] + "/data/"):
            add("folder", folder.id, "Directory identity", "stat", ("verified",), version)
            if refresh:
                observations.values[folder.id, "Directory identity"] = (observation(db.info["root_path"], folder),)
        if folder.sftp_root_users:
            add("folder", folder.id, "Jail metadata", "stat", (folder.owner, folder.group, oct(folder.mode)), version)
        if service.expected_selinux_context:
            add("folder", folder.id, "SELinux context", "selinux", (service.expected_selinux_context,), version)
        entries = tuple(sorted(g.role.name + " " + acl_permissions_for_permission(Permission(g.permission.value))
                               for g in grants if g.folder_id == folder.id))
        for prop in ("Access ACL", "Default ACL"):
            add("folder", folder.id, prop, "getfacl", entries, version)
    # A personal credential is the observable link between a portal assignment and a target.
    for grant in db.scalars(select(Entitlement).where(Entitlement.deleted_at.is_(None))):
        target = grant.target
        if ("end user", grant.principal_id) not in names:
            continue
        # Account deletion keeps a disabled, detached assignment for identity history.
        if grant.target_id is None and grant.disabled_at is not None:
            continue
        if not target:
            add("end user", grant.principal_id, "Unlinked assignment " + grant.id,
                "unsupported", (grant.target_name,), grant.id)
            continue
        personal = [k for k in target.inbound_authorized_keys if k.entitlement_id == grant.id]
        prop = "Keys for " + target.username
        if any(attempt(lambda: fingerprint(k.public_key)) is None for k in personal):
            add("end user", grant.principal_id, prop, "unsupported", ("Invalid key policy",), grant.id)
            continue
        desired = tuple(sorted(fingerprint(k.public_key) for k in personal if k.authorized and grant.effective))
        add("end user", grant.principal_id, prop, "authorized_keys", desired, grant.updated_at.isoformat() + grant.id)
        account_key = (target.id, "Authorized keys")
        if account_key in observations.values:
            known = {fingerprint(k.public_key) for k in personal}
            observations.values[grant.principal_id, prop] = tuple(
                k for k in observations.values[account_key] if k in known)
        elif account_key in observations.partial:
            observations.partial.add((grant.principal_id, prop))

    from sftp_access_manager.database.models import Job
    for job in db.scalars(select(Job).where(Job.root_id == root, Job.payload["cutoff_policy"].as_string().is_not(None))):
        if job.status in ("cancelled", "rejected"):
            continue
        folder_id = str(job.payload["folder_id"])
        if ("folder", folder_id) not in names:
            continue
        prop = "Session cutoff " + job.id
        current_job = job
        visited: set[str] = set()
        while current_job.status == "retired" and current_job.id not in visited:
            visited.add(current_job.id)
            successor = current_job.result.get("replacement_job")
            replacement = db.get(Job, successor) if successor else None
            if not replacement or replacement.root_id != root or replacement.payload.get("replaces") != current_job.id:
                break
            current_job = replacement
        if current_job.status == "succeeded":
            state = "verified"
        elif job.status in ("failed", "retired"):
            state = "failed"
        elif (started.replace(tzinfo=None) - job.created_at.replace(tzinfo=None)).total_seconds() >= 600:
            state = "overdue"
        else:
            continue
        add("folder", folder_id, prop, "withdrawal job", ("verified",), job.id)
        observations.values[folder_id, prop] = (state,)

    current: dict[str, object] = {}
    rows = []
    now = datetime.now(UTC)
    for check in checks:
        previous = Evidence.model_validate(old[check.key]) if check.key in old else None
        key = (check.resource_id, check.property)
        if refresh:
            previous = record(check, previous, observations.values.get(key),
                              expiry_times.get(check.resource_id, started) if check.collector == "host expiry" else started,
                              partial=key in observations.partial)
            current[check.key] = previous.model_dump(mode="json")
        rows.append(compare(check, previous, now))
    if refresh and persist:
        if not snapshot:
            snapshot = HealthSnapshot(root_id=root)
            db.add(snapshot)
        snapshot.evidence = current
        db.flush()
    return summarize(db.info["root_path"], rows, now)
