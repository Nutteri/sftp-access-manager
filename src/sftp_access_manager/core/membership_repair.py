"""Root and identity bindings for drift-driven supplementary membership additions."""
from pathlib import PurePosixPath

from sqlalchemy.orm import Session

from sftp_access_manager.database.models import Finding, Job, JobAction, Role, User


def addition_parameters(user: User, role: Role, root: str, uid: int, gid: int) -> dict[str, object]:
    if (not user.root_id or user.root_id != role.root_id or not user.id or not role.id
            or not user.access_enabled or not role.enabled or role.retired or role not in user.roles
            or type(uid) is not int or type(gid) is not int or not 1000 <= uid < 65534
            or not 1000 <= gid < 65534 or gid != role.managed_gid or not root.startswith("/")):
        raise ValueError("Check managed membership identities")
    scopes = set()
    for grant in role.permission_grants:
        if not grant.access_enabled:
            continue
        path = PurePosixPath(grant.folder.path)
        if (grant.root_id != role.root_id or grant.folder.root_id != role.root_id
                or not path.is_relative_to(root) or ".." in path.parts or str(path) != grant.folder.path):
            raise ValueError("Check managed membership scopes")
        scopes.add(str(path))
    paths = sorted(scopes or {root})
    return dict(username=user.username, group=role.linux_group, user_id=user.id, role_id=role.id,
                uid=uid, gid=gid, managed_root=root, resource_scope=paths[0], review_scopes=paths,
                resource_id=f"{user.username}:{role.linux_group}")


def legacy_cancellation(db: Session, item: Finding, job: Job, actions: list[JobAction],
                        reviewer_id: str) -> bool:
    """Only close intact, never-approved membership repairs from before scope binding."""
    from sftp_access_manager.core.review_authority import ReviewDenied, validate_submission

    root = db.info["root_id"]
    if (item.root_id != root or job.root_id != root or job.status != "pending" or job.dry_run
            or job.kind != "reconcile" or job.payload.get("workflow") != "finding_repair"
            or job.payload.get("finding_id") != item.id or job.payload.get("managed_root") != db.info["root_path"]
            or item.state != "awaiting_approval" or item.rule != "drift" or item.active_key != item.identity
            or item.comparison.get("collector") != "group" or not actions):
        return False
    for action in actions:
        params = action.action.get("parameters")
        if (action.job_id != job.id or action.action_kind != "add_user_to_group"
                or action.canonical_action_kind != "add_group_membership"
                or action.action.get("kind") != action.action_kind or action.resource_type != "group_membership"
                or action.managed_root is not None or action.resource_scope is not None
                or action.approved or action.approved_at or action.approved_by or not action.approval_required
                or action.apply_status != "pending" or action.execution_attempts != 0
                or action.applied_at or action.applied_by or action.lifecycle_closed
                or not isinstance(params, dict) or set(params) != {"username", "group"}
                or action.resource_id != f"{params['username']}:{params['group']}"):
            return False
        row = item.comparison
        if row.get("kind") == "role" and row.get("property") == "Assigned accounts":
            role = db.get(Role, row.get("resource_id"))
            if not role or role.root_id != root or role.linux_group != params["group"]:
                return False
        elif row.get("kind") != "account" or row.get("property") != "Roles" or row.get("name") != params["username"]:
            return False
    submission = (job.result or {}).get("submission")
    if (not isinstance(submission, dict) or not job.payload.get("requester_id")
            or submission.get("principal_id") != job.payload["requester_id"]):
        return False
    try:
        validate_submission(db, job, reviewer_id)
    except ReviewDenied:
        return False
    return True
