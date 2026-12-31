"""Bind a narrowly selected drift plan to a reviewed observation and root."""
from dataclasses import dataclass
from datetime import UTC, datetime
from hashlib import sha256
import json

from sqlalchemy import select
from sqlalchemy.orm import Session

from sftp_access_manager.core.application_services import ReadOnlyManagementService
from sftp_access_manager.core.apply import planned_action_hash
from sftp_access_manager.core.drift import DriftItem
from sftp_access_manager.core.findings import identity
from sftp_access_manager.core.health import Comparison
from sftp_access_manager.core.directory_review import prepare
from sftp_access_manager.core.models import ActionKind, ActionPlan, PlannedAction
from sftp_access_manager.core.reconciler import planned_action_for_drift
from sftp_access_manager.core.resource_health import resource_health
from sftp_access_manager.database.models import AdministratorRoot, Finding, Job, JobAction, Principal, Role
from sftp_access_manager.database.repositories import AdministrativeRoleAssignmentRepository
from sftp_access_manager.rbac.authorization import AuthorizationService
from sftp_access_manager.rbac.permissions import (
    DRIFT_READ, INVENTORY_READ, JOB_APPROVE, JOB_CREATE, RECONCILE_PLAN_READ, ROOT_CONFIGURE,
)
from sftp_access_manager.rbac.bootstrap import ACCESS_READ
from sftp_access_manager.worker.reconcile_job import persist_workflow_reconcile_job
from sftp_access_manager.worker.scheduled import reviewable

WORKFLOW = "finding_repair"


def latest(db: Session, item: Finding) -> Job | None:
    return db.scalar(select(Job).where(Job.root_id == item.root_id,
        Job.payload["workflow"].as_string() == WORKFLOW,
        Job.payload["finding_id"].as_string() == item.id).order_by(Job.created_at.desc(), Job.id).limit(1))


def stage(item: Finding, job: Job | None) -> str:
    if not job or item.state not in {"awaiting_approval", "executing"}:
        return item.state
    if job.status == "succeeded":
        return "awaiting_verification"
    if job.status in {"failed", "cancelled", "rejected", "retired"}:
        return "review_again"
    return item.state


def subject(row: Comparison) -> str:
    observed = row.evidence.observed if row.evidence else None
    return sha256(json.dumps([row.policy_revision, row.owner, row.desired, observed]).encode()).hexdigest()


def matches(row: Comparison, drift: DriftItem, group: str | None) -> bool:
    kind, prop = drift.resource_type, row.property
    if prop in ("Account", "Group", "Authorized keys"):
        return kind == {"Account":"user", "Group":"group", "Authorized keys":"authorized_keys"}[prop] and (
            drift.resource_id == row.resource_id)
    if prop == "Directory":
        return kind in ("folder", "managed_sftp_root") and drift.desired_state.get("path") == row.name
    if prop in ("Access ACL", "Default ACL"):
        return kind == ("acl" if prop == "Access ACL" else "default_acl") and drift.desired_state.get("path") == row.name
    if kind == "group_membership":
        return ((prop == "Roles" and drift.desired_state.get("username") == row.name)
                or (prop == "Assigned accounts" and group is not None and drift.desired_state.get("group") == group))
    return False


@dataclass(frozen=True)
class Proposal:
    actions: tuple[PlannedAction, ...]
    digest: str
    subject: str
    impact: str
    withdrawal: dict[str, object] | None = None


def propose(db: Session, service: ReadOnlyManagementService, item: Finding) -> Proposal:
    if item.rule != "drift" or item.state not in {"open", "investigating", "awaiting_approval"}:
        raise ValueError("Check coverage, current workflow and exceptions before requesting repair")
    prior = Comparison.model_validate(item.comparison)
    if prior.coverage != "fresh" or not prior.valid_until or prior.valid_until <= datetime.now(UTC):
        raise ValueError("Check resource health before reviewing a repair")
    report = resource_health(db, service, True, persist=False)
    row = next((r for r in report.checks if identity(r, "drift") == item.identity), None)
    if not row or row.coverage != "fresh" or not row.difference or subject(row) != subject(prior):
        raise ValueError("Evidence or policy changed. Check resource health again")
    role = db.get(Role, row.resource_id) if row.kind == "role" else None
    if role and row.property == "Group" and role.managed_gid is not None:
        raise ValueError("Investigate the reserved numeric group identity before restoring this group")
    actions: dict[str, PlannedAction] = {}
    if row.property == "Directory identity":
        if not row.evidence or row.evidence.observed not in (("review required",), ("replacement",), ("write outcome uncertain",)):
            raise ValueError("Restore directory protection or repair the missing directory first")
        action = prepare(db, report.root, PlannedAction(ActionKind.CREATE_DIRECTORY,
            "Confirm protected directory identity for " + row.name, {"path": row.name}, requires_approval=True))
        if not (action.directory_review or "").startswith("confirm:"):
            raise ValueError("Cannot verify the replacement")
        actions[planned_action_hash(action)] = action
    for drift in (() if actions else service.generate_drift_report().items):
        if not matches(row, drift, role.linux_group if role else None):
            continue
        if not drift.suggested_planned_action:
            raise ValueError("No safe automatic action. Investigate the observed property")
        action = planned_action_for_drift(drift.suggested_planned_action)
        if not reviewable(action, report.root):
            raise ValueError("Action requires manual investigation")
        action = prepare(db, report.root, action)
        if (action.directory_review or "").startswith("blocked"):
            raise ValueError("Verify the directory identity before requesting ACL changes")
        actions[planned_action_hash(action)] = action
    if not actions:
        raise ValueError("No supported repair. Inspect the resource and verify after manual correction")
    impact = {
        "Directory identity": "Confirm the current protected directory as the managed folder. Review its contents and access first. No ACLs change.",
        "Directory": "Create the missing directory. No customer files are restored or deleted.",
        "Account": "Provision the managed account. Keys and role membership require separate verification.",
        "Group": "Create the managed group. Verify numeric identity and membership separately.",
        "Authorized keys": "Update this account's authorized keys. New sign-ins may change. Existing sessions may continue.",
        "Default ACL": "Change inheritance for new entries. Existing descendants are unchanged.",
        "Access ACL": "Change directory access for role members. Existing handles may remain open.",
    }.get(row.property, "Change role membership and access to linked folders. Existing sessions may retain prior access.")
    withdrawal: dict[str, object] = {}
    if row.property == "Access ACL":
        from sftp_access_manager.core import grant_cutoff
        from sftp_access_manager.database.models import Folder
        groups = {a.parameters.get("group") or a.parameters.get("target") for a in actions.values()}
        if len(groups) != 1:
            raise ValueError("Reconcile one role and folder at a time from Grants")
        selected = db.scalar(select(Role).where(Role.linux_group == groups.pop(), Role.root_id == item.root_id))
        folder = db.get(Folder, row.resource_id)
        if not folder or not selected:
            raise ValueError("Check the managed role and folder")
        pending = grant_cutoff.outstanding(db, selected, folder)
        if pending and (item.state != "awaiting_approval" or pending != latest(db, item)):
            raise ValueError("Review outstanding withdrawal jobs first")
        targets = grant_cutoff.drift_targets(db, service, selected, folder,
                                           ActionPlan(actions=tuple(actions.values()), dry_run=True))
        snapshot = grant_cutoff.policy(db, selected, folder)
        withdrawal.update(role_id=selected.id, folder_id=folder.id, group=selected.linux_group,
                          path=folder.path, operation="reconcile", cutoff_snapshot=snapshot)
        impact = "Correct the managed access ACL. Existing descendant permissions are unchanged."
        if targets:
            from sftp_access_manager.core.grant_lifecycle import effective_permission
            from sftp_access_manager.database.repositories import PermissionGrantRepository
            withdrawal.update(cutoff_policy=snapshot, cutoff_targets=targets,
                              effective_permission=effective_permission(PermissionGrantRepository(db), selected, folder))
            impact += " Disconnect all sessions for " + ", ".join(str(t["username"]) for t in targets)
            for step in grant_cutoff.steps(selected, folder, targets):
                actions[planned_action_hash(step)] = step
    token = subject(row)
    digest = sha256(json.dumps([item.root_id, item.id, token, list(actions), impact, withdrawal]).encode()).hexdigest()
    return Proposal(tuple(actions.values()), digest, token, impact, withdrawal)


def submit(db: Session, item: Finding, actor: Principal, plan: Proposal, reason: str) -> Job:
    from sftp_access_manager.core.findings import event
    hashes = [planned_action_hash(a) for a in plan.actions]
    pending = db.scalar(select(JobAction.job_id).join(Job).where(
        Job.root_id == item.root_id, Job.status.in_(("pending", "running", "failed")),
        Job.dry_run.is_(False), JobAction.planned_action_hash.in_(hashes),
        JobAction.apply_status != "applied", JobAction.lifecycle_closed.is_(False)))
    if pending:
        raise ValueError("Outstanding action already exists. Review job " + pending)
    job, _ = persist_workflow_reconcile_job(db, managed_root=db.info["root_path"], actor=actor.username,
        plan=ActionPlan(actions=plan.actions, dry_run=True),
        payload={**(plan.withdrawal or {}), "workflow": WORKFLOW, "finding_id": item.id, "finding_version": item.version,
                 "requester_id": actor.id, "requester": actor.username, "reason": reason,
                 "digest": plan.digest, "subject": plan.subject, "impact": plan.impact, "hashes": hashes,
                 "steps": [a.description for a in plan.actions]})
    item.state = "awaiting_approval"
    event(db, item, "submitted", actor, reason, job_id=job.id)
    return job


def authorized(db: Session, actor: Principal, permission: str) -> bool:
    scope = db.info["root_path"]
    authorization = AuthorizationService(AdministrativeRoleAssignmentRepository(db))
    if not db.get(AdministratorRoot, (actor.id, db.info["root_id"])):
        return False
    return all(authorization.can(actor, right, scope).allowed for right in (
        *ACCESS_READ, DRIFT_READ, INVENTORY_READ, RECONCILE_PLAN_READ, ROOT_CONFIGURE, permission))


def check_repair(db: Session, job: Job, record: JobAction) -> None:
    if job.payload.get("workflow") != WORKFLOW:
        return
    from sftp_access_manager.config.settings import Settings
    from sftp_access_manager.worker.scheduled import inventory
    item = db.get(Finding, job.payload.get("finding_id"))
    requester = db.get(Principal, job.payload.get("requester_id"))
    reviewer = db.get(Principal, job.payload.get("reviewer_id"))
    if (not item or not requester or not reviewer or item.root_id != job.root_id
            or job.root_id != db.info.get("root_id") or job.status not in {"pending", "running"}
            or record.job_id != job.id or job.payload.get("managed_root") != db.info.get("root_path")
            or item.state != "executing" or latest(db, item) != job or reviewer.id == requester.id
            or not authorized(db, reviewer, JOB_APPROVE) or not authorized(db, requester, JOB_CREATE)
            or record.approved_by != reviewer.username or not record.approved
            or record.planned_action_hash not in job.payload["hashes"]):
        raise ValueError("Repair authority changed")
    ordered = list(db.scalars(select(JobAction.planned_action_hash).where(
        JobAction.job_id == job.id).order_by(JobAction.action_index)))
    if ordered != job.payload["hashes"]:
        raise ValueError("Repair action order changed")
    from sftp_access_manager.core.grant_cutoff import NAMES
    if job.payload.get("cutoff_policy") and record.action_kind in NAMES:
        return  # The ordered ACL step has already corrected the original difference.
    report = resource_health(db, inventory(db, Settings()), False)
    row = next((r for r in report.checks if identity(r, "drift") == item.identity), None)
    if not row or row.coverage != "fresh" or not row.difference or subject(row) != job.payload["subject"]:
        raise ValueError("Repair requires current evidence")
