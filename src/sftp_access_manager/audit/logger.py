"""Create audit events for administrative and provisioning activity."""

from __future__ import annotations

from datetime import datetime

from sftp_access_manager.audit.event_store import AuditEventStore, AuditRecord
from sftp_access_manager.database.models import AuditEvent


class AuditLogger:
    """High-level audit event logger."""

    def __init__(self, store: AuditEventStore) -> None:
        self.store = store

    def log(
        self,
        *,
        actor: str,
        action: str,
        target_type: str,
        target_id: str | None = None,
        result: str | None = None,
        message: str | None = None,
        metadata: dict[str, object] | None = None,
        details: dict[str, object] | None = None,
        timestamp: datetime | None = None,
    ) -> AuditEvent:
        """Append one audit event."""
        return self.store.append(
            AuditRecord(
                actor=actor,
                action=action,
                target_type=target_type,
                target_id=target_id,
                result=result,
                message=message,
                metadata=metadata,
                details=details,
                timestamp=timestamp,
            )
        )

    def job_created(self, *, actor: str, job_id: str, job_type: str, dry_run: bool) -> AuditEvent:
        """Log job creation."""
        return self.log(
            actor=actor,
            action="job_created",
            target_type="job",
            target_id=job_id,
            result="pending",
            message=f"Job created: {job_type}",
            metadata={"job_type": job_type, "dry_run": dry_run},
        )

    def workflow_reconcile_job_created(
        self,
        *,
        actor: str,
        user_id: str,
        username: str,
        job_id: str,
        action_count: int,
        action_types: list[str],
    ) -> AuditEvent:
        """Log user workflow reconcile-job creation."""
        return self.log(
            actor=actor,
            action="workflow_reconcile_job_created",
            target_type="user",
            target_id=user_id,
            result="created",
            message=f"Workflow reconcile job created for {username}",
            metadata={
                "username": username,
                "job_id": job_id,
                "action_count": action_count,
                "action_types": action_types,
            },
        )

    def workflow_bulk_reconcile_job_created(
        self,
        *,
        actor: str,
        job_id: str,
        selected_user_count: int,
        user_ids: list[str],
        usernames: list[str],
        action_count: int,
        action_types: list[str],
        reason: str | None = None,
    ) -> AuditEvent:
        """Log bulk workflow reconcile-job creation."""
        return self.log(
            actor=actor,
            action="workflow_bulk_reconcile_job_created",
            target_type="job",
            target_id=job_id,
            result="created",
            message=f"Bulk workflow reconcile job created for {selected_user_count} users",
            metadata={
                "job_id": job_id,
                "selected_user_count": selected_user_count,
                "user_ids": user_ids,
                "usernames": usernames,
                "action_count": action_count,
                "action_types": action_types,
                "reason": reason,
            },
        )

    def job_started(self, *, actor: str, job_id: str, job_type: str) -> AuditEvent:
        """Log job start."""
        return self.log(
            actor=actor,
            action="job_started",
            target_type="job",
            target_id=job_id,
            result="running",
            message=f"Job started: {job_type}",
            metadata={"job_type": job_type},
        )

    def policy_plan_generated(self, *, actor: str, job_id: str, action_count: int) -> AuditEvent:
        """Log policy plan generation."""
        return self.log(
            actor=actor,
            action="policy_plan_generated",
            target_type="job",
            target_id=job_id,
            result="succeeded",
            message="Policy plan generated",
            metadata={"action_count": action_count},
        )

    def job_succeeded(self, *, actor: str, job_id: str, job_type: str, action_count: int) -> AuditEvent:
        """Log job success."""
        return self.log(
            actor=actor,
            action="job_succeeded",
            target_type="job",
            target_id=job_id,
            result="succeeded",
            message=f"Job succeeded: {job_type}",
            metadata={"job_type": job_type, "action_count": action_count},
        )

    def job_failed(self, *, actor: str, job_id: str, job_type: str, error: str) -> AuditEvent:
        """Log job failure."""
        return self.log(
            actor=actor,
            action="job_failed",
            target_type="job",
            target_id=job_id,
            result="failed",
            message=f"Job failed: {job_type}",
            metadata={"job_type": job_type},
            details={"error": error},
        )

    def apply_approval_recorded(
        self,
        *,
        actor: str,
        action_hash: str,
        reason: str | None,
        changed: bool = False,
    ) -> AuditEvent:
        """Log approval metadata recording for one planned action."""
        action = "apply_approval_changed" if changed else "apply_approval_recorded"
        message = "Apply approval changed" if changed else "Apply approval recorded"
        return self.log(
            actor=actor,
            action=action,
            target_type="planned_action",
            target_id=action_hash,
            result="approved",
            message=message,
            metadata={"action_hash": action_hash},
            details={"reason": reason},
        )

    def apply_retried(self, *, actor: str, action_hash: str, action_kind: str, attempt: int) -> AuditEvent:
        """Log explicit retry of a failed apply action."""
        return self.log(
            actor=actor,
            action="apply_retried",
            target_type="planned_action",
            target_id=action_hash,
            result="retrying",
            message=f"Apply retried: {action_kind}",
            metadata={"action_hash": action_hash, "action_kind": action_kind, "attempt": attempt},
        )

    def apply_started(self, *, actor: str, action_hash: str, action_kind: str) -> AuditEvent:
        """Log start of one approved apply action."""
        return self.log(
            actor=actor,
            action="apply_started",
            target_type="planned_action",
            target_id=action_hash,
            result="running",
            message=f"Apply started: {action_kind}",
            metadata={"action_hash": action_hash, "action_kind": action_kind},
        )

    def apply_action_applied(self, *, actor: str, action_hash: str, action_kind: str) -> AuditEvent:
        """Log successful completion of one apply action."""
        return self.log(
            actor=actor,
            action="apply_action_applied",
            target_type="planned_action",
            target_id=action_hash,
            result="applied",
            message=f"Apply action applied: {action_kind}",
            metadata={"action_hash": action_hash, "action_kind": action_kind},
        )

    def apply_action_failed(
        self,
        *,
        actor: str,
        action_hash: str,
        action_kind: str,
        error: str,
    ) -> AuditEvent:
        """Log failed execution of one apply action."""
        return self.log(
            actor=actor,
            action="apply_action_failed",
            target_type="planned_action",
            target_id=action_hash,
            result="failed",
            message=f"Apply action failed: {action_kind}",
            metadata={"action_hash": action_hash, "action_kind": action_kind},
            details={"error": error},
        )

    def apply_refused(
        self,
        *,
        actor: str,
        action_hash: str,
        action_kind: str,
        reason: str,
        capability: str | None = None,
        policy_decision: str | None = None,
    ) -> AuditEvent:
        """Log refusal to execute one apply action."""
        return self.log(
            actor=actor,
            action="apply_refused",
            target_type="planned_action",
            target_id=action_hash,
            result="refused",
            message=f"Apply refused: {action_kind}",
            metadata={
                "action_hash": action_hash,
                "action_kind": action_kind,
                "required_capability": capability,
                "policy_decision": policy_decision,
            },
            details={"reason": reason},
        )

    def apply_policy_decision(
        self,
        *,
        actor: str,
        action_hash: str,
        action_kind: str,
        capability: str,
        decision: str,
        reason: str | None = None,
    ) -> AuditEvent:
        """Log execution policy decision for one apply action."""
        return self.log(
            actor=actor,
            action="apply_policy_decision",
            target_type="planned_action",
            target_id=action_hash,
            result=decision,
            message=f"Apply policy {decision}: {action_kind}",
            metadata={
                "action_hash": action_hash,
                "action_kind": action_kind,
                "required_capability": capability,
                "policy_decision": decision,
            },
            details={"reason": reason},
        )

    def worker_apply_job_started(self, *, actor: str, job_id: str, action_count: int) -> AuditEvent:
        """Log start of a worker-controlled apply run."""
        return self.log(
            actor=actor,
            action="worker_apply_job_started",
            target_type="job",
            target_id=job_id,
            result="running",
            message="Worker apply job started",
            metadata={"action_count": action_count},
        )

    def worker_apply_job_completed(
        self,
        *,
        actor: str,
        job_id: str,
        applied_count: int,
        failed_count: int,
        skipped_count: int,
        refused_count: int,
    ) -> AuditEvent:
        """Log successful completion of a worker-controlled apply run."""
        return self.log(
            actor=actor,
            action="worker_apply_job_completed",
            target_type="job",
            target_id=job_id,
            result="completed",
            message="Worker apply job completed",
            metadata={
                "applied_count": applied_count,
                "failed_count": failed_count,
                "skipped_count": skipped_count,
                "refused_count": refused_count,
            },
        )

    def worker_apply_job_stopped(
        self,
        *,
        actor: str,
        job_id: str,
        reason: str,
        applied_count: int,
        failed_count: int,
        skipped_count: int,
        refused_count: int,
    ) -> AuditEvent:
        """Log stopped or failed worker-controlled apply run."""
        return self.log(
            actor=actor,
            action="worker_apply_job_stopped",
            target_type="job",
            target_id=job_id,
            result="stopped",
            message="Worker apply job stopped",
            metadata={
                "applied_count": applied_count,
                "failed_count": failed_count,
                "skipped_count": skipped_count,
                "refused_count": refused_count,
            },
            details={"reason": reason},
        )

    def directory_creation_planned(self, *, actor: str, path: str, dry_run: bool) -> AuditEvent:
        """Log planned managed-directory creation."""
        return self.log(
            actor=actor,
            action="directory_creation_planned",
            target_type="directory",
            target_id=path,
            result="planned",
            message=f"Directory creation planned: {path}",
            metadata={"dry_run": dry_run},
        )

    def directory_creation_executed(
        self,
        *,
        actor: str,
        path: str,
        dry_run: bool,
        result: str,
        command: tuple[str, ...],
    ) -> AuditEvent:
        """Log completed managed-directory creation."""
        return self.log(
            actor=actor,
            action="directory_creation_executed",
            target_type="directory",
            target_id=path,
            result=result,
            message=f"Directory creation {result}: {path}",
            metadata={"dry_run": dry_run},
            details={"command": list(command)},
        )

    def group_creation_planned(self, *, actor: str, group_name: str, dry_run: bool) -> AuditEvent:
        """Log planned Linux group creation."""
        return self.log(
            actor=actor,
            action="group_creation_planned",
            target_type="group",
            target_id=group_name,
            result="planned",
            message=f"Group creation planned: {group_name}",
            metadata={"dry_run": dry_run},
        )

    def group_creation_executed(
        self,
        *,
        actor: str,
        group_name: str,
        dry_run: bool,
        result: str,
        command: tuple[str, ...],
    ) -> AuditEvent:
        """Log completed Linux group creation."""
        return self.log(
            actor=actor,
            action="group_creation_executed",
            target_type="group",
            target_id=group_name,
            result=result,
            message=f"Group creation {result}: {group_name}",
            metadata={"dry_run": dry_run},
            details={"command": list(command)},
        )

    def group_membership_planned(
        self,
        *,
        actor: str,
        username: str,
        group_name: str,
        dry_run: bool,
    ) -> AuditEvent:
        """Log planned Linux group membership change."""
        return self.log(
            actor=actor,
            action="group_membership_planned",
            target_type="group_membership",
            target_id=f"{username}:{group_name}",
            result="planned",
            message=f"Group membership planned: {username} -> {group_name}",
            metadata={"dry_run": dry_run, "username": username, "group_name": group_name},
        )

    def group_membership_executed(
        self,
        *,
        actor: str,
        username: str,
        group_name: str,
        dry_run: bool,
        result: str,
        command: tuple[str, ...],
    ) -> AuditEvent:
        """Log completed Linux group membership change."""
        return self.log(
            actor=actor,
            action="group_membership_executed",
            target_type="group_membership",
            target_id=f"{username}:{group_name}",
            result=result,
            message=f"Group membership {result}: {username} -> {group_name}",
            metadata={"dry_run": dry_run, "username": username, "group_name": group_name},
            details={"command": list(command)},
        )

    def group_membership_removal_planned(
        self,
        *,
        actor: str,
        username: str,
        group_name: str,
        dry_run: bool,
    ) -> AuditEvent:
        """Log planned Linux group membership removal."""
        return self.log(
            actor=actor,
            action="group_membership_removal_planned",
            target_type="group_membership",
            target_id=f"{username}:{group_name}",
            result="planned",
            message=f"Group membership removal planned: {username} -> {group_name}",
            metadata={"dry_run": dry_run, "username": username, "group_name": group_name},
        )

    def group_membership_removal_executed(
        self,
        *,
        actor: str,
        username: str,
        group_name: str,
        dry_run: bool,
        result: str,
        command: tuple[str, ...],
    ) -> AuditEvent:
        """Log completed Linux group membership removal."""
        return self.log(
            actor=actor,
            action="group_membership_removal_executed",
            target_type="group_membership",
            target_id=f"{username}:{group_name}",
            result=result,
            message=f"Group membership removal {result}: {username} -> {group_name}",
            metadata={"dry_run": dry_run, "username": username, "group_name": group_name},
            details={"command": list(command)},
        )

    def user_creation_planned(self, *, actor: str, username: str, dry_run: bool) -> AuditEvent:
        """Log planned Linux user creation."""
        return self.log(
            actor=actor,
            action="user_creation_planned",
            target_type="user",
            target_id=username,
            result="planned",
            message=f"User creation planned: {username}",
            metadata={"dry_run": dry_run},
        )

    def user_creation_executed(
        self,
        *,
        actor: str,
        username: str,
        dry_run: bool,
        result: str,
        command: tuple[str, ...],
    ) -> AuditEvent:
        """Log completed Linux user creation."""
        return self.log(
            actor=actor,
            action="user_creation_executed",
            target_type="user",
            target_id=username,
            result=result,
            message=f"User creation {result}: {username}",
            metadata={"dry_run": dry_run},
            details={"command": list(command)},
        )

    def ssh_key_created(
        self,
        *,
        actor: str,
        key_id: str,
        user_id: str,
        key_kind: str,
        fingerprint: str,
    ) -> AuditEvent:
        """Log SSH key metadata creation."""
        return self.log(
            actor=actor,
            action="ssh_key_created",
            target_type=key_kind,
            target_id=key_id,
            result="succeeded",
            message=f"SSH key created: {key_kind}",
            metadata={"user_id": user_id, "key_kind": key_kind, "fingerprint": fingerprint},
        )

    def ssh_key_status_changed(
        self,
        *,
        actor: str,
        key_id: str,
        user_id: str,
        key_kind: str,
        enabled: bool,
    ) -> AuditEvent:
        """Log SSH key enablement changes."""
        result = "enabled" if enabled else "disabled"
        return self.log(
            actor=actor,
            action=f"ssh_key_{result}",
            target_type=key_kind,
            target_id=key_id,
            result=result,
            message=f"SSH key {result}: {key_kind}",
            metadata={"user_id": user_id, "key_kind": key_kind, "enabled": enabled},
        )

    def acl_update_planned(
        self,
        *,
        actor: str,
        path: str,
        group_name: str,
        permissions: str,
        dry_run: bool,
        acl_kind: str = "access",
    ) -> AuditEvent:
        """Log planned group ACL update."""
        acl_label = acl_kind.replace("_", " ").title()
        return self.log(
            actor=actor,
            action="acl_update_planned",
            target_type="acl",
            target_id=f"{path}:{acl_kind}:{group_name}",
            result="planned",
            message=f"{acl_label} ACL update planned: {group_name}:{permissions} on {path}",
            metadata={
                "dry_run": dry_run,
                "path": path,
                "group_name": group_name,
                "permissions": permissions,
                "acl_kind": acl_kind,
            },
        )

    def acl_update_executed(
        self,
        *,
        actor: str,
        path: str,
        group_name: str,
        permissions: str,
        dry_run: bool,
        result: str,
        command: tuple[str, ...],
        acl_kind: str = "access",
    ) -> AuditEvent:
        """Log completed group ACL update."""
        acl_label = acl_kind.replace("_", " ").title()
        return self.log(
            actor=actor,
            action="acl_update_executed",
            target_type="acl",
            target_id=f"{path}:{acl_kind}:{group_name}",
            result=result,
            message=f"{acl_label} ACL update {result}: {group_name}:{permissions} on {path}",
            metadata={
                "dry_run": dry_run,
                "path": path,
                "group_name": group_name,
                "permissions": permissions,
                "acl_kind": acl_kind,
            },
            details={"command": list(command)},
        )
