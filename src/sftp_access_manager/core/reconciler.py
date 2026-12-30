"""Read-only reconciliation plan generation."""

from __future__ import annotations

from dataclasses import replace

from sftp_access_manager.core.drift import DriftReport
from sftp_access_manager.core.models import ActionPlan, PlannedAction


class ReconcilerService:
    """Convert drift findings into an ordered remediation plan without execution."""

    def plan_from_drift_report(self, report: DriftReport) -> ActionPlan:
        """Return remediation actions suggested by drift findings."""
        actions = tuple(
            planned_action_for_drift(action)
            for action in (item.suggested_planned_action for item in report.items)
            if action is not None
        )
        return ActionPlan(actions=actions, dry_run=True)


def planned_action_for_drift(action: PlannedAction) -> PlannedAction:
    """Copy a drift suggestion and require approval for destructive actions."""
    return replace(action, requires_approval=action.requires_approval or action.destructive)
