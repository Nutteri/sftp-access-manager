import type { ReactElement, ReactNode } from "react";
import { Link } from "react-router-dom";

import type { JobAction } from "../../api/types";
import { formatDateTime } from "../admin/AdminPageFrame";
import { EmptyPanel, ErrorPanel, LoadingPanel, OperatorPageFrame, statusClass } from "../operator/OperatorShared";

export { EmptyPanel, ErrorPanel, LoadingPanel, OperatorPageFrame };

export type ActionSummary = {
  total: number;
  approved: number;
  pendingApproval: number;
  approvalNotRequired: number;
  applied: number;
  applyPending: number;
  applyFailed: number;
};

export function summarizeActions(actions: JobAction[]): ActionSummary {
  return {
    total: actions.length,
    approved: actions.filter((action) => action.approved).length,
    pendingApproval: actions.filter((action) => action.approval_required && !action.approved).length,
    approvalNotRequired: actions.filter((action) => !action.approval_required).length,
    applied: actions.filter((action) => action.apply_status === "applied").length,
    applyPending: actions.filter((action) => ["pending", "approved"].includes(action.apply_status)).length,
    applyFailed: actions.filter((action) => ["failed", "refused"].includes(action.apply_status)).length
  };
}

export function JobStatusBadge({ status }: { status: string }): ReactElement {
  return <span className={`readiness-badge ${statusClass(status)}`}>{status}</span>;
}

export function ApprovalStatusBadge({ action }: { action: JobAction }): ReactElement {
  const label = approvalStatus(action);
  return <span className={`readiness-badge ${approvalClass(label)}`}>{label}</span>;
}

export function ApplyStatusBadge({ status }: { status: string }): ReactElement {
  return <span className={`readiness-badge ${applyClass(status)}`}>{status}</span>;
}

export function JobLink({ jobId, children }: { jobId: string; children?: ReactNode }): ReactElement {
  return (
    <Link className="table-link" to={`/jobs/${encodeURIComponent(jobId)}`}>
      {children ?? jobId}
    </Link>
  );
}

export function ScopeText({ action }: { action: JobAction }): ReactElement {
  return (
    <span>
      {action.resource_scope ?? action.managed_root ?? action.resource_id ?? "not exposed"}
    </span>
  );
}

export function approvalSource(action: JobAction): string {
  if (action.approved_by === "portal-removal-policy") return "Automatic · Personal key removal";
  if (action.approved_by === "portal-enrollment-policy") return "Automatic · Personal enrollment";
  return action.approved_by ?? "not approved";
}

export function ActionMetadata({ action }: { action: JobAction }): ReactElement {
  return (
    <dl className="detail-grid">
      <div>
        <dt>Action type</dt>
        <dd>{action.canonical_action_kind || action.action_kind}</dd>
      </div>
      <div>
        <dt>Description</dt>
        <dd>{action.description}</dd>
      </div>
      <div>
        <dt>Resource type</dt>
        <dd>{action.resource_type ?? "not exposed"}</dd>
      </div>
      <div>
        <dt>Scope</dt>
        <dd>
          <ScopeText action={action} />
        </dd>
      </div>
      <div>
        <dt>Approval state</dt>
        <dd>
          <ApprovalStatusBadge action={action} />
        </dd>
      </div>
      <div>
        <dt>Execution status</dt>
        <dd>
          <ApplyStatusBadge status={action.apply_status} />
        </dd>
      </div>
      <div>
        <dt>Approved by</dt>
        <dd>{approvalSource(action)}</dd>
      </div>
      <div>
        <dt>Approved at</dt>
        <dd>{action.approved_at !== null ? formatDateTime(action.approved_at) : "not approved"}</dd>
      </div>
      <div>
        <dt>Created at</dt>
        <dd>{formatDateTime(action.created_at)}</dd>
      </div>
      {action.apply_error && /^User manager /.test(action.apply_error) && <div role="alert">
        <dt>Account provisioning blocked</dt>
        <dd>{action.apply_error} Check the qualification service journal before reapproval.
          Deletion may already have removed the account. Verify its UID before retrying.</dd>
      </div>}
      {action.apply_error?.startsWith("Interrupted execution.") && <div role="alert">
        <dt>Host outcome unknown</dt>
        <dd>The change may have taken effect even if no attempts were recorded. Compare desired and observed state before retrying.</dd>
      </div>}
      <div>
        <dt>Recorded attempts</dt>
        <dd>{action.execution_attempts}</dd>
      </div>
    </dl>
  );
}

export function approvalStatus(action: JobAction): string {
  if (["rejected", "retired", "withdrawn", "cancelled"].includes(action.apply_status)) return action.apply_status;
  if (!action.approval_required) {
    return "not required";
  }
  if (action.approved) {
    return "approved";
  }
  return "pending";
}

export function canApprove(action: JobAction): boolean {
  return action.approval_required && !action.approved && action.apply_status === "pending";
}

export function canReapprove(action: JobAction): boolean {
  return action.approval_required && (["withdrawn", "failed", "refused"].includes(action.apply_status) ||
    (action.approved && ["pending", "approved"].includes(action.apply_status)));
}

function approvalClass(label: string): string {
  if (label === "approved" || label === "not required") {
    return "healthy";
  }
  return "warning";
}

function applyClass(status: string): string {
  if (status === "applied") {
    return "healthy";
  }
  if (status === "failed" || status === "refused") {
    return "failed";
  }
  if (status === "applying") {
    return "warning";
  }
  return "unknown";
}
