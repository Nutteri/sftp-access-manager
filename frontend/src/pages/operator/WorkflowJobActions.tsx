import {Confirmation} from "../../components/Foundation";
import { useState, type FormEvent, type ReactElement } from "react";
import { Link } from "react-router-dom";

import type {
  AdminNextStep,
  BulkWorkflowReconcileJobResult,
  UserWorkflowSummary,
  WorkflowReconcileJobResult
} from "../../api/types";
import { ReadinessBadge } from "./OperatorShared";

type ReconcileDialogState =
  | {
      mode: "single";
      username: string;
    }
  | {
      mode: "bulk";
      userCount: number;
    };

export type WorkflowJobResultValue = WorkflowReconcileJobResult | BulkWorkflowReconcileJobResult;

export function WorkflowActionButton({
  onClick,
  disabled = false,
  isPending = false,
  compact = false
}: {
  onClick: () => void;
  disabled?: boolean;
  isPending?: boolean;
  compact?: boolean;
}): ReactElement {
  return (
    <button
      className={`primary-button${compact ? " compact" : ""}`}
      type="button"
      disabled={disabled || isPending}
      onClick={onClick}
    >
      {isPending ? "Creating..." : "Plan synchronization"}
    </button>
  );
}

export function ReconcileJobDialog({
  state,
  isSubmitting,
  error,
  onCancel,
  onConfirm
}: {
  state: ReconcileDialogState;
  isSubmitting: boolean;
  error: ReactElement | null;
  onCancel: () => void;
  onConfirm: (reason: string | null) => void;
}): ReactElement {
  const [reason, setReason] = useState("");

  function submit(event: FormEvent<HTMLFormElement>): void {
    event.preventDefault();
    onConfirm(state.mode === "bulk" ? reason.trim() || null : null);
  }

  return (
    <Confirmation title="Plan synchronization" busy={isSubmitting} cancel={onCancel}>
      <form className="review-dialog" onSubmit={submit}>
        {state.mode === "single" ? (
          <p>Prepare a synchronization job for {state.username}.</p>
        ) : (
          <p>Prepare one synchronization job for {state.userCount} selected users.</p>
        )}
        <p className="muted">This creates reviewable JobActions. No Linux changes are executed.</p>
        {state.mode === "bulk" ? (
          <label>
            <span>Reason</span>
            <textarea value={reason} onChange={(event) => setReason(event.target.value)} />
          </label>
        ) : null}
        {error}
        <div className="modal-actions">
          <button className="secondary-button" type="button" onClick={onCancel} disabled={isSubmitting}>
            Cancel
          </button>
          <button className="primary-button" type="submit" disabled={isSubmitting}>
            {isSubmitting ? "Creating..." : "Create Job"}
          </button>
        </div>
      </form>
    </Confirmation>
  );
}

export function WorkflowJobResult({
  result,
  affectedUsers
}: {
  result: WorkflowJobResultValue;
  affectedUsers?: number;
}): ReactElement {
  const userCount = affectedUsers ?? ("user_count" in result ? result.user_count : undefined);
  return (
    <article className="placeholder-card workflow-job-result" aria-label="Workflow job creation result">
      <div className="card-title-row">
        <div>
          <h3>Synchronization job created</h3>
          <p className="muted">{result.job_id}</p>
        </div>
        <ReadinessBadge status={result.job_status} />
      </div>
      <dl className="detail-grid">
        {userCount !== undefined ? (
          <div>
            <dt>Affected users</dt>
            <dd>{userCount}</dd>
          </div>
        ) : null}
        <div>
          <dt>Action count</dt>
          <dd>{result.action_count}</dd>
        </div>
        <div>
          <dt>Approval required</dt>
          <dd>{result.approval_required ? "yes" : "no"}</dd>
        </div>
        <div>
          <dt>Action types</dt>
          <dd>{result.action_types.length > 0 ? result.action_types.join(", ") : "none"}</dd>
        </div>
      </dl>
      <Link className="primary-button" to={result.job_route || `/jobs/${result.job_id}`}>
        View Job
      </Link>
    </article>
  );
}

export function isReconcileWorkflowStep(step: AdminNextStep): boolean {
  const descriptor = step.action_descriptor;
  return [step.step_type, descriptor.action_type, descriptor.route, descriptor.label]
    .some((value) => isReconcileTerm(value));
}

export function isReconcileWorkflowRow(row: UserWorkflowSummary): boolean {
  return row.top_action_type !== null && isReconcileTerm(row.top_action_type);
}

function isReconcileTerm(value: string): boolean {
  const normalized = value.toLowerCase();
  return normalized.includes("reconcile") || normalized.includes("reconciliation");
}
