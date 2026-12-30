import { useCanManage } from "../../components/Navigation";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useMemo, useState, type ReactElement } from "react";

import { createBulkWorkflowReconcileJob, createUserWorkflowReconcileJob, getFleetWorkflows } from "../../api/operations";
import type { BulkWorkflowReconcileJobResult, UserWorkflowSummary, WorkflowReconcileJobResult } from "../../api/types";
import { usePrincipal } from "../../principal/PrincipalContext";
import {
  DetailLink,
  EmptyPanel,
  ErrorPanel,
  LoadingPanel,
  OperatorPageFrame,
  ReadinessBadge,
  friendlyError
} from "./OperatorShared";
import {
  ReconcileJobDialog,
  WorkflowActionButton,
  WorkflowJobResult,
  isReconcileWorkflowRow
} from "./WorkflowJobActions";
import { jobQueryKeys } from "../jobs/jobQueryKeys";
import { operatorQueryKeys } from "./operatorQueryKeys";

const priorities = ["all", "critical", "high", "normal", "low"] as const;

type ReconcileDialogState =
  | {
      mode: "single";
      row: UserWorkflowSummary;
    }
  | {
      mode: "bulk";
      rows: UserWorkflowSummary[];
    }
  | null;

export function WorkflowsPage(): ReactElement {
  const manage=useCanManage();
  const { apiClient } = usePrincipal();
  const queryClient = useQueryClient();
  const [priorityFilter, setPriorityFilter] = useState<(typeof priorities)[number]>("all");
  const [selectedUserIds, setSelectedUserIds] = useState<Set<string>>(new Set());
  const [dialogState, setDialogState] = useState<ReconcileDialogState>(null);
  const [jobResult, setJobResult] = useState<WorkflowReconcileJobResult | BulkWorkflowReconcileJobResult | null>(null);
  const workflowsQuery = useQuery({
    queryKey: operatorQueryKeys.workflows,
    queryFn: () => getFleetWorkflows(apiClient),
    retry: false
  });
  const rows = useMemo(() => {
    return (workflowsQuery.data?.users ?? []).filter(
      (user) => priorityFilter === "all" || user.priority === priorityFilter
    );
  }, [priorityFilter, workflowsQuery.data?.users]);
  const selectedRows = rows.filter((row) => selectedUserIds.has(row.user_id));
  const allVisibleSelected = rows.length > 0 && rows.every((row) => selectedUserIds.has(row.user_id));
  const createSingleMutation = useMutation({
    mutationFn: (row: UserWorkflowSummary) => createUserWorkflowReconcileJob(apiClient, row.user_id),
    onSuccess: async (result) => {
      setJobResult(result);
      setDialogState(null);
      await invalidateWorkflowJobState(queryClient);
    }
  });
  const createBulkMutation = useMutation({
    mutationFn: ({ rows: requestRows, reason }: { rows: UserWorkflowSummary[]; reason: string | null }) =>
      createBulkWorkflowReconcileJob(apiClient, {
        user_ids: requestRows.map((row) => row.user_id),
        reason
      }),
    onSuccess: async (result) => {
      setJobResult(result);
      setDialogState(null);
      setSelectedUserIds(new Set());
      await invalidateWorkflowJobState(queryClient);
    }
  });

  function toggleSelected(userId: string): void {
    setSelectedUserIds((current) => {
      const next = new Set(current);
      if (next.has(userId)) {
        next.delete(userId);
      } else {
        next.add(userId);
      }
      return next;
    });
  }

  function toggleAllVisible(): void {
    setSelectedUserIds((current) => {
      const next = new Set(current);
      if (allVisibleSelected) {
        rows.forEach((row) => next.delete(row.user_id));
      } else {
        rows.forEach((row) => next.add(row.user_id));
      }
      return next;
    });
  }

  function confirmDialog(reason: string | null): void {
    if (dialogState?.mode === "single") {
      createSingleMutation.mutate(dialogState.row);
      return;
    }
    if (dialogState?.mode === "bulk") {
      createBulkMutation.mutate({ rows: dialogState.rows, reason });
    }
  }

  const mutationError = createSingleMutation.error ?? createBulkMutation.error;

  return (
    <OperatorPageFrame
      title="Workflows"
      description="Fleet administrative workflow summaries and pending operator guidance."
      actions={
        <div className="filter-row">
          <label>
            <span>Priority</span>
            <select value={priorityFilter} onChange={(event) => setPriorityFilter(event.target.value as typeof priorityFilter)}>
              {priorities.map((priority) => (
                <option key={priority} value={priority}>
                  {priority}
                </option>
              ))}
              </select>
            </label>
            <button
              className="primary-button"
              type="button"
              disabled={!manage || selectedRows.length === 0 || createBulkMutation.isPending}
              onClick={() => setDialogState({ mode: "bulk", rows: selectedRows })}
            >
              Plan bulk synchronization
            </button>
          </div>
        }
    >
      {workflowsQuery.isLoading ? <LoadingPanel label="Loading workflows..." /> : null}
      {workflowsQuery.error !== null ? <ErrorPanel title="Workflows unavailable" error={workflowsQuery.error} /> : null}
      {jobResult !== null ? <WorkflowJobResult result={jobResult} /> : null}
      {mutationError !== null ? (
        <article className="placeholder-card error-card" role="alert">
          <h3>Workflow job creation failed</h3>
          <p>{friendlyError(mutationError)}</p>
        </article>
      ) : null}
      {workflowsQuery.data !== undefined ? (
        <article className="placeholder-card">
          <h3>Workflow totals</h3>
          <dl className="metric-list">
            <div>
              <dt>Users needing attention</dt>
              <dd>{workflowsQuery.data.totals.users_needing_attention}</dd>
            </div>
            <div>
              <dt>Pending approvals</dt>
              <dd>{workflowsQuery.data.totals.users_with_pending_approvals}</dd>
            </div>
            <div>
              <dt>Synchronization needed</dt>
              <dd>{workflowsQuery.data.totals.users_with_reconciliation_needed}</dd>
            </div>
            <div>
              <dt>Healthy users</dt>
              <dd>{workflowsQuery.data.totals.healthy_users}</dd>
            </div>
          </dl>
        </article>
      ) : null}
      {workflowsQuery.data !== undefined && rows.length === 0 ? (
        <EmptyPanel title="No workflow rows" detail="No users matched the current workflow filters." />
      ) : null}
      {workflowsQuery.data !== undefined && rows.length > 0 ? (
        <div className="table-wrap responsive-evidence">
          <table className="data-table">
            <thead>
              <tr>
                <th>
                  <label className="checkbox-field compact-checkbox">
                    <input
                      type="checkbox"
                      checked={allVisibleSelected}
                      aria-label="Select all visible workflows"
                      onChange={toggleAllVisible}
                    />
                    <span>Select</span>
                  </label>
                </th>
                <th>User</th>
                <th>Priority</th>
                <th>Actions</th>
                <th>Issues</th>
                <th>Workflow state</th>
                <th>Job</th>
              </tr>
            </thead>
            <tbody>
              {rows.map((user) => (
                <tr key={user.user_id}>
                  <td data-label="Select">
                    <input
                      type="checkbox"
                      checked={selectedUserIds.has(user.user_id)}
                      aria-label={`Select ${user.username}`}
                      onChange={() => toggleSelected(user.user_id)}
                    />
                  </td>
                  <td data-label="User">
                    <DetailLink to={`/users/${user.user_id}`}>{user.username}</DetailLink>
                  </td>
                  <td data-label="Priority">
                    <ReadinessBadge status={user.priority} />
                  </td>
                  <td data-label="Actions">{user.next_step_count}</td>
                  <td data-label="Issues">{user.issue_count}</td>
                  <td data-label="Workflow state">{user.overall_status}</td>
                  <td data-label="Job">
                    {manage && isReconcileWorkflowRow(user) ? (
                      <WorkflowActionButton
                        onClick={() => setDialogState({ mode: "single", row: user })}
                        isPending={createSingleMutation.isPending}
                        compact
                      />
                    ) : (
                      <span className="muted">not available</span>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      ) : null}
      {dialogState !== null ? (
        <ReconcileJobDialog
          state={
            dialogState.mode === "single"
              ? { mode: "single", username: dialogState.row.username }
              : { mode: "bulk", userCount: dialogState.rows.length }
          }
          isSubmitting={createSingleMutation.isPending || createBulkMutation.isPending}
          error={mutationError !== null ? <p className="inline-error">{friendlyError(mutationError)}</p> : null}
          onCancel={() => setDialogState(null)}
          onConfirm={confirmDialog}
        />
      ) : null}
    </OperatorPageFrame>
  );
}

async function invalidateWorkflowJobState(queryClient: ReturnType<typeof useQueryClient>): Promise<void> {
  await Promise.all([
    queryClient.invalidateQueries({ queryKey: operatorQueryKeys.workflows }),
    queryClient.invalidateQueries({ queryKey: jobQueryKeys.jobs })
  ]);
}
