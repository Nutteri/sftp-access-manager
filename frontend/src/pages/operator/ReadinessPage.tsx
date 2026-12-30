import { useQuery } from "@tanstack/react-query";
import { useMemo, useState, type ReactElement } from "react";

import { getFleetReadiness, getFleetWorkflows } from "../../api/operations";
import type { SftpAccountReadinessSummary, UserWorkflowSummary } from "../../api/types";
import { usePrincipal } from "../../principal/PrincipalContext";
import {
  DetailLink,
  EmptyPanel,
  ErrorPanel,
  issueCount,
  LoadingPanel,
  OperatorPageFrame,
  ReadinessBadge
} from "./OperatorShared";
import { operatorQueryKeys } from "./operatorQueryKeys";

const readinessStatuses = ["all", "healthy", "warning", "failed", "unknown"] as const;

export function ReadinessPage(): ReactElement {
  const { apiClient } = usePrincipal();
  const [statusFilter, setStatusFilter] = useState<(typeof readinessStatuses)[number]>("all");
  const [needsAttention, setNeedsAttention] = useState(false);
  const readinessQuery = useQuery({
    queryKey: operatorQueryKeys.readiness,
    queryFn: () => getFleetReadiness(apiClient),
    retry: false
  });
  const workflowsQuery = useQuery({
    queryKey: operatorQueryKeys.workflows,
    queryFn: () => getFleetWorkflows(apiClient),
    retry: false
  });

  const workflowsByUser = new Map((workflowsQuery.data?.users ?? []).map((row) => [row.user_id, row]));
  const rows = useMemo(() => {
    return (readinessQuery.data?.users ?? []).filter((user) => {
      if (statusFilter !== "all" && user.overall_status !== statusFilter) {
        return false;
      }
      return !needsAttention || user.overall_status !== "healthy";
    });
  }, [needsAttention, readinessQuery.data?.users, statusFilter]);

  return (
    <OperatorPageFrame
      title="Readiness"
      description="Fleet readiness summaries from the backend readiness API."
      actions={
        <div className="filter-row">
          <label>
            <span>Status</span>
            <select value={statusFilter} onChange={(event) => setStatusFilter(event.target.value as typeof statusFilter)}>
              {readinessStatuses.map((status) => (
                <option key={status} value={status}>
                  {status}
                </option>
              ))}
            </select>
          </label>
          <label className="checkbox-field inline-checkbox">
            <input
              type="checkbox"
              checked={needsAttention}
              onChange={(event) => setNeedsAttention(event.target.checked)}
            />
            <span>Needs attention</span>
          </label>
        </div>
      }
    >
      {readinessQuery.isLoading ? <LoadingPanel label="Loading readiness..." /> : null}
      {readinessQuery.error !== null ? <ErrorPanel title="Readiness unavailable" error={readinessQuery.error} /> : null}
      {readinessQuery.data !== undefined && rows.length === 0 ? (
        <EmptyPanel title="No readiness rows" detail="No users matched the current readiness filters." />
      ) : null}
      {readinessQuery.data !== undefined && rows.length > 0 ? (
        <ReadinessTable rows={rows} workflowsByUser={workflowsByUser} />
      ) : null}
    </OperatorPageFrame>
  );
}

function ReadinessTable({
  rows,
  workflowsByUser
}: {
  rows: SftpAccountReadinessSummary[];
  workflowsByUser: Map<string, UserWorkflowSummary>;
}): ReactElement {
  return (
    <div className="table-wrap responsive-evidence">
      <table className="data-table">
        <thead>
          <tr>
            <th>Username</th>
            <th>Readiness</th>
            <th>Issues</th>
            <th>Pending approvals</th>
            <th>Pending workflow</th>
          </tr>
        </thead>
        <tbody>
          {rows.map((user) => {
            const workflow = workflowsByUser.get(user.user_id);
            return (
              <tr key={user.user_id}>
                <td data-label="Username">
                  <DetailLink to={`/users/${user.user_id}`}>{user.username}</DetailLink>
                </td>
                <td data-label="Readiness">
                  <ReadinessBadge status={user.overall_status} />
                </td>
                <td data-label="Issues">{issueCount(user.blocking_issue_count, user.warning_count)}</td>
                <td data-label="Pending approvals">{user.pending_approval_count}</td>
                <td data-label="Pending workflow">{workflow !== undefined ? workflow.next_step_count : user.pending_action_count}</td>
              </tr>
            );
          })}
        </tbody>
      </table>
    </div>
  );
}
