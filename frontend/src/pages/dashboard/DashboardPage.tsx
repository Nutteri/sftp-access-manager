import { useQuery } from "@tanstack/react-query";
import type { ReactElement, ReactNode } from "react";
import { Link } from "react-router-dom";

import { listJobs, getDriftReport, getFleetReadiness, getFleetWorkflows, listAuditEvents } from "../../api/operations";
import type {
  AuditEvent,
  DriftReport,
  FleetWorkflowSummary,
  SftpAccountReadinessSummary,
  SftpFleetReadiness,
  UserWorkflowSummary
} from "../../api/types";
import { ApiError } from "../../api/client";
import { usePrincipal } from "../../principal/PrincipalContext";
import { formatDateTime, StatusBadge } from "../admin/AdminPageFrame";
import { dashboardQueryKeys } from "./dashboardQueryKeys";

export function DashboardPage(): ReactElement {
  const { apiClient } = usePrincipal();
  const removals = useQuery({
    queryKey: ["dashboard", "key-removals"],
    queryFn: async () => (await listJobs(apiClient)).filter(job =>
      job.payload.personal_removal && job.status !== "succeeded"),
    retry:false,
    refetchInterval: q => q.state.data?.length && q.state.dataUpdateCount < 60 ? 5000 : false
  });
  const readinessQuery = useQuery({
    queryKey: dashboardQueryKeys.readiness,
    queryFn: () => getFleetReadiness(apiClient),
    retry: false
  });
  const workflowsQuery = useQuery({
    queryKey: dashboardQueryKeys.workflows,
    queryFn: () => getFleetWorkflows(apiClient),
    retry: false
  });
  const driftQuery = useQuery({
    queryKey: dashboardQueryKeys.drift,
    queryFn: () => getDriftReport(apiClient),
    retry: false
  });
  const auditQuery = useQuery({
    queryKey: dashboardQueryKeys.audit,
    queryFn: () => listAuditEvents(apiClient),
    retry: false
  });

  const isInitialLoading =
    readinessQuery.isLoading || workflowsQuery.isLoading || driftQuery.isLoading || auditQuery.isLoading;

  function refetchAll(): void {
    void removals.refetch();
    void readinessQuery.refetch();
    void workflowsQuery.refetch();
    void driftQuery.refetch();
    void auditQuery.refetch();
  }

  return (
    <section className="page-stack dashboard-page">
      <div className="page-heading page-heading-with-actions">
        <div>
          <p className="eyebrow">Operator dashboard</p>
          <h2>Dashboard</h2>
          <p>Review account readiness, configuration mismatches and recent changes.</p>
        </div>
        <div className="page-actions">
          <button className="primary-button" type="button" onClick={refetchAll}>
            Refresh
          </button>
        </div>
      </div>

      {isInitialLoading ? <p className="success-message neutral">Loading dashboard data...</p> : null}

      {removals.isError && <p role="alert">Unable to check personal key removals.</p>}
      {!!removals.data?.length && <section className="key-warning" role="alert">
        <h3>Unconfirmed personal key removals</h3>
        <p>Access may still work. Review failures and delays before retrying.</p>
        {removals.data.map(job => <p key={job.id}>
          <Link to={"/jobs/"+job.id}>{String(job.payload.username)} � {String(job.payload.personal_removal)}</Link>
          {" � "}{["pending","running"].includes(job.status)
            ? (Date.now() - Date.parse(job.created_at) >= 30000 ? "Delayed" : "In progress")
            : "Review required (" + job.status + ")"}
        </p>)}
      </section>}
      <ReadinessSummary data={readinessQuery.data} error={readinessQuery.error} />

      <div className="dashboard-grid">
        <WorkflowSummary data={workflowsQuery.data} error={workflowsQuery.error} />
        <DriftSummary data={driftQuery.data} error={driftQuery.error} />
      </div>

      <div className="dashboard-grid">
        <UsersAttentionTable readiness={readinessQuery.data} error={readinessQuery.error} />
        <WorkflowAttentionTable workflows={workflowsQuery.data} error={workflowsQuery.error} />
      </div>

      <RecentActivity events={auditQuery.data} error={auditQuery.error} />
    </section>
  );
}

function ReadinessSummary({
  data,
  error
}: {
  data: SftpFleetReadiness | undefined;
  error: Error | null;
}): ReactElement {
  if (error !== null) {
    return <DashboardError title="Readiness unavailable" error={error} />;
  }
  if (data === undefined) {
    return <SummaryCardGrid skeleton />;
  }

  const attentionCount = data.summary.warning + data.summary.failed + data.summary.unknown;
  return (
    <SummaryCardGrid>
      <SummaryCard title="Healthy users" value={data.summary.healthy} tone="healthy" to="/readiness" />
      <SummaryCard title="Warning users" value={data.summary.warning} tone="warning" to="/readiness" />
      <SummaryCard title="Failed users" value={data.summary.failed} tone="failed" to="/readiness" />
      <SummaryCard title="Needs attention" value={attentionCount} tone="attention" to="/readiness" />
    </SummaryCardGrid>
  );
}

function WorkflowSummary({
  data,
  error
}: {
  data: FleetWorkflowSummary | undefined;
  error: Error | null;
}): ReactElement {
  if (error !== null) {
    return <DashboardError title="Workflow summary unavailable" error={error} />;
  }
  if (data === undefined) {
    return <DashboardPanel title="Workflow summary">Loading workflows...</DashboardPanel>;
  }

  const totalWorkflowItems = data.users.length;
  const actionTotal = countTotal(data.action_counts);
  const issueTotal = countTotal(data.issue_counts);

  return (
    <DashboardPanel title="Workflow summary" action={<Link to="/workflows">View Workflows</Link>}>
      <dl className="metric-list">
        <Metric label="Total workflow items" value={totalWorkflowItems} />
        <Metric label="Users requiring action" value={data.totals.users_needing_attention} />
        <Metric label="Pending approvals" value={data.totals.users_with_pending_approvals} />
        <Metric label="Synchronization needed" value={data.totals.users_with_reconciliation_needed} />
        <Metric label="Action count" value={actionTotal} />
        <Metric label="Issue count" value={issueTotal} />
      </dl>
      {data.totals.users_with_pending_approvals > 0 ? <Link to="/approvals">Review pending approvals</Link> : null}
      <KeyValueChips values={data.action_counts} emptyLabel="No workflow actions pending." />
    </DashboardPanel>
  );
}

function DriftSummary({
  data,
  error
}: {
  data: DriftReport | undefined;
  error: Error | null;
}): ReactElement {
  if (error !== null) {
    return <DashboardError title="Configuration mismatches unavailable" error={error} />;
  }
  if (data === undefined) {
    return <DashboardPanel title="Configuration mismatches">Checking for mismatches...</DashboardPanel>;
  }

  return (
    <DashboardPanel title="Configuration mismatches">
      <div className="drift-state">
        <StatusBadge active={!data.has_drift} activeText="no mismatches" inactiveText="mismatches found" />
        <strong>{data.items.length} findings</strong>
      </div>
      <KeyValueChips values={countBy(data.items, (item) => item.resource_type)} emptyLabel="No configuration mismatches." />
    </DashboardPanel>
  );
}

function RecentActivity({
  events,
  error
}: {
  events: AuditEvent[] | undefined;
  error: Error | null;
}): ReactElement {
  if (error !== null) {
    return <DashboardError title="Recent activity unavailable" error={error} />;
  }
  if (events === undefined) {
    return <DashboardPanel title="Recent activity">Loading activity...</DashboardPanel>;
  }

  const recentEvents = [...events]
    .sort((left, right) => new Date(right.timestamp).getTime() - new Date(left.timestamp).getTime())
    .slice(0, 6);

  return (
    <DashboardPanel title="Recent activity" action={<Link to="/audit">View All Audit Events</Link>}>
      {recentEvents.length === 0 ? (
        <p className="muted">No recent audit events were returned.</p>
      ) : (
        <ol className="activity-list">
          {recentEvents.map((event) => (
            <li key={event.id}>
              <time>{formatDateTime(event.timestamp)}</time>
              <div>
                <strong>{event.action}</strong>
                <span>
                  {event.actor} · {event.target_type}
                  {event.target_id !== null ? `:${event.target_id}` : ""}
                </span>
              </div>
            </li>
          ))}
        </ol>
      )}
    </DashboardPanel>
  );
}

function UsersAttentionTable({
  readiness,
  error
}: {
  readiness: SftpFleetReadiness | undefined;
  error: Error | null;
}): ReactElement {
  if (error !== null) {
    return <DashboardError title="Users needing attention unavailable" error={error} />;
  }
  if (readiness === undefined) {
    return <DashboardPanel title="Users needing attention">Loading readiness...</DashboardPanel>;
  }

  const rows = readiness.users
    .filter((user) => user.overall_status !== "healthy")
    .sort(compareReadinessUsers)
    .slice(0, 6);

  return (
    <DashboardPanel title="Users needing attention" action={<Link to="/readiness">View Readiness</Link>}>
      {rows.length === 0 ? (
        <p className="muted">No users currently need attention.</p>
      ) : (
        <DashboardTable
          columns={["Username", "Status", "Issues"]}
          rows={rows.map((user) => [
            user.username,
            user.overall_status,
            String(user.blocking_issue_count + user.warning_count)
          ])}
        />
      )}
    </DashboardPanel>
  );
}

function WorkflowAttentionTable({
  workflows,
  error
}: {
  workflows: FleetWorkflowSummary | undefined;
  error: Error | null;
}): ReactElement {
  if (error !== null) {
    return <DashboardError title="Pending workflow activity unavailable" error={error} />;
  }
  if (workflows === undefined) {
    return <DashboardPanel title="Pending workflow activity">Loading workflows...</DashboardPanel>;
  }

  const rows = workflows.users
    .filter((user) => user.next_step_count > 0 || user.issue_count > 0)
    .sort(compareWorkflowUsers)
    .slice(0, 6);

  return (
    <DashboardPanel title="Pending workflow activity" action={<Link to="/workflows">View Workflows</Link>}>
      {rows.length === 0 ? (
        <p className="muted">No pending workflow activity was returned.</p>
      ) : (
        <DashboardTable
          columns={["User", "Priority", "Actions"]}
          rows={rows.map((user) => [user.username, user.priority, String(user.next_step_count)])}
        />
      )}
    </DashboardPanel>
  );
}

function SummaryCardGrid({
  children,
  skeleton = false
}: {
  children?: ReactNode;
  skeleton?: boolean;
}): ReactElement {
  if (skeleton) {
    return (
      <div className="summary-card-grid">
        {["Healthy users", "Warning users", "Failed users", "Needs attention"].map((title) => (
          <SummaryCard key={title} title={title} value="..." tone="neutral" to="/readiness" />
        ))}
      </div>
    );
  }
  return <div className="summary-card-grid">{children}</div>;
}

function SummaryCard({
  title,
  value,
  tone,
  to
}: {
  title: string;
  value: number | string;
  tone: "healthy" | "warning" | "failed" | "attention" | "neutral";
  to: string;
}): ReactElement {
  return (
    <Link className={`summary-card ${tone}`} to={to} aria-label={`${title} ${value}`}>
      <span>{title}</span>
      <strong>{value}</strong>
    </Link>
  );
}

function DashboardPanel({
  title,
  action,
  children
}: {
  title: string;
  action?: ReactNode;
  children: ReactNode;
}): ReactElement {
  return (
    <article className="placeholder-card dashboard-panel">
      <div className="card-title-row">
        <h3>{title}</h3>
        {action !== undefined ? <div className="panel-action">{action}</div> : null}
      </div>
      {typeof children === "string" ? <p className="muted">{children}</p> : children}
    </article>
  );
}

function DashboardError({ title, error }: { title: string; error: Error }): ReactElement {
  const message =
    error instanceof ApiError && (error.status === 401 || error.status === 403)
      ? "You are not authorized to view this dashboard data for this root."
      : error.message;

  return (
    <DashboardPanel title={title}>
      <p className="inline-error">{message}</p>
    </DashboardPanel>
  );
}

function DashboardTable({ columns, rows }: { columns: string[]; rows: string[][] }): ReactElement {
  return (
    <div className="table-wrap compact-table">
      <table className="data-table">
        <thead>
          <tr>
            {columns.map((column) => (
              <th key={column}>{column}</th>
            ))}
          </tr>
        </thead>
        <tbody>
          {rows.map((row) => (
            <tr key={row.join(":")}>
              {row.map((cell) => (
                <td key={cell}>{cell}</td>
              ))}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

function Metric({ label, value }: { label: string; value: number }): ReactElement {
  return (
    <div>
      <dt>{label}</dt>
      <dd>{value}</dd>
    </div>
  );
}

function KeyValueChips({ values, emptyLabel }: { values: Record<string, number>; emptyLabel: string }): ReactElement {
  const entries = Object.entries(values).filter(([, value]) => value > 0);
  if (entries.length === 0) {
    return <p className="muted">{emptyLabel}</p>;
  }
  return (
    <ul className="chip-list">
      {entries.map(([key, value]) => (
        <li key={key}>
          {key}: <strong>{value}</strong>
        </li>
      ))}
    </ul>
  );
}

function countTotal(values: Record<string, number>): number {
  return Object.values(values).reduce((total, value) => total + value, 0);
}

function countBy<T>(items: T[], getKey: (item: T) => string): Record<string, number> {
  return items.reduce<Record<string, number>>((counts, item) => {
    const key = getKey(item);
    counts[key] = (counts[key] ?? 0) + 1;
    return counts;
  }, {});
}

function compareReadinessUsers(left: SftpAccountReadinessSummary, right: SftpAccountReadinessSummary): number {
  const statusRank: Record<string, number> = { failed: 0, warning: 1, unknown: 2, healthy: 3 };
  const leftRank = statusRank[left.overall_status] ?? 4;
  const rightRank = statusRank[right.overall_status] ?? 4;
  if (leftRank !== rightRank) {
    return leftRank - rightRank;
  }
  return right.blocking_issue_count + right.warning_count - (left.blocking_issue_count + left.warning_count);
}

function compareWorkflowUsers(left: UserWorkflowSummary, right: UserWorkflowSummary): number {
  const priorityRank: Record<string, number> = { high: 0, medium: 1, low: 2 };
  const leftRank = priorityRank[left.priority] ?? 3;
  const rightRank = priorityRank[right.priority] ?? 3;
  if (leftRank !== rightRank) {
    return leftRank - rightRank;
  }
  return right.next_step_count - left.next_step_count;
}
