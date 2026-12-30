import { useQuery } from "@tanstack/react-query";
import { useMemo, useState, type ReactElement } from "react";
import { Link, useParams } from "react-router-dom";

import {
  getUser,
  getUserNextSteps,
  getUserReadiness,
  getUserWorkflowEvents,
  getFleetReadiness,
  getFleetWorkflows
} from "../../api/operations";
import type { AdminNextStep, SftpAccountReadinessCheck, WorkflowEvent } from "../../api/types";
import { usePrincipal } from "../../principal/PrincipalContext";
import { formatDateTime, StatusBadge } from "../admin/AdminPageFrame";
import {
  EmptyPanel,
  ErrorPanel,
  LoadingPanel,
  OperatorPageFrame,
  ReadinessBadge,
  SeverityBadge,
  statusClass
} from "./OperatorShared";
import { operatorQueryKeys } from "./operatorQueryKeys";

export function UserDetailPage(): ReactElement {
  const { userId = "" } = useParams();
  const { apiClient } = usePrincipal();
  const [eventTypeFilter, setEventTypeFilter] = useState("");
  const userQuery = useQuery({
    queryKey: operatorQueryKeys.user(userId),
    queryFn: () => getUser(apiClient, userId),
    enabled: userId.length > 0,
    retry: false
  });
  const readinessQuery = useQuery({
    queryKey: operatorQueryKeys.userReadiness(userId),
    queryFn: () => getUserReadiness(apiClient, userId),
    enabled: userId.length > 0,
    retry: false
  });
  const nextStepsQuery = useQuery({
    queryKey: operatorQueryKeys.userNextSteps(userId),
    queryFn: () => getUserNextSteps(apiClient, userId),
    enabled: userId.length > 0,
    retry: false
  });
  const workflowEventsQuery = useQuery({
    queryKey: operatorQueryKeys.userWorkflowEvents(userId, eventTypeFilter),
    queryFn: () => getUserWorkflowEvents(apiClient, userId, eventTypeFilter),
    enabled: userId.length > 0,
    retry: false
  });
  const fleetReadinessQuery = useQuery({
    queryKey: operatorQueryKeys.readiness,
    queryFn: () => getFleetReadiness(apiClient),
    retry: false
  });
  const fleetWorkflowsQuery = useQuery({
    queryKey: operatorQueryKeys.workflows,
    queryFn: () => getFleetWorkflows(apiClient),
    retry: false
  });

  const user = userQuery.data;
  const readinessSummary = fleetReadinessQuery.data?.users.find((row) => row.user_id === userId);
  const workflowSummary = fleetWorkflowsQuery.data?.users.find((row) => row.user_id === userId);
  const eventTypes = useMemo(() => {
    const events = workflowEventsQuery.data?.events ?? [];
    return [...new Set(events.map((event) => event.event_type))].sort();
  }, [workflowEventsQuery.data?.events]);

  return (
    <OperatorPageFrame
      title={user?.username ?? "User Detail"}
      description="Managed user operational detail from backend readiness and workflow APIs."
      actions={
        <div className="page-actions">
          <Link className="secondary-button" to="/users">
            Back to users
          </Link>
          <Link className="secondary-button" to="/readiness">
            Fleet readiness
          </Link>
          <Link className="secondary-button" to="/workflows">
            Workflows
          </Link>
        </div>
      }
    >
      {userQuery.isLoading ? <LoadingPanel label="Loading user..." /> : null}
      {userQuery.error !== null ? <ErrorPanel title="User unavailable" error={userQuery.error} /> : null}
      {user !== undefined ? (
        <article className="placeholder-card detail-card" aria-label="User details">
          <div className="card-title-row">
            <div>
              <h3>{user.username}</h3>
              <p className="muted">{user.id}</p>
            </div>
            <StatusBadge active={user.enabled} activeText="enabled" inactiveText="disabled" />
          </div>
          <dl className="detail-grid">
            <div>
              <dt>Managed SFTP root</dt>
              <dd>{user.sftp_root_path ?? "not configured"}</dd>
            </div>
            <div>
              <dt>Role memberships</dt>
              <dd>not exposed by current user API</dd>
            </div>
            <div>
              <dt>Key summary</dt>
              <dd>not exposed by current user API</dd>
            </div>
            <div>
              <dt>Readiness</dt>
              <dd>{readinessSummary !== undefined ? <ReadinessBadge status={readinessSummary.overall_status} /> : "loading"}</dd>
            </div>
            <div>
              <dt>Issues</dt>
              <dd>
                {readinessSummary !== undefined
                  ? readinessSummary.blocking_issue_count + readinessSummary.warning_count
                  : "loading"}
              </dd>
            </div>
            <div>
              <dt>Pending workflow</dt>
              <dd>{workflowSummary !== undefined ? workflowSummary.next_step_count : "loading"}</dd>
            </div>
          </dl>
        </article>
      ) : null}

      <section className="detail-section" aria-labelledby="readiness-section">
        <h3 id="readiness-section">Readiness</h3>
        {readinessQuery.isLoading ? <LoadingPanel label="Loading readiness detail..." /> : null}
        {readinessQuery.error !== null ? <ErrorPanel title="Readiness unavailable" error={readinessQuery.error} /> : null}
        {readinessQuery.data !== undefined ? (
          <ReadinessCheckList checks={readinessQuery.data.checks} overallStatus={readinessQuery.data.overall_status} />
        ) : null}
      </section>

      <section className="detail-section" aria-labelledby="next-steps-section">
        <h3 id="next-steps-section">Next Steps</h3>
        {nextStepsQuery.isLoading ? <LoadingPanel label="Loading next steps..." /> : null}
        {nextStepsQuery.error !== null ? <ErrorPanel title="Next steps unavailable" error={nextStepsQuery.error} /> : null}
        {nextStepsQuery.data !== undefined ? <NextStepList steps={nextStepsQuery.data.next_steps} /> : null}
      </section>

      <section className="detail-section" aria-labelledby="workflow-history-section">
        <div className="card-title-row">
          <h3 id="workflow-history-section">Workflow History</h3>
          <label className="filter-inline">
            <span>Event type</span>
            <select value={eventTypeFilter} onChange={(event) => setEventTypeFilter(event.target.value)}>
              <option value="">all</option>
              {eventTypes.map((eventType) => (
                <option key={eventType} value={eventType}>
                  {eventType}
                </option>
              ))}
            </select>
          </label>
        </div>
        {workflowEventsQuery.isLoading ? <LoadingPanel label="Loading workflow history..." /> : null}
        {workflowEventsQuery.error !== null ? (
          <ErrorPanel title="Workflow history unavailable" error={workflowEventsQuery.error} />
        ) : null}
        {workflowEventsQuery.data !== undefined ? (
          <WorkflowTimeline events={workflowEventsQuery.data.events} eventCount={workflowEventsQuery.data.event_count} />
        ) : null}
      </section>
    </OperatorPageFrame>
  );
}

function ReadinessCheckList({
  checks,
  overallStatus
}: {
  checks: SftpAccountReadinessCheck[];
  overallStatus: string;
}): ReactElement {
  const unhealthyChecks = checks.filter((check) => check.status !== "healthy");
  const healthyChecks = checks.filter((check) => check.status === "healthy");
  return (
    <div className="readiness-detail-grid">
      <article className="placeholder-card">
        <div className="card-title-row">
          <h4>Overall readiness</h4>
          <ReadinessBadge status={overallStatus} />
        </div>
        {unhealthyChecks.length === 0 ? <p className="muted">No warning or failed checks were returned.</p> : null}
        {unhealthyChecks.map((check) => (
          <ReadinessCheckCard key={check.name} check={check} />
        ))}
      </article>
      <article className="placeholder-card">
        <h4>Healthy checks</h4>
        {healthyChecks.length === 0 ? <p className="muted">No healthy checks were returned.</p> : null}
        <ul className="compact-list">
          {healthyChecks.map((check) => (
            <li key={check.name}>
              <strong>{check.name}</strong>
              <span>{check.details}</span>
            </li>
          ))}
        </ul>
      </article>
    </div>
  );
}

function ReadinessCheckCard({ check }: { check: SftpAccountReadinessCheck }): ReactElement {
  return (
    <div className={`readiness-check ${statusClass(check.status)}`}>
      <div className="card-title-row">
        <strong>{check.name}</strong>
        <div className="badge-stack">
          <ReadinessBadge status={check.status} />
          <SeverityBadge severity={check.severity} />
        </div>
      </div>
      <p>{check.details}</p>
      {check.issue_type !== null ? <p className="muted">Issue type: {check.issue_type}</p> : null}
      {check.remediation_hint !== null ? (
        <div className="remediation-box">
          <strong>{check.remediation_hint.title}</strong>
          <p>{check.remediation_hint.description}</p>
          <p>{check.remediation_hint.recommended_action}</p>
        </div>
      ) : null}
    </div>
  );
}

function NextStepList({ steps }: { steps: AdminNextStep[] }): ReactElement {
  if (steps.length === 0) {
    return <EmptyPanel title="No next steps" detail="The backend did not return advisory next steps for this user." />;
  }
  return (
    <div className="card-grid">
      {steps.map((step) => (
        <NextStepCard key={`${step.step_type}:${step.issue_type}:${step.title}`} step={step} />
      ))}
    </div>
  );
}

function NextStepCard({ step }: { step: AdminNextStep }): ReactElement {
  return (
    <article className="placeholder-card next-step-card">
      <div className="card-title-row">
        <div>
          <h4>{step.title}</h4>
          <p className="muted">{step.issue_type}</p>
        </div>
        <SeverityBadge severity={step.severity} />
      </div>
      <p>{step.description}</p>
      <div className="remediation-box">
        <strong>Recommended action</strong>
        <p>{step.recommended_action}</p>
      </div>
      <dl className="detail-grid">
        <div>
          <dt>Advisory</dt>
          <dd>{step.creates_state || step.executes_linux ? "no" : "yes"}</dd>
        </div>
        <div>
          <dt>Action type</dt>
          <dd>{step.action_descriptor.action_type}</dd>
        </div>
        <div>
          <dt>Method</dt>
          <dd>{step.action_descriptor.method}</dd>
        </div>
        <div>
          <dt>Route</dt>
          <dd>{step.action_descriptor.route}</dd>
        </div>
        <div>
          <dt>Required permission</dt>
          <dd>{step.action_descriptor.required_permission}</dd>
        </div>
      </dl>
    </article>
  );
}

function WorkflowTimeline({ events, eventCount }: { events: WorkflowEvent[]; eventCount: number }): ReactElement {
  if (events.length === 0) {
    return <EmptyPanel title="No workflow events" detail="No workflow activity was returned for this user." />;
  }
  const sortedEvents = [...events].sort(
    (left, right) => new Date(right.timestamp).getTime() - new Date(left.timestamp).getTime()
  );
  return (
    <article className="placeholder-card">
      <p className="muted">{eventCount} workflow events returned by the backend.</p>
      <ol className="workflow-timeline">
        {sortedEvents.map((event) => (
          <li key={`${event.timestamp}:${event.event_type}:${event.action_id ?? ""}`}>
            <time>{formatDateTime(event.timestamp)}</time>
            <div>
              <strong>{event.event_type}</strong>
              <span>Actor: {event.actor}</span>
              <span>Job: {event.job_id ?? "n/a"}</span>
              <span>Action: {event.action_id ?? "n/a"}</span>
              <span>Status: {event.status ?? "n/a"}</span>
            </div>
          </li>
        ))}
      </ol>
    </article>
  );
}
