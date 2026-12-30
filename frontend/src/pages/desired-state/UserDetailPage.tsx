import { useCanManage } from "../../components/Navigation";
import { ResourcePanel } from "../ResourcePanel";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useMemo, useState, type FormEvent, type ReactElement } from "react";
import { Link, useParams } from "react-router-dom";

import {
  assignUserRole,
  createUserWorkflowReconcileJob,
  getUser,
  getUserNextSteps,
  getUserReadiness,
  getUserWorkflowEvents,
  listAccessRoles
} from "../../api/operations";
import type {
  AccessRole,
  AdminNextStep,
  SftpAccountReadinessCheck,
  User,
  WorkflowEvent,
  WorkflowReconcileJobResult
} from "../../api/types";
import { usePrincipal } from "../../principal/PrincipalContext";
import { formatDateTime } from "../admin/AdminPageFrame";
import { ReadinessBadge, SeverityBadge, statusClass } from "../operator/OperatorShared";
import {
  ReconcileJobDialog,
  WorkflowActionButton,
  WorkflowJobResult,
  isReconcileWorkflowStep
} from "../operator/WorkflowJobActions";
import { jobQueryKeys } from "../jobs/jobQueryKeys";
import {
  DesiredStatePageFrame,
  EmptyBlock,
  ErrorBlock,
  InlineMutationError,
  LoadingBlock,

  roleNamesForUser
} from "./DesiredStateShared";
import { AssignedRoles } from "./AssignedRoles";
import { EditUser } from "./EditUser";
import { AccountStatus, UserRetirement } from "./UserRetirement";
import { desiredStateQueryKeys } from "./queryKeys";

export function UserDetailPage(): ReactElement {
  const { userId = "" } = useParams();
  const manage = useCanManage();
  const { apiClient } = usePrincipal();
  const queryClient = useQueryClient();
  const [successMessage, setSuccessMessage] = useState<string | null>(null);
  const [eventTypeFilter, setEventTypeFilter] = useState("");
  const [reconcileDialogOpen, setReconcileDialogOpen] = useState(false);
  const [workflowJobResult, setWorkflowJobResult] = useState<WorkflowReconcileJobResult | null>(null);
  const userQuery = useQuery({
    queryKey: desiredStateQueryKeys.user(userId),
    queryFn: () => getUser(apiClient, userId),
    enabled: userId.length > 0,
    retry: false
  });
  const rolesQuery = useQuery({
    queryKey: desiredStateQueryKeys.roles,
    queryFn: () => listAccessRoles(apiClient),
    retry: false
  });
  const readinessQuery = useQuery({
    queryKey: ["desired-state", "users", userId, "readiness"],
    queryFn: () => getUserReadiness(apiClient, userId),
    enabled: userId.length > 0,
    retry: false
  });
  const nextStepsQuery = useQuery({
    queryKey: ["desired-state", "users", userId, "next-steps"],
    queryFn: () => getUserNextSteps(apiClient, userId),
    enabled: userId.length > 0,
    retry: false
  });
  const workflowEventsQuery = useQuery({
    queryKey: ["desired-state", "users", userId, "workflow-events", eventTypeFilter],
    queryFn: () => getUserWorkflowEvents(apiClient, userId, eventTypeFilter),
    enabled: userId.length > 0,
    retry: false
  });
  const assignMutation = useMutation({
    mutationFn: (roleId: string) => assignUserRole(apiClient, userId, roleId),
    onSuccess: async (user: User) => {
      setSuccessMessage(`Assigned role to ${user.username}.`);
      await Promise.all([
        queryClient.invalidateQueries({ queryKey: desiredStateQueryKeys.user(userId) }),
        queryClient.invalidateQueries({ queryKey: desiredStateQueryKeys.users })
      ]);
    }
  });
  const reconcileJobMutation = useMutation({
    mutationFn: () => createUserWorkflowReconcileJob(apiClient, userId),
    onSuccess: async (result) => {
      setWorkflowJobResult(result);
      setReconcileDialogOpen(false);
      await Promise.all([
        queryClient.invalidateQueries({ queryKey: ["desired-state", "users", userId, "workflow-events"] }),
        queryClient.invalidateQueries({ queryKey: ["desired-state", "users", userId, "next-steps"] }),
        queryClient.invalidateQueries({ queryKey: jobQueryKeys.jobs })
      ]);
    }
  });

  const user = userQuery.data;
  const eventTypes = useMemo(() => {
    const events = workflowEventsQuery.data?.events ?? [];
    return [...new Set(events.map((event) => event.event_type))].sort();
  }, [workflowEventsQuery.data?.events]);

  return (
    <DesiredStatePageFrame
      title={user?.username ?? "User Detail"}
      description="Manage the SFTP account and its role assignments."
      actions={
        <Link className="secondary-button" to="/users">
          Back to target accounts
        </Link>
      }
    >

      <ResourcePanel id={user?.id??""} kind="target">
      {userQuery.isLoading ? <LoadingBlock label="Loading user..." /> : null}
      {userQuery.error !== null ? <ErrorBlock title="User unavailable" error={userQuery.error} /> : null}
      {user !== undefined ? (
        <>
          <section className="detail-section" aria-labelledby="overview-section">
            <h3 id="overview-section">Overview</h3>
          <article className="placeholder-card detail-card" aria-label="Target account details">
            <div className="card-title-row">
              <div>
                <h3>{user.username}</h3>
                <details><summary>Account identifier</summary>{user.id}</details>
              </div>
              <AccountStatus user={user} />
            </div>
            <dl className="detail-grid">
              <div>
                <dt>Managed root</dt>
                <dd>{user.sftp_root_path ?? "Registered root"}</dd>
              </div>
              <div>
                <dt>Description</dt><dd>{user.description || "—"}</dd>
              </div>
              <div><dt>Account owner</dt><dd>{user.owner || "—"}</dd></div>
              <div><dt>Contact email</dt><dd>{user.contact_email || "—"}</dd></div>
              <div><dt>Expires on (UTC)</dt><dd>{user.expires_on || "Never"}</dd></div>
              <div>
                <dt>Assigned roles</dt>
                <dd>{roleNamesForUser(user)}</dd>
              </div>
            </dl>
          </article>
          </section>
          {user.can_edit || user.can_change_root ? <EditUser key={user.id} user={user} /> : null}
          {manage && <UserRetirement key={user.id + String(user.pending_job_id) + String(user.disable_applied)} user={user} />}
          {successMessage !== null ? <p className="success-message">{successMessage}</p> : null}
          <section className="detail-section" aria-labelledby="membership-section">
            <h3 id="membership-section">Role Membership</h3>
            <AssignedRoles user={user} key={user.id} />
            {rolesQuery.isLoading ? <LoadingBlock label="Loading roles..." /> : null}
            {rolesQuery.error !== null ? <ErrorBlock title="Roles unavailable" error={rolesQuery.error} /> : null}
            {rolesQuery.data !== undefined && rolesQuery.data.length === 0 ? (
              <EmptyBlock title="No roles" detail="Create an access role before assigning membership." />
            ) : null}
            {manage && !user.disable_job_id && rolesQuery.data !== undefined && rolesQuery.data.length > 0 ? (
              <RoleAssignmentPanel
                roles={rolesQuery.data}
                assignedRoleIds={(user.roles ?? []).map((role) => role.id)}
                onAssign={(roleId) => assignMutation.mutateAsync(roleId)}
                error={assignMutation.error}
              />
            ) : null}
          </section>
          <section className="detail-section" aria-labelledby="ssh-keys-section">
            <h3 id="ssh-keys-section">SSH Keys</h3>
            <div className="card-grid">
              <article className="placeholder-card">
                <h4>Inbound Keys</h4>
                <p className="muted">Manage authorized public keys for this managed user.</p>
                <Link className="secondary-button" to={`/users/${userId}/keys`}>
                  SSH Keys
                </Link>
              </article>
              <article className="placeholder-card">
                <h4>Service Identity Keys</h4>
                <p className="muted">View service account identity-key metadata and status.</p>
                <Link className="secondary-button" to={`/users/${userId}/service-identity-keys`}>
                  Service Identity Keys
                </Link>
              </article>
            </div>
          </section>
          <section className="detail-section" id="readiness" aria-labelledby="readiness-section">
            <h3 id="readiness-section">Readiness</h3>
            {readinessQuery.isLoading ? <LoadingBlock label="Loading readiness detail..." /> : null}
            {readinessQuery.error !== null ? <ErrorBlock title="Readiness unavailable" error={readinessQuery.error} /> : null}
            {readinessQuery.data !== undefined ? (
              <ReadinessCheckList checks={readinessQuery.data.checks} overallStatus={readinessQuery.data.overall_status} userId={userId} />
            ) : null}
          </section>
          <section className="detail-section" id="next-steps" aria-labelledby="next-steps-section">
            <h3 id="next-steps-section">Next Steps</h3>
            {nextStepsQuery.isLoading ? <LoadingBlock label="Loading next steps..." /> : null}
            {nextStepsQuery.error !== null ? <ErrorBlock title="Next steps unavailable" error={nextStepsQuery.error} /> : null}
            {workflowJobResult !== null ? <WorkflowJobResult result={workflowJobResult} /> : null}
            {!user.disable_job_id && nextStepsQuery.data !== undefined ? (
              <NextStepList
                steps={nextStepsQuery.data.next_steps}
                userId={userId}
                onCreateReconcileJob={() => setReconcileDialogOpen(true)}
                isCreatingReconcileJob={reconcileJobMutation.isPending}
              />
            ) : null}
          </section>
          <section className="detail-section" id="workflow-history" aria-labelledby="workflow-history-section">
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
            {workflowEventsQuery.isLoading ? <LoadingBlock label="Loading workflow history..." /> : null}
            {workflowEventsQuery.error !== null ? (
              <ErrorBlock title="Workflow history unavailable" error={workflowEventsQuery.error} />
            ) : null}
            {workflowEventsQuery.data !== undefined ? (
              <WorkflowTimeline events={workflowEventsQuery.data.events} eventCount={workflowEventsQuery.data.event_count} />
            ) : null}
          </section>
        </>
      ) : null}
      {reconcileDialogOpen && user !== undefined ? (
        <ReconcileJobDialog
          state={{ mode: "single", username: user.username }}
          isSubmitting={reconcileJobMutation.isPending}
          error={
            reconcileJobMutation.error !== null ? (
              <InlineMutationError error={reconcileJobMutation.error} />
            ) : null
          }
          onCancel={() => setReconcileDialogOpen(false)}
          onConfirm={() => reconcileJobMutation.mutate()}
        />
      ) : null}
      </ResourcePanel>
    </DesiredStatePageFrame>
  );
}

function ReadinessCheckList({
  checks,
  overallStatus,
  userId
}: {
  checks: SftpAccountReadinessCheck[];
  overallStatus: string;
  userId: string;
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
          <ReadinessCheckCard key={check.name} check={check} userId={userId} />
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

function ReadinessCheckCard({
  check,
  userId
}: {
  check: SftpAccountReadinessCheck;
  userId: string;
}): ReactElement {
  const keyRoute = keyManagementRouteForIssue(check.issue_type, userId);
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
      {keyRoute !== null ? (
        <Link className="secondary-button compact" to={keyRoute}>
          Open key management
        </Link>
      ) : null}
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

function NextStepList({
  steps,
  userId,
  onCreateReconcileJob,
  isCreatingReconcileJob
}: {
  steps: AdminNextStep[];
  userId: string;
  onCreateReconcileJob: () => void;
  isCreatingReconcileJob: boolean;
}): ReactElement {
  if (steps.length === 0) {
    return <EmptyBlock title="No next steps" detail="The backend did not return advisory next steps for this user." />;
  }
  return (
    <div className="card-grid">
      {steps.map((step) => (
        <NextStepCard
          key={`${step.step_type}:${step.issue_type}:${step.title}`}
          step={step}
          userId={userId}
          onCreateReconcileJob={onCreateReconcileJob}
          isCreatingReconcileJob={isCreatingReconcileJob}
        />
      ))}
    </div>
  );
}

function NextStepCard({
  step,
  userId,
  onCreateReconcileJob,
  isCreatingReconcileJob
}: {
  step: AdminNextStep;
  userId: string;
  onCreateReconcileJob: () => void;
  isCreatingReconcileJob: boolean;
}): ReactElement {
  const keyRoute = keyManagementRouteForStep(step, userId);
  const canCreateReconcileJob = useCanManage() && isReconcileWorkflowStep(step);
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
      {keyRoute !== null ? (
        <Link className="secondary-button compact" to={keyRoute}>
          Open key management
        </Link>
      ) : null}
      {canCreateReconcileJob ? (
        <WorkflowActionButton onClick={onCreateReconcileJob} isPending={isCreatingReconcileJob} compact />
      ) : null}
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
          <dt>Required permission</dt>
          <dd>{step.action_descriptor.required_permission}</dd>
        </div>
      </dl>
    </article>
  );
}

function WorkflowTimeline({ events, eventCount }: { events: WorkflowEvent[]; eventCount: number }): ReactElement {
  if (events.length === 0) {
    return <EmptyBlock title="No workflow events" detail="No workflow activity was returned for this user." />;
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

function keyManagementRouteForIssue(issueType: string | null, userId: string): string | null {
  if (issueType === null) {
    return null;
  }
  const candidate = issueType.toLowerCase();
  if (candidate.includes("service_identity") || candidate.includes("service-identity")) {
    return `/users/${userId}/service-identity-keys`;
  }
  if (candidate.includes("key") || candidate.includes("authorized_keys") || candidate.includes("authorized-keys")) {
    return `/users/${userId}/keys`;
  }
  return null;
}

function keyManagementRouteForStep(step: AdminNextStep, userId: string): string | null {
  const candidate = `${step.issue_type} ${step.action_descriptor.action_type} ${step.suggested_route ?? ""}`.toLowerCase();
  if (candidate.includes("service_identity") || candidate.includes("service-identity")) {
    return `/users/${userId}/service-identity-keys`;
  }
  if (candidate.includes("key") || candidate.includes("authorized_keys") || candidate.includes("authorized-keys")) {
    return `/users/${userId}/keys`;
  }
  return null;
}

function RoleAssignmentPanel({
  roles,
  assignedRoleIds,
  onAssign,
  error
}: {
  roles: AccessRole[];
  assignedRoleIds: string[];
  onAssign: (roleId: string) => Promise<User>;
  error: Error | null;
}): ReactElement | null {
  const assignableRoles = roles.filter((role) => role.enabled !== false && !assignedRoleIds.includes(role.id));
  const [selectedId, setSelectedId] = useState("");
  const roleId = assignableRoles.find((role) => role.id === selectedId)?.id ?? assignableRoles[0]?.id ?? "";
  if (assignableRoles.length === 0) return null;

  async function submit(event: FormEvent<HTMLFormElement>): Promise<void> {
    event.preventDefault();
    if (roleId.length > 0) {
      await onAssign(roleId).catch(() => undefined);
    }
  }

  return (
    <div className="card-grid">
      <form className="form-panel" aria-label="Assign access role" onSubmit={(event) => void submit(event)}>
        <label>
          <span>Access role</span>
          <select required value={roleId} onChange={(event) => setSelectedId(event.target.value)}>
            {assignableRoles.map((role) => (
              <option key={role.id} value={role.id}>{role.name}</option>
            ))}
          </select>
        </label>
        <InlineMutationError error={error} />
        <div className="form-actions">
          <button className="primary-button" type="submit" disabled={roleId.length === 0}>
            Assign role
          </button>
        </div>
      </form>
    </div>
  );
}
