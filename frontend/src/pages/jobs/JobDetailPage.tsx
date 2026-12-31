import {Confirmation} from "../../components/Foundation";
import {JobProgress} from "./Workflow";
import { Evidence } from "../../components/Foundation";
import { KeyFingerprints } from "../../components/Fingerprint";
import { RequestApproval, untouched } from "./RequestApproval";
import { JobDecision } from "./JobDecision";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState, type ReactElement } from "react";
import { Link, useParams, useSearchParams } from "react-router-dom";

import { approveJobAction, getJob, listJobActions, reapproveJobAction } from "../../api/operations";
import type { JobAction } from "../../api/types";
import { usePrincipal } from "../../principal/PrincipalContext";
import { formatDateTime } from "../admin/AdminPageFrame";
import {
  ActionMetadata,
  approvalSource,
  ApplyStatusBadge,
  ApprovalStatusBadge,
  canApprove,
  canReapprove,
  EmptyPanel,
  ErrorPanel,
  JobStatusBadge,
  LoadingPanel,
  OperatorPageFrame,
  ScopeText,
  summarizeActions
} from "./JobShared";
import { jobQueryKeys } from "./jobQueryKeys";

type ApprovalDialogState = {
  action: JobAction;
  mode: "approve" | "reapprove";
} | null;

export function JobDetailPage(): ReactElement {
  const { jobId = "" } = useParams();
  return <JobView key={jobId} jobId={jobId}/>;
}

function JobView({jobId}:{jobId:string}):ReactElement {
  const [params]=useSearchParams();
  const { apiClient, administratorId, administrativeRole } = usePrincipal();
  const queryClient = useQueryClient();
  const [selectedActionId, setSelectedActionId] = useState<string | null>(params.get("action"));
  const [dialogState, setDialogState] = useState<ApprovalDialogState>(null);
  const [feedback, setFeedback] = useState<string | null>(null);

  const jobQuery = useQuery({
    queryKey: jobQueryKeys.job(jobId),
    queryFn: () => getJob(apiClient, jobId),
    refetchInterval: q => ["pending","running"].includes(q.state.data?.status??"") ? 10000 : false,
    enabled: jobId.length > 0,
    retry: false
  });
  const actionsQuery = useQuery({
    queryKey: jobQueryKeys.jobActions(jobId),
    queryFn: () => listJobActions(apiClient, jobId),
    refetchInterval: ["pending","running"].includes(jobQuery.data?.status??"") ? 10000 : false,
    enabled: jobId.length > 0,
    retry: false
  });
  const approvalMutation = useMutation({
    mutationFn: ({ action, mode, reason }: { action: JobAction; mode: "approve" | "reapprove"; reason: string }) =>
      mode === "approve"
        ? approveJobAction(apiClient, jobId, action.id, reason, cutoff ? submission?.plan : undefined)
        : reapproveJobAction(apiClient, jobId, action.id, reason),
    onError: async () => {
      setDialogState(null);
      await Promise.all([jobQuery.refetch(), actionsQuery.refetch()]);
    },
    onSuccess: async (_response, variables) => {
      setFeedback(`${variables.mode === "approve" ? "Approval" : "Reapproval"} recorded. Refreshing backend state...`);
      setDialogState(null);
      await Promise.all([
        queryClient.invalidateQueries({ queryKey: jobQueryKeys.job(jobId) }),
        queryClient.invalidateQueries({ queryKey: jobQueryKeys.jobActions(jobId) }),
        queryClient.invalidateQueries({ queryKey: jobQueryKeys.jobs }),
        queryClient.invalidateQueries({queryKey:["findings"]}),
        queryClient.invalidateQueries({queryKey:["resource-work"]})
      ]);
    }
  });

  const actions = actionsQuery.error||jobQuery.error?[]:actionsQuery.data?.actions ?? [];
  const job=jobQuery.data;
  const grouped=!!job&&untouched(job,actions);
  const closed=!job||job.dry_run||!["pending","failed"].includes(job.status);
  const cutoff = Array.isArray(job?.payload.cutoff_targets)
    ? job.payload.cutoff_targets.map(t => String(t.username)).join(", ") : "";
  const automatic=!!job?.payload.personal_removal;
  const controlled=closed||grouped||job?.payload.workflow==="finding_repair"||(automatic&&job?.status!=="failed");
  const submission = jobQuery.data?.result.submission as {principal_id?:string;plan?:string} | undefined;
  const mine = !!administratorId && submission?.principal_id === administratorId;
  const mayReview = !mine && administrativeRole !== "access_manager" && administrativeRole !== "read_only_auditor";
  const selectedAction = selectedActionId ? actions.find(action=>action.id===selectedActionId)
    : actions.find(canApprove)??actions[0];
  const canDecide=administrativeRole!=="read_only_auditor"&&administrativeRole!=="access_manager";
  const currentDialog=dialogState&&dialogState.action.id===selectedAction?.id&&
    selectedAction.apply_status===dialogState.action.apply_status&&selectedAction.approved===dialogState.action.approved&&
    selectedAction.planned_action_hash===dialogState.action.planned_action_hash&&!controlled&&mayReview;
  if(jobQuery.error)return <><ErrorPanel title="Job unavailable" error={jobQuery.error}/>
    <button onClick={()=>void jobQuery.refetch()}>Reload job</button></>;
  const summary = summarizeActions(actions);

  return (
    <OperatorPageFrame
      title={job?String(job.payload.workflow||job.payload.operation||job.kind).replaceAll("_"," ")+(job.payload.username?" · "+job.payload.username:""):"Job Detail"}
      description="Review the scope and consequences before a decision. Approved work can start automatically."
      actions={
        <div className="page-actions">
          <Link className="secondary-button" to="/jobs">
            Back to jobs
          </Link>
          {canDecide&&<Link className="secondary-button" to="/approvals">
            Approval queue
          </Link>}
        </div>
      }
    >
      {jobQuery.isLoading ? <LoadingPanel label="Loading job..." /> : null}
      {job&&actionsQuery.data&&!actionsQuery.error&&<JobProgress job={job} actions={actions}/>}
      {jobQuery.data !== undefined ? (
        <article className="placeholder-card detail-card">
          <div className="card-title-row">
            <div>
              <h3>Job · {jobQuery.data.id.slice(0,8)}</h3>
              <p className="muted">{jobQuery.data.kind}</p>
            </div>
            <JobStatusBadge status={jobQuery.data.status} />
          </div>
          {cutoff && <p role="note">One approval covers all pending steps for {String(job?.payload.path)}.
            All transfers on these accounts will disconnect, including other folders: <strong>{cutoff}</strong>.
            Keys remain valid for reconnecting.</p>}
          {!!jobQuery.data.payload.personal_removal && <p>
            Personal key {String(jobQuery.data.payload.personal_removal)} for <strong>{String(jobQuery.data.payload.username)}</strong>
            {" requested by "}{String(jobQuery.data.payload.requested_by)}. {jobQuery.data.status === "succeeded"
              ? "Removal verified." : "Removal unconfirmed. Existing access may continue."}
          </p>}
          <dl className="detail-grid">
            <div>
              <dt>Created</dt>
              <dd>{formatDateTime(jobQuery.data.created_at)}</dd>
            </div>
            <div>
              <dt>Dry run</dt>
              <dd>{jobQuery.data.dry_run ? "yes" : "no"}</dd>
            </div>
            <div>
              <dt>Action count</dt>
              <dd>{summary.total}</dd>
            </div>
            <div>
              <dt>Error</dt>
              <dd>{jobQuery.data.error ?? "none"}</dd>
            </div>
          </dl>
        </article>
      ) : null}

      {jobQuery.data && ["platform_admin","read_only_auditor"].includes(administrativeRole??"") &&
        <Link to={"/audit?trace="+encodeURIComponent(jobId)}>Audit trail</Link>}
      {job?.payload.workflow==="access_request"&&!!job.payload.access_request_id&&
        <p>Access request · {String(job.payload.access_request_id).slice(0,8)}</p>}
      <div id="decision-area"/>
      {mine && actions.some(a => a.approval_required && !a.approved) &&
        <p className="notice">You submitted this job. A different administrator must approve it, including any retry.</p>}
      {(mayReview||!!job?.result.request_decision) && jobQuery.data?.payload.workflow === "access_request" && actionsQuery.data && !actionsQuery.error &&
        <RequestApproval key={jobId} job={jobQuery.data} actions={actions}/>}

      {actionsQuery.data&&!actionsQuery.error&&<details className="summary-panel"><summary>Review Summary</summary>
      <section className="detail-section" aria-labelledby="review-summary">
        <h3 id="review-summary">Review Summary</h3>
        <div className="dashboard-grid">
          <article className="placeholder-card">
            <h4>Approval State</h4>
            <dl className="detail-grid">
              <div>
                <dt>Approved</dt>
                <dd>{summary.approved}</dd>
              </div>
              <div>
                <dt>Pending approval</dt>
                <dd>{summary.pendingApproval}</dd>
              </div>
              <div>
                <dt>Not required</dt>
                <dd>{summary.approvalNotRequired}</dd>
              </div>
            </dl>
          </article>
          <article className="placeholder-card">
            <h4>Apply State</h4>
            <dl className="detail-grid">
              <div>
                <dt>Pending</dt>
                <dd>{summary.applyPending}</dd>
              </div>
              <div>
                <dt>Applied</dt>
                <dd>{summary.applied}</dd>
              </div>
              <div>
                <dt>Failed/refused</dt>
                <dd>{summary.applyFailed}</dd>
              </div>
            </dl>
          </article>
        </div>
      </section></details>}

      <section className="detail-section" aria-labelledby="job-actions">
        <h3 id="job-actions">Job Actions</h3>
        {actionsQuery.isLoading ? <LoadingPanel label="Loading job actions..." /> : null}
        {actionsQuery.error !== null ? <><ErrorPanel title="Job actions unavailable" error={actionsQuery.error} /><button onClick={()=>void actionsQuery.refetch()}>Reload actions</button></> : null}
        {actionsQuery.data !== undefined && actions.length === 0 ? (
          <EmptyPanel title="No job actions" detail="No caller-visible actions were returned for this job." />
        ) : null}
        {actions.length > 0 ? (
          <div className="table-wrap responsive-evidence"><table className="data-table">
            <thead>
              <tr>
                <th>Action type</th>
                <th>Scope</th>
                <th>Approval</th>
                <th>Apply</th>
                <th>Approved by</th>
                <th>Approved at</th>
                <th>Review</th>
              </tr>
            </thead>
            <tbody>
              {actions.map((action) => (
                <tr key={action.id}>
                  <td data-label="Action type">{action.canonical_action_kind || action.action_kind}</td>
                  <td data-label="Scope">
                    <ScopeText action={action} />
                  </td>
                  <td data-label="Approval">
                    <ApprovalStatusBadge action={action} />
                  </td>
                  <td data-label="Apply">
                    <ApplyStatusBadge status={action.apply_status} />
                  </td>
                  <td data-label="Approved by">{approvalSource(action)}</td>
                  <td data-label="Approved at">{action.approved_at !== null ? formatDateTime(action.approved_at) : "not approved"}</td>
                  <td data-label="Review">
                    <button className="secondary-button" type="button" onClick={() => setSelectedActionId(action.id)}>
                      Review
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table></div>
        ) : null}
      </section>

      {selectedAction !== undefined ? (
        <ActionDetailPanel allowRetry={administrativeRole !== "approval_operator"} blocked={!mayReview || controlled} action={selectedAction} onApprove={state=>{approvalMutation.reset();setDialogState(state);}} />
      ) : null}

      {selectedAction && jobQuery.data && canDecide && !automatic && (!controlled || (mine && grouped)) && <JobDecision key={selectedAction.id + selectedAction.apply_status}
        job={jobQuery.data} action={selectedAction} actions={actions} />}
      {dialogState&&!currentDialog&&<p role="alert">This action changed. Review the current job before deciding.</p>}
      {feedback !== null ? <p role="status" className="success-message">{feedback}</p> : null}
      {approvalMutation.error !== null ? <ErrorPanel title="Approval failed" error={approvalMutation.error} /> : null}
      {dialogState && currentDialog ? (
        <ApprovalDialog cutoff={cutoff}
          state={dialogState}
          isSubmitting={approvalMutation.isPending}
          onCancel={() => setDialogState(null)}
          onConfirm={(reason) => approvalMutation.mutate({ ...dialogState, reason })}
        />
      ) : null}
    </OperatorPageFrame>
  );
}

function ActionDetailPanel({
  blocked, allowRetry, action,
  onApprove
}: {
  blocked: boolean;
  allowRetry: boolean;
  action: JobAction;
  onApprove: (state: ApprovalDialogState) => void;
}): ReactElement {
  return (
    <section className="detail-section" aria-labelledby="action-detail">
      <div className="card-title-row">
        <h3 id="action-detail">Action Detail</h3>
        <div className="page-actions">
          {!blocked && canApprove(action) ? (
            <button className="primary-button" type="button" onClick={() => onApprove({ action, mode: "approve" })}>
              Approve
            </button>
          ) : null}
          {!blocked && allowRetry && canReapprove(action) ? (
            <button className="secondary-button" type="button" onClick={() => onApprove({ action, mode: "reapprove" })}>
              Reapprove
            </button>
          ) : null}
        </div>
      </div>
      <article className="placeholder-card">
        <p>Selected step · {action.description}</p>
        <Evidence key={action.id} title="Action details">
          <ActionMetadata action={action} />
        <div className="detail-section">
          <h4>Review parameters</h4>
          <KeyFingerprints parameters={action.parameters}/>
          <ParameterList parameters={action.parameters} />
        </div></Evidence>
      </article>
    </section>
  );
}

function ParameterList({ parameters }: { parameters: Record<string, unknown> }): ReactElement {
  const entries = Object.entries(parameters).filter(([field]) => field !== "fingerprint");
  if (entries.length === 0) {
    return <p className="muted">No review parameters were returned.</p>;
  }
  return (
    <dl className="detail-grid">
      {entries.map(([key, value]) => (
        <div key={key}>
          <dt>{key}</dt>
          <dd>{["public_key","desired_keys"].includes(key)
                ? <details className="key-technical"><summary>Technical details</summary><code>{formatParameter(value)}</code></details>
                : formatParameter(value)}</dd>
        </div>
      ))}
    </dl>
  );
}

function ApprovalDialog({
  cutoff,
  state,
  isSubmitting,
  onCancel,
  onConfirm
}: {
  cutoff: string;
  state: NonNullable<ApprovalDialogState>;
  isSubmitting: boolean;
  onCancel: () => void;
  onConfirm: (reason: string) => void;
}): ReactElement {
  const [reason, setReason] = useState(
    ""
  );
  const title = state.mode === "approve" ? (cutoff ? "Approve all pending withdrawal steps?" : "Approve this action?") : "Reapprove this action?";
  return (
    <Confirmation title={title} busy={isSubmitting} cancel={onCancel}>
      <div className="review-dialog">
        <p>Approved changes can run automatically.</p>
        {cutoff && <p>Disconnect all sessions, including unrelated transfers, for {cutoff}.</p>}
        <p>{state.action.description}</p>
        <ScopeText action={state.action}/>
        <KeyFingerprints parameters={state.action.parameters}/>
        <p>Check observed state before retrying a failed or interrupted action.</p>
        <label className="field-label" htmlFor="approval-reason">
          Approval reason *
        </label>
        <textarea required maxLength={1024} id="approval-reason" value={reason} onChange={(event) => setReason(event.target.value)} rows={3} />
        <div className="modal-actions">
          <button className="secondary-button" type="button" onClick={onCancel} disabled={isSubmitting}>
            Cancel
          </button>
          <button
            className="primary-button"
            type="button"
            onClick={() => onConfirm(reason)}
            disabled={isSubmitting || reason.trim().length === 0}
          >
            {state.mode === "approve" ? "Approve" : "Reapprove"}
          </button>
        </div>
      </div>
    </Confirmation>
  );
}

function formatParameter(value: unknown): string {
  if (value === null || value === undefined) {
    return "n/a";
  }
  if (typeof value === "string" || typeof value === "number" || typeof value === "boolean") {
    return String(value);
  }
  return JSON.stringify(value);
}
