import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState, type ReactElement } from "react";
import type { Job, JobAction } from "../../api/types";
import { usePrincipal } from "../../principal/PrincipalContext";
import "../onboarding/onboarding.css";
import { Review } from "../onboarding/Review";
import type { Plan } from "../onboarding/request";
import { jobQueryKeys } from "./jobQueryKeys";

type ReviewData = {
  requester: string; digest: string; request_id: string;
  review: Plan & { entitlement_expires_at: string | null; justification: string | null };
  actions: { id: string; description: string }[];
};
type Receipt = { decision: "approve" | "reject"; actor: string; reason: string; at: string; action_count: number };

export function untouched(job: Job, actions: JobAction[]): boolean {
  return job.payload.workflow === "access_request" && !!job.payload.approval_digest &&
    !job.dry_run && job.status === "pending" && !job.result.request_decision && actions.length > 0 &&
    actions.every(a => a.approval_required && !a.approved && a.apply_status === "pending" && !a.execution_attempts);
}

export function RequestApproval({job, actions}: {job: Job; actions: JobAction[]}): ReactElement | null {
  const {apiClient} = usePrincipal();
  const client = useQueryClient();
  const [reason, setReason] = useState("");
  const [choice, choose] = useState("");
  const available = untouched(job, actions);
  const path = "/jobs/" + encodeURIComponent(job.id) + "/request-approval";
  const review = useQuery({
    queryKey:["request-review", job.id, job.payload.approval_digest],
    queryFn:() => apiClient.request<ReviewData>(path), enabled:available, retry:false, refetchOnWindowFocus:false
  });
  const decision = useMutation({
    mutationFn:(data: ReviewData) => apiClient.request<Receipt>(path, {method:"POST",
      body:{decision:choice, reason:reason.trim(), digest:data.digest, action_count:data.actions.length}}),
    onSuccess:async () => {
      await Promise.all([jobQueryKeys.jobs, ["approvals"], ["onboarding-list"], ["findings"], ["resource-work"]]
        .map(queryKey => client.invalidateQueries({queryKey})));
    }
  });
  const reload=<button type="button" className="secondary-button" disabled={review.isFetching||decision.isPending}
    onClick={async()=>{
      choose("");
      setReason("");
      await Promise.all([client.invalidateQueries({queryKey:jobQueryKeys.job(job.id)}),review.refetch()]);
      decision.reset();
    }}>Reload review</button>;
  const receipt = decision.data ?? job.result.request_decision as Receipt | undefined;
  if (receipt) return <section className="summary-panel" role="status">
    <strong>Request {receipt.decision === "approve" ? "approved" : "rejected"} · {receipt.action_count} actions</strong>
    <p>{receipt.actor} · {new Date(receipt.at).toLocaleString()} · {receipt.reason}</p>
    <p>Check individual actions below for current execution and withdrawal status.</p>
  </section>;
  if (!available) return null;
  if (review.error) return <p role="alert">Request approval unavailable. {review.error.message} {reload}</p>;
  const data = review.data;
  if (!data) return <p role="status">Checking request eligibility…</p>;
  if (data.digest!==job.payload.approval_digest || data.actions.length !== actions.length || data.actions.some((a,i) => a.id !== actions[i].id))
    return <p role="alert">The actions changed. Reload this job before reviewing. {reload}</p>;
  return <section className="onboarding">
    <form className="summary-panel" aria-label="Review access request" onSubmit={e => {
      e.preventDefault();
      if (choice && reason.trim() && !decision.isPending && !decision.isError) decision.mutate(data);
    }}>
      <h3>Review access request</h3>
      <p>Requested by {data.requester} · {data.review.root}</p>
      <Review plan={data.review} intent={data.review} submitted/>
      <details>
        <summary>Review all {actions.length} Linux actions</summary>
        {data.actions.map((a,i) => <p key={a.id}>{i+1}. {a.description}</p>)}
      </details>
      <label><span>Request decision *</span>
        <select required aria-label="Request decision" value={choice} disabled={decision.isPending}
          onChange={e => choose(e.target.value)}>
          <option value="">Choose a decision</option>
          <option value="approve">Approve all {actions.length} actions</option>
          <option value="reject">Reject request and close all actions</option>
        </select>
      </label>
      <label><span>Decision reason *</span>
        <textarea aria-label="Decision reason" required maxLength={1024} value={reason} disabled={decision.isPending}
          onChange={e => setReason(e.target.value)}/>
      </label>
      {choice && <p className="notice">{choice === "approve"
        ? "The worker can start immediately. Approval covers only the actions listed here."
        : "Rejection blocks execution. Registered resources remain and the portal entitlement stays inactive."}</p>}
      {decision.error && <p role="alert">{decision.error.message} Reload the job before retrying. {reload}</p>}
      <button className={choice === "reject" ? "danger-button" : "primary-button"}
        disabled={!choice || !reason.trim() || decision.isPending || decision.isError}>
        {decision.isPending ? "Recording…" : choice === "reject" ? "Reject request" : "Approve request"}
      </button>
    </form>
  </section>;
}
