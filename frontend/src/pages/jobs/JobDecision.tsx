import { useMutation, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import type { Job, JobAction } from "../../api/types";
import { usePrincipal } from "../../principal/PrincipalContext";
import { ErrorPanel } from "./JobShared";
import { jobQueryKeys } from "./jobQueryKeys";

export function JobDecision({ job, action, actions }: {job: Job; action: JobAction; actions: JobAction[]}) {
  const { apiClient, administratorId } = usePrincipal();
  const client = useQueryClient();
  const [reason, setReason] = useState("");
  const [choice, setChoice] = useState("");
  const last = job.result.last_decision as {decision: string; actor: string; reason: string; at: string} | undefined;
  const mutation = useMutation({
    mutationFn: () => apiClient.request<Job>(`/jobs/${encodeURIComponent(job.id)}/decision`, {
      method: "POST", body: { decision: choice, reason: reason.trim(),
        action_id: ["reject", "withdraw"].includes(choice) ? action.id : undefined }
    }),
    onSuccess: async () => {
      setChoice("");
      setReason("");
      await Promise.all([jobQueryKeys.job(job.id), jobQueryKeys.jobActions(job.id), jobQueryKeys.jobs, ["resource-work"], ["findings"]]
        .map(queryKey => client.invalidateQueries({queryKey})));
    }
  });
  const mine=!!administratorId&&(job.result.submission as {principal_id?:string}|undefined)?.principal_id===administratorId;
  const open = !job.dry_run && ["pending", "failed"].includes(job.status) &&
    !actions.some(a => a.apply_status === "applying");
  const remaining = actions.filter(a => a.apply_status !== "applied");
  const account = remaining.some(a => ["suspend_user", "enable_user", "set_user_expiry", "disable_user", "delete_user"].includes(a.action_kind));
  const removal = remaining.some(a => ["remove_acl", "remove_default_acl"].includes(a.action_kind));
  const canClose = !job.payload.cutoff_policy && !account && !removal;
  const stale = job.status === "failed" || actions.some(a => ["applied","failed","refused"].includes(a.apply_status));
  return <>
    {last && <p>Last decision · {last.decision} by {last.actor} at {last.at} — {last.reason}</p>}
    {open && account && <p>Use the target account workflow to cancel this request.</p>}
    {open && removal && <p>Resolve outstanding ACL removals before closing this job.</p>}
    {open && (canClose || action.apply_status === "approved") && <form className="form-panel" aria-label="Review job" onSubmit={event => {
      event.preventDefault();
      if (choice && reason.trim()) mutation.mutate();
    }}>
      <label>Decision
        <select value={choice} onChange={event => setChoice(event.target.value)} required>
          <option value="">Choose a decision</option>
          {!mine && action.apply_status === "approved" && <option value="withdraw">Withdraw approval for this action</option>}
          {!mine && canClose && ["pending","withdrawn"].includes(action.apply_status) && <option value="reject">Reject this action and close remaining steps</option>}
          {canClose && (stale ? <option value="retire">Retire stale job</option> : <option value="cancel">Cancel pending job</option>)}
        </select>
      </label>
      {choice && <>
        <p>{choice === "withdraw" ? "This action will require fresh approval." :
          "This closes all remaining steps. Completed changes stay in place. Remaining mismatches may generate a new plan."}</p>
        <label>Decision reason<textarea required maxLength={512} value={reason} onChange={event => setReason(event.target.value)} /></label>
        <button type="submit" disabled={!reason.trim() || mutation.isPending}>Confirm decision</button>
      </>}
      {mutation.error && <ErrorPanel title="Decision failed" error={mutation.error} />}
    </form>}
  </>;
}
