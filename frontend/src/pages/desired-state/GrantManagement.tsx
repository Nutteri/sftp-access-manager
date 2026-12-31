import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState, type ReactElement } from "react";
import { Link } from "react-router-dom";
import { confirmGrant, enforcement, preview, reconcileGrant, type Change, type Impact } from "../../api/grants";
import type { Job, PermissionGrant, PlannedAction } from "../../api/types";
import { usePrincipal } from "../../principal/PrincipalContext";
import { InlineMutationError } from "./DesiredStateShared";

function Changes({ actions }: { actions: PlannedAction[] | null }): ReactElement {
  if (!actions) return <p role="alert">ACL inventory unavailable. Restore inventory before confirming a withdrawal.</p>;
  if (!actions.length) return <p>No ACL changes needed.</p>;
  return <ul>{actions.map((action) => <li key={action.kind}>{action.description}</li>)}</ul>;
}

export function ImpactSummary({ review }: { review: Impact }): ReactElement {
  return (
    <section aria-label="Permission impact">
      <h4>Role access changes from {review.before ?? "none"} to {review.after ?? "none"}</h4>
      {review.members.length ? <>
        <p>{["lost", "downgraded", "retained", "increased", "inactive", "unchanged"].map(label =>
          [label, review.members.filter(member => member.impact === label).length]
        ).filter(([, count]) => count).map(([label, count]) => count + " " + label).join(" · ")}</p>
        <div className="table-wrap">
          <table className="data-table">
            <thead><tr><th>User</th><th>Before</th><th>After</th><th>Impact</th><th>Sessions</th><th>Remaining roles</th></tr></thead>
            <tbody>{review.members.map(member => (
              <tr key={member.username}>
                <td>{member.username}</td><td>{member.before ?? "None"}</td><td>{member.after ?? "None"}</td>
                <td>{member.impact}</td><td>{["lost", "downgraded"].includes(member.impact) ? "Disconnect all" : "Keep"}</td><td>{member.remaining_roles.join(", ") || "None"}</td>
              </tr>
            ))}</tbody>
          </table>
        </div>
      </> : <p>No users assigned to this role.</p>}
      <Changes actions={review.actions} />
      <p>Access reflects managed roles on this folder. Existing descendants are unchanged. Review all withdrawal steps together in the job.</p>
    </section>
  );
}

export function GrantManagement({ grant, onComplete }: {
  grant: PermissionGrant;
  onComplete: (job: Job) => void;
}): ReactElement {
  const { apiClient } = usePrincipal();
  const client = useQueryClient();
  const [reason, setReason] = useState("");
  const [change, setChange] = useState<Change>({ operation: grant.enabled === false ? "enable" : "disable" });
  const status = useQuery({
    queryKey: ["grant-enforcement", grant.id],
    queryFn: () => enforcement(apiClient, grant.id),
    retry: false,
    refetchInterval: query => ["pending", "partial"].includes(query.state.data?.status ?? "") ? 15000 : false
  });
  const review = useMutation({ mutationFn: () => preview(apiClient, grant.id, change) });
  const save = useMutation({
    mutationFn: (recovery: boolean) => recovery
      ? reconcileGrant(apiClient, grant, reason.trim())
      : confirmGrant(apiClient, grant.id, change, reason.trim(), review.data!.preview_token),
    onError: () => review.reset(),
    onSuccess: async job => {
      review.reset();
      setReason("");
      onComplete(job);
      await client.invalidateQueries();
    }
  });
  const busy = save.isPending || review.isPending;
  const state = status.data;
  const disabled = grant.enabled === false;
  function select(next: Change): void {
    setChange(next);
    review.reset();
    save.reset();
  }

  return (
    <section className="form-panel" aria-label="Manage permission grant">
      {disabled && <p>Disabled by {grant.disabled_by} · {grant.disable_reason}</p>}
      <div className="form-actions">
        <strong>Enforcement · {state?.status ?? (status.isLoading ? "checking" : "unavailable")}</strong>
        <Link to={"/folders/" + encodeURIComponent(grant.folder_id)}>Folder access checks</Link>
        <button className="secondary-button" disabled={status.isFetching} onClick={() => void status.refetch()}>Refresh status</button>
        {state?.job && <Link to={"/jobs/" + encodeURIComponent(state.job.id)}>Review latest job</Link>}
      </div>
      <InlineMutationError error={status.error} />
      {state && <>
        {state.job?.error && <p role="alert">{state.job.error}</p>}
        {state.actions.map(action => <p key={action.id}>
          {action.description} · {action.apply_status} {action.apply_error}
        </p>)}
        <Changes actions={state.outstanding} />
      </>}
      <div className="form-grid">
        <label>Operation
          <select disabled={busy} value={change.operation} onChange={event => {
            const operation = event.target.value as Change["operation"];
            select(operation === "update" ? { operation, permission: grant.permission === "read" ? "write" : "read" } : { operation });
          }}>
            {disabled ? <option value="enable">Enable</option> : <option value="disable">Disable</option>}
            <option value="update">Change permission</option>
            {disabled && <option value="delete" disabled={state?.status !== "enforced"}>Delete permanently</option>}
          </select>
        </label>
        {change.operation === "update" && <label>New permission
          <select disabled={busy} value={change.permission} onChange={event => select({
            operation: "update", permission: event.target.value as "read" | "write"
          })}>
            {["read", "write"].filter(p => p !== (grant.permission === "manage" ? "write" : grant.permission)).map(p => <option key={p}>{p}</option>)}
          </select>
        </label>}
        <label>Reason
          <input disabled={busy} required maxLength={512} value={reason} onChange={event => setReason(event.target.value)} />
        </label>
      </div>
      {(change.operation === "disable" || (change.operation === "update" && change.permission === "read")) &&
        <p>Accounts losing access or write rights will disconnect from all folders. Equivalent access through another role preserves sessions. Until verification completes, open files may still be usable.</p>}
      {disabled && state?.status !== "enforced" && <p>Verify enforcement before permanent deletion.</p>}
      {review.data && <ImpactSummary review={review.data} />}
      <InlineMutationError error={review.error ?? save.error} />
      <div className="form-actions">
        <button className="secondary-button" disabled={busy} onClick={() => { save.reset(); review.mutate(); }}>Preview impact</button>
        {review.data && <button className="primary-button" disabled={busy || !reason.trim()} onClick={() => save.mutate(false)}>
          Confirm {change.operation}
        </button>}
        {state && ["failed", "unverified", "partial", "drift"].includes(state.status) &&
          <button className="secondary-button" disabled={busy || !reason.trim()} onClick={() => save.mutate(true)}>
            Synchronize again
          </button>}
      </div>
    </section>
  );
}
