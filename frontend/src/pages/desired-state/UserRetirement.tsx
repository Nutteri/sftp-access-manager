import { useMutation, useQueryClient } from "@tanstack/react-query";
import { useState, type ReactElement } from "react";
import { Link } from "react-router-dom";
import { changeUserAccess } from "../../api/operations";
import type { AccountAction, User } from "../../api/types";
import { usePrincipal } from "../../principal/PrincipalContext";
import { EnabledBadge, InlineMutationError } from "./DesiredStateShared";

export function AccountStatus({ user }: { user: User }): ReactElement {
  if (user.suspended) return <span className="status-pill">Suspended</span>;
  if (user.expired && !user.disable_applied) return <span className="status-pill">Expired</span>;
  return <EnabledBadge enabled={user.enabled} />;
}

const actions = {
  suspend: ["Suspend user", "Request suspension", "Once enforced, suspension blocks every key and disconnects every transfer on this account, including other users. For urgent cutoff, contact the host operator. Suspension does not authorize deletion."],
  enable: ["Re-enable user", "Request reactivation", "Restore access with the existing role and key assignments."],
  expiry: ["Change expiration", "Request expiration change", "The date is the first day without access. Clear it to remove expiration."],
  disable: ["Disable user", "Request disable", "Disable before deletion. Applying this change disconnects all SFTP sessions for the account."],
  delete: ["Delete user", "Request deletion", "Remove the account, assignments, key records and dedicated public-key directory. Customer files and audit history remain. The username stays reserved."],
  cancel: ["Cancel pending request", "Confirm cancellation", "Withdraw this request immediately. The current account state will stay unchanged."]
} satisfies Record<AccountAction, string[]>;

export function UserRetirement({ user }: { user: User }): ReactElement | null {
  const { apiClient } = usePrincipal();
  const client = useQueryClient();
  const [stage, setStage] = useState<AccountAction | null>(null);
  const [confirmation, setConfirmation] = useState("");
  const [reason, setReason] = useState("");
  const [expiry, setExpiry] = useState(user.expires_on ?? "");
  const request = useMutation({
    mutationFn: (operation: AccountAction) => changeUserAccess(apiClient, user, operation, reason.trim(), expiry),
    onSuccess: async () => {
      setStage(null);
      await client.invalidateQueries();
    }
  });
  const resultId = request.data && request.variables !== "cancel" ? request.data.id : undefined;
  const jobId = user.pending_job_id ?? user.delete_job_id ?? (user.disable_applied ? null : user.disable_job_id) ?? resultId;
  const allowed: AccountAction[] = [];
  if (jobId) {
    if (user.can_cancel) allowed.push("cancel");
  } else {
    if (user.can_suspend) allowed.push("suspend");
    if (user.can_enable) allowed.push("enable");
    if (user.can_set_expiry) allowed.push("expiry");
    if (user.can_disable) allowed.push("disable");
    if (user.can_delete && user.disable_applied && !user.enabled) allowed.push("delete");
  }
  if (!jobId && !allowed.length) return null;
  const valid = confirmation === user.username && reason.trim() && !request.isPending;
  return (
    <section className="detail-section" aria-labelledby="access-title">
      <h3 id="access-title">Account access</h3>
      <article className="placeholder-card">
        {jobId && (
          <p role="status">
            Pending {user.pending_operation?.replaceAll("_", " ") ?? "account change"}. Check the{" "}
            <Link to={`/jobs/${jobId}`}>review job</Link>.
          </p>
        )}
        {stage && allowed.includes(stage) ? (
          <form className="form-panel" aria-label={actions[stage][0]} onSubmit={(event) => {
            event.preventDefault();
            if (valid) request.mutate(stage);
          }}>
            <h4>{actions[stage][0]}</h4>
            <p>{actions[stage][2]}</p>
            {stage !== "cancel" && <p>Changes take effect only after approval and worker execution.</p>}
            <div className="form-grid">
              {(stage === "expiry" || stage === "enable") && (
                <label>Expiration date (UTC)
                  <input type="date" value={expiry} min={new Date(Date.now() + 86400000).toISOString().slice(0, 10)}
                    onChange={(event) => setExpiry(event.target.value)} />
                </label>
              )}
              <label>Type {user.username} to confirm
                <input required autoComplete="off" value={confirmation} onChange={(e) => setConfirmation(e.target.value)} />
              </label>
              <label>Reason for this request
                <input required maxLength={512} value={reason} onChange={(e) => setReason(e.target.value)} />
              </label>
            </div>
            <InlineMutationError error={request.error} />
            <div className="form-actions">
              <button type="submit" className="primary-button" disabled={!valid}>{actions[stage][1]}</button>
              <button type="button" className="secondary-button" disabled={request.isPending}
                onClick={() => setStage(null)}>Cancel</button>
            </div>
          </form>
        ) : (
          <div className="form-actions">
            {allowed.map((action) => (
              <button key={action} type="button" disabled={request.isPending}
                className={action === "disable" || action === "delete" ? "danger-button" : "secondary-button"}
                onClick={() => {
                  setStage(action);
                  setExpiry(user.expires_on ?? "");
                  setConfirmation("");
                  setReason("");
                  request.reset();
                }}>{actions[action][0]}</button>
            ))}
          </div>
        )}
      </article>
    </section>
  );
}
