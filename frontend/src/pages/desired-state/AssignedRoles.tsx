import { useMutation, useQueryClient } from "@tanstack/react-query";
import { useState, type ReactElement } from "react";
import { Link } from "react-router-dom";
import { previewRoleRemoval, removeUserRole } from "../../api/operations";
import type { AccessRoleSummary, User } from "../../api/types";
import { usePrincipal } from "../../principal/PrincipalContext";
import { InlineMutationError } from "./DesiredStateShared";

export function AssignedRoles({ user }: { user: User }): ReactElement {
  const { apiClient } = usePrincipal();
  const client = useQueryClient();
  const [reason, setReason] = useState("");
  const [jobId, setJobId] = useState<string | null>(null);
  const preview = useMutation({
    mutationFn: (role: AccessRoleSummary) => previewRoleRemoval(apiClient, user.id, role.id)
  });
  const selected = user.roles?.find((role) => role.id === preview.variables?.id);
  const remove = useMutation({
    mutationFn: ({ id, token }: { id: string; token: string }) =>
      removeUserRole(apiClient, user.id, id, reason.trim(), token),
    onSuccess: async (job) => {
      setJobId(job.id);
      preview.reset();
      setReason("");
      await client.invalidateQueries();
    }
  });

  return (
    <>
      {jobId && (
        <p role="status" className="success-message">
          Role assignment removed. Linux access may continue until approval and worker execution.{" "}
          <Link to={`/jobs/${jobId}`}>Review removal job</Link>
        </p>
      )}
      <div className="card-grid">
        {user.roles?.map((role) => (
          <article className="placeholder-card" key={role.id}>
            <h4>{role.name}</h4>
            <p className="muted">{role.linux_group}</p>
            {role.can_remove && !user.disable_job_id && (
              <button type="button" className="secondary-button" disabled={preview.isPending || remove.isPending}
                aria-label={`Remove role ${role.name}`} onClick={() => {
                  setReason("");
                  setJobId(null);
                  remove.reset();
                  preview.mutate(role);
                }}>
                Remove role
              </button>
            )}
          </article>
        ))}
      </div>
      {preview.isPending && <p role="status">Checking folder access…</p>}
      <InlineMutationError error={preview.error} />
      {preview.data && selected?.can_remove && !user.disable_job_id && (
        <form className="form-panel" aria-label="Review role removal" onSubmit={(event) => {
          event.preventDefault();
          if (preview.data && reason.trim() && !remove.isPending && !remove.isError) {
            remove.mutate({ id: selected.id, token: preview.data.preview_token });
          }
        }}>
          <h4>Remove {selected.name} from {user.username}?</h4>
          <p>These are the affected folders under the current policy. Other users keep their assignments.</p>
          {preview.data.changes.length === 0 ? <p>No effective folder access changes.</p> : (
            <div className="table-wrap">
              <table>
                <thead><tr><th>Folder</th><th>Current</th><th>After removal</th><th>Remaining roles</th></tr></thead>
                <tbody>
                  {preview.data.changes.map((item) => (
                    <tr key={item.path}>
                      <td>{item.path}</td><td>{item.before}</td>
                      <td>{item.after ?? "No access"}</td><td>{item.remaining_roles.join(", ") || "None"}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
          <p>Confirmation changes the policy immediately. Linux group removal requires approval and worker execution.</p>
          <label>Reason for removing role
            <input required value={reason} maxLength={512} onChange={(event) => setReason(event.target.value)} />
          </label>
          <InlineMutationError error={remove.error} />
          <div className="form-actions">
            <button type="submit" className="danger-button" disabled={!reason.trim() || remove.isPending || remove.isError}>
              Confirm removal
            </button>
            <button type="button" className="secondary-button" disabled={remove.isPending} onClick={() => preview.reset()}>
              Cancel
            </button>
          </div>
        </form>
      )}
    </>
  );
}
