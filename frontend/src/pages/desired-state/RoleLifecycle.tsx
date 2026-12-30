import { useState, type ReactElement } from "react";
import { useQueryClient } from "@tanstack/react-query";
import { Link } from "react-router-dom";
import type { ApiClient } from "../../api/client";
import type { AccessRole } from "../../api/types";

type Impact = { members: number; grants: number; owned_folders: number; preview_token: string };
type Action = "edit" | "preview" | "disable" | "restore" | "delete";

export function RoleLifecycle({ role, client }: { role: AccessRole; client: ApiClient }): ReactElement {
  const cache = useQueryClient();
  const [description, setDescription] = useState(role.description ?? "");
  const [reason, setReason] = useState("");
  const [name, setName] = useState("");
  const [impact, setImpact] = useState<Impact>();
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState("");
  const [error, setError] = useState("");
  const [job, setJob] = useState("");
  const path = "/roles/" + role.id;
  const disabled = role.enabled === false;
  const blocked = impact && (impact.members + impact.grants + impact.owned_folders > 0);
  const confirmed = !busy && !blocked && name === role.name && Boolean(reason.trim());
  const pending = role.delete_job_id || job;

  async function run(action: Action): Promise<void> {
    setBusy(true);
    setError("");
    setMessage("");
    try {
      if (action === "preview") {
        setImpact(await client.request<Impact>(path + "/preview"));
        setName("");
        return;
      }
      const body = { reason, confirm_name: name, preview_token: impact?.preview_token };
      if (action === "edit") {
        await client.request(path, { method: "PATCH", body: { description, reason } });
        setMessage("Description saved.");
      } else if (action === "delete") {
        const result = await client.request<{ id: string }>(path + "/delete", { method: "POST", body });
        setJob(result.id);
      } else {
        await client.request(path + "/lifecycle", { method: "POST", body: { ...body, decision: action } });
        setMessage(action === "disable" ? "Role disabled." : "Role restored.");
      }
      setReason("");
      setName("");
      setImpact(undefined);
      await cache.invalidateQueries();
    } catch (e) {
      setImpact(undefined);
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  }

  return <section className="form-panel" aria-label="Role lifecycle">
    <h3>Role management</h3>
    {pending ? <p>Deletion requested. <Link to={"/jobs/" + pending}>Review deletion job</Link></p> : <>
      <p>{disabled ? "Disabled" : "Active"} / Managed group ID {role.managed_gid ?? "unverified"}</p>
      <label>Description
        <input value={description} maxLength={255} onChange={e => setDescription(e.target.value)} />
      </label>
      <label>Reason for change
        <input value={reason} maxLength={500} onChange={e => setReason(e.target.value)} />
      </label>
      <div className="button-row">
        <button className="secondary-button" disabled={busy || !reason.trim() || description === (role.description ?? "")}
          onClick={() => void run("edit")}>Save description</button>
        <button className="secondary-button" disabled={busy} onClick={() => void run("preview")}>Review impact</button>
      </div>
      {impact && <>
        <p>Members: {impact.members} / Grants including disabled: {impact.grants} / Folder group references: {impact.owned_folders}</p>
        {blocked ? <p>Remove memberships, retire grants and resolve folder references before disabling this role.</p> : <>
          <p>{disabled
            ? "Restoring permits new assignments. Deletion requires separate approval and removes the verified empty Linux group. Review retained file ownership and inherited ACLs first. The names stay reserved."
            : "Disabling blocks new assignments and grants. The Linux group remains until a separate deletion is approved."}</p>
          <label>Confirm role name
            <input value={name} onChange={e => setName(e.target.value)} />
          </label>
          <div className="button-row">
            <button className="secondary-button" disabled={!confirmed}
              onClick={() => void run(disabled ? "restore" : "disable")}>{disabled ? "Restore role" : "Disable role"}</button>
            {disabled && <button className="danger-button" disabled={!confirmed}
              onClick={() => void run("delete")}>Request role deletion</button>}
          </div>
        </>}
      </>}
    </>}
    {error && <p role="alert">{error}</p>}
    {message && <p role="status">{message}</p>}
  </section>;
}
