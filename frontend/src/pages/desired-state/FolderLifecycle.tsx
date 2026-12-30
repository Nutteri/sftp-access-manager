import { useState, type ReactElement } from "react";
import { useQueryClient } from "@tanstack/react-query";
import { Link } from "react-router-dom";
import type { ApiClient } from "../../api/client";
import type { Folder } from "../../api/types";

type Impact = { targets: number; grants: number; descendants: number; pending_removals: number; preview_token: string };
type Action = "save" | "preview" | "disable" | "restore" | "retire";

export function FolderLifecycle({folder, client}: {folder: Folder; client: ApiClient}): ReactElement {
  const cache = useQueryClient();
  const [description, setDescription] = useState(folder.description ?? "");
  const [reason, setReason] = useState("");
  const [path, setPath] = useState("");
  const [impact, setImpact] = useState<Impact>();
  const [job, setJob] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [message, setMessage] = useState("");
  const url = "/folders/" + folder.id;
  const disabled = folder.enabled === false;
  const pending = folder.retirement_job_id || job;
  const blocked = impact && (impact.targets + impact.grants + impact.descendants + impact.pending_removals > 0);
  const dirty = description !== (folder.description ?? "");
  const confirmed = !busy && !dirty && !blocked && path === folder.path && Boolean(reason.trim());

  async function run(action: Action): Promise<void> {
    setBusy(true);
    setError("");
    setMessage("");
    try {
      if (action === "preview") {
        setPath("");
        setImpact(await client.request<Impact>(url + "/preview"));
        return;
      }
      const body = { reason, confirm_path: path, preview_token: impact?.preview_token };
      if (action === "save") {
        const updated = await client.request<Folder>(url, {method: "PATCH", body: {
          ...(description !== (folder.description ?? "") && { description: description.trim() || null }),
          reason
        }});
        setDescription(updated.description ?? "");
        setMessage("Description saved.");
      } else if (action === "retire") {
        const result = await client.request<{id: string}>(url + "/delete", {method: "POST", body});
        setJob(result.id);
      } else {
        await client.request(url + "/lifecycle", {method: "POST", body: {...body, decision: action}});
        setMessage(action === "disable" ? "Folder disabled." : "Folder restored.");
      }
      setImpact(undefined);
      setReason("");
      setPath("");
      await cache.invalidateQueries();
    } catch (e) {
      setImpact(undefined);
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  }

  return <section className="form-panel" aria-label="Folder lifecycle">
    <h3>Folder management</h3>
    {pending ? <p>Deregistration requested. <Link to={"/jobs/" + pending}>Review retirement job</Link></p> : <>
      <p>{disabled ? "Disabled" : "Active"}. Editing the description leaves files and access unchanged.</p>
      <div className="form-grid">
        <label>Description<input value={description} maxLength={255} onChange={e => setDescription(e.target.value)} /></label>
      </div>
      <label>Reason for change<input required value={reason} maxLength={500} onChange={e => setReason(e.target.value)} /></label>
      <div className="button-row">
        <button className="primary-button" disabled={busy || !dirty || !reason.trim()} onClick={() => void run("save")}>Save description</button>
        <button className="secondary-button" disabled={busy || dirty} onClick={() => void run("preview")}>Review impact</button>
      </div>
      {impact && <>
        <p>Assigned targets: {impact.targets} / Grants including disabled: {impact.grants} /
          Registered subfolders: {impact.descendants} / Unresolved ACL removals: {impact.pending_removals}</p>
        {blocked ? <p>Reassign targets, retire grants and subfolders, and resolve outstanding ACL removals first.</p> : <>
          <p>{disabled ? "Deregistration requires separate approval and reserves the path. Restore to resume management."
            : "Disabling pauses synchronization and blocks new assignments, grants and subfolder registrations."}</p>
          <p>Directories, files and permissions stay in place. Existing Linux access can continue.</p>
          <label>Confirm full path<input required value={path} onChange={e => setPath(e.target.value)} /></label>
          <div className="button-row">
            <button className="secondary-button" disabled={!confirmed}
              onClick={() => void run(disabled ? "restore" : "disable")}>{disabled ? "Restore folder" : "Disable folder"}</button>
            {disabled && <button className="danger-button" disabled={!confirmed}
              onClick={() => void run("retire")}>Request deregistration</button>}
          </div>
        </>}
      </>}
    </>}
    {error && <p role="alert">{error}</p>}
    {message && <p role="status">{message}</p>}
  </section>;
}
