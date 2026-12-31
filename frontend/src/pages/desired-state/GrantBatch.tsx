import { useMutation, useQueryClient } from "@tanstack/react-query";
import { useState, type ReactElement } from "react";
import { Link } from "react-router-dom";
import { cancelExpiry, previewBatch, revokeBatch, type BatchResult } from "../../api/grants";
import type { PermissionGrant } from "../../api/types";
import { usePrincipal } from "../../principal/PrincipalContext";
import { InlineMutationError } from "./DesiredStateShared";
import { ImpactSummary } from "./GrantManagement";

export function GrantBatch({ grants, clear, complete }: {
  grants: PermissionGrant[];
  clear: () => void;
  complete: (result: BatchResult) => void;
}): ReactElement {
  const { apiClient } = usePrincipal();
  const client = useQueryClient();
  const [scheduled, setScheduled] = useState(false);
  const [localTime, setLocalTime] = useState("");
  const [reason, setReason] = useState("");
  const date = new Date(localTime);
  const deadline = scheduled && Number.isFinite(date.valueOf()) ? date.toISOString() : null;
  const selection = { grant_ids: grants.map(g => g.id), expires_at: deadline };
  const existing = grants.some(g => g.expires_at);
  const invalid = scheduled && (!deadline || date.valueOf() <= Date.now() || existing);
  const preview = useMutation({ mutationFn: () => previewBatch(apiClient, selection) });
  const save = useMutation({
    mutationFn: () => revokeBatch(apiClient, selection, reason.trim(), preview.data!.preview_token),
    onError: () => preview.reset(),
    onSuccess: async result => {
      complete(result);
      await client.invalidateQueries();
    }
  });
  const busy = save.isPending || preview.isPending;
  return (
    <section className="form-panel" aria-label="Revoke selected grants">
      <h3>{grants.length} selected</h3>
      <div className="form-grid">
        <label>Revoke access
          <select value={scheduled ? "later" : "now"} disabled={busy} onChange={event => {
            setScheduled(event.target.value === "later"); preview.reset(); save.reset();
          }}>
            <option value="now">Disable now</option>
            <option value="later">Schedule expiration</option>
          </select>
        </label>
        {scheduled && <label>Expiration (local time)
          <input type="datetime-local" value={localTime} disabled={busy} onChange={event => {
            setLocalTime(event.target.value); preview.reset(); save.reset();
          }} />
        </label>}
        <label>Reason
          <input maxLength={512} value={reason} disabled={busy} onChange={event => setReason(event.target.value)} />
        </label>
      </div>
      {scheduled && existing && <p role="alert">Cancel existing schedules before choosing a new deadline.</p>}
      {scheduled && deadline && <p>{date.toUTCString()} · Forecast based on current membership and ACLs.
        Exact removals can run automatically under the expiry policy. Downgrades require review.</p>}
      {scheduled && invalid && !existing && <p>Choose a future date and time.</p>}
      <p>Accounts losing access or write rights will disconnect from all folders. Equivalent access through another role preserves sessions. Until verification completes, open files may still be usable.</p>
      {preview.data?.pairs.map(pair => (
        <article className="placeholder-card" key={pair.grant_ids[0]}>
          <strong>{pair.role} · {pair.path}</strong>
          <p>Selected permissions · {grants.filter(g => pair.grant_ids.includes(g.id)).map(g => g.permission).join(", ")}</p>
          <ImpactSummary review={pair} />
        </article>
      ))}
      <InlineMutationError error={preview.error ?? save.error} />
      <div className="form-actions">
        <button className="secondary-button" disabled={busy || invalid} onClick={() => { save.reset(); preview.mutate(); }}>
          Preview selected
        </button>
        {preview.data && <button className="primary-button" disabled={busy || invalid || !reason.trim()}
          onClick={() => save.mutate()}>{scheduled ? "Confirm expiration" : "Confirm selected revocation"}</button>}
        <button className="secondary-button" disabled={busy} onClick={clear}>Clear selection</button>
      </div>
    </section>
  );
}

export function BatchReceipt({ result }: { result: BatchResult }): ReactElement {
  return <section className="placeholder-card" role="status">
    {result.expires_at ? <p>Expiration scheduled for {new Date(result.expires_at).toUTCString()}.</p> :
      <><strong>Grants disabled</strong><ul>{result.jobs.map(job =>
        <li key={job.id}><Link to={"/jobs/" + job.id}>{String(job.payload.group)} · {String(job.payload.path)}</Link>
          {" · "}{job.status} {job.error}</li>)}</ul></>}
  </section>;
}

export function Expiry({ grant }: { grant: PermissionGrant }): ReactElement {
  const { apiClient } = usePrincipal();
  const client = useQueryClient();
  const [open, setOpen] = useState(false);
  const [reason, setReason] = useState("");
  const cancel = useMutation({
    mutationFn: () => cancelExpiry(apiClient, grant, reason.trim()),
    onSuccess: async () => { setOpen(false); await client.invalidateQueries(); }
  });
  if (!grant.expires_at) return <>—</>;
  const when = new Date(grant.expires_at);
  if (grant.access_enabled === false || when.valueOf() <= Date.now()) return <>Expired · awaiting worker</>;
  return <div>
    <p>{when.toUTCString()}</p>
    {!open ? <button className="secondary-button" onClick={() => setOpen(true)}>Cancel expiration</button> :
      <div className="form-panel">
        <p>Keep this grant active beyond its deadline? Scheduled by {grant.scheduled_by} · {grant.schedule_reason}</p>
        <label>Cancellation reason<input value={reason} maxLength={512} onChange={event => setReason(event.target.value)} /></label>
        <InlineMutationError error={cancel.error} />
        <button className="primary-button" disabled={!reason.trim() || cancel.isPending} onClick={() => cancel.mutate()}>Confirm cancellation</button>
        <button className="secondary-button" disabled={cancel.isPending} onClick={() => setOpen(false)}>Keep expiration</button>
      </div>}
  </div>;
}
