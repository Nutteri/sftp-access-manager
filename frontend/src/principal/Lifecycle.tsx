import { Confirmation } from "../components/Foundation";
import { useState, type FormEvent, type ReactElement } from "react";
import type { ApiClient } from "../api/client";

type Props = {
  client: ApiClient;
  path: string;
  name: string;
  active: boolean;
  canRestore?: boolean;
  kind: "administrator" | "end user" | "entitlement";
  refresh: (jobs: string[]) => Promise<void>;
};

export function Lifecycle({client, path, name, active, canRestore = true, kind, refresh}: Props): ReactElement {
  const [action, choose] = useState("");
  const [confirmation, confirm] = useState("");
  const [error, report] = useState("");
  const [busy, setBusy] = useState(false);
  function reset(): void { choose(""); confirm(""); report(""); }
  async function submit(event: FormEvent<HTMLFormElement>): Promise<void> {
    event.preventDefault();
    if (busy || confirmation !== name) return;
    setBusy(true);
    try {
      const result = await client.request<{removal_jobs: string[]}>(path + "/" + action, {
        method:"POST", body:{confirm:confirmation}
      });
      reset();
      await refresh(result.removal_jobs);
    } catch (e) { report(String(e)); }
    finally { setBusy(false); }
  }
  if (!action) return <div className="identity-actions">
    {active ? <button onClick={() => choose("disable")}>Disable {kind}</button> : <>
      {canRestore && <button onClick={() => choose("restore")}>Restore {kind}</button>}
      <button className="danger" onClick={() => choose("delete")}>Delete {kind}</button>
    </>}
  </div>;
  return <Confirmation title={action+" "+kind} busy={busy} cancel={reset}><form onSubmit={submit}>
    <strong>{action.toUpperCase()} {kind} · {name}</strong>
    {action === "delete" && <span>Permanent removal retains audit history and reserves the username for deleted accounts.</span>}
    {action === "disable" && kind === "end user" && <span>Ends sessions and disables all entitlements. Issued keys require removal on Linux.</span>}
    {action === "restore" && kind !== "administrator" && <span>Previously revoked keys stay disabled. Restore target access separately.</span>}
    <label>Type {name} to confirm<input autoComplete="off" value={confirmation} onChange={e => confirm(e.target.value)} /></label>
    <div className="identity-actions">
      <button disabled={busy || confirmation !== name}>Confirm {action}</button>
      <button disabled={busy} type="button" onClick={reset}>Cancel</button>
    </div>
    {error && <span role="alert">{error}</span>}
  </form></Confirmation>;
}
