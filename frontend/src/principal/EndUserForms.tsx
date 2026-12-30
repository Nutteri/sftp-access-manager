import { KeyProvisioning, methods } from "../components/KeyProvisioning";
import { Field } from "../components/Foundation";
import { useQueryClient } from "@tanstack/react-query";
import { useState, type FormEvent, type ReactElement } from "react";
import { Link, Navigate, useNavigate } from "react-router-dom";
import { DesiredStatePageFrame } from "../pages/desired-state/DesiredStateShared";
import { usePrincipal } from "./PrincipalContext";
import type { Person } from "./PeoplePage";

export const path = "/identity/end-users";

export function policyName(policy: string): string {
  return policy === "automatic" ? "Automatic" : "Manual approval";
}

export function CreateEndUser(): ReactElement {
  const {apiClient, administrativeRole} = usePrincipal();
  const cache = useQueryClient();
  const navigate = useNavigate();
  const [busy, setBusy] = useState(false);
  const [error, report] = useState("");
  if (!["platform_admin","access_manager"].includes(administrativeRole ?? "")) return <Navigate replace to="/people"/>;
  async function submit(event: FormEvent<HTMLFormElement>): Promise<void> {
    event.preventDefault();
    const data = new FormData(event.currentTarget);
    if (busy) return;
    if (data.get("password") !== data.get("confirmation")) return report("Passwords do not match.");
    setBusy(true);
    report("");
    data.delete("confirmation");
    try {
      const person = await apiClient.request<Person>(path, {method:"POST",body:Object.fromEntries(data)});
      await cache.invalidateQueries();
      navigate("/people/"+person.id, {replace:true});
    } catch (e) { report(String(e)); }
    finally { setBusy(false); }
  }
  return <DesiredStatePageFrame title="Create end user" description="Create a portal login for this root. Assign target accounts after creation.">
    <article className="summary-panel identity-form">
      <form onSubmit={submit}>
        <Field label="Username"><input name="username" required maxLength={255} autoComplete="off"/></Field>
        <Field label="Temporary password"><input name="password" type="password" required minLength={15} maxLength={256} autoComplete="new-password"/></Field>
        <Field label="Confirm temporary password"><input name="confirmation" type="password" required minLength={15} maxLength={256} autoComplete="new-password"/></Field>
        <KeyProvisioning/>
        <label>Credential enrollment policy<select name="enrollment_policy" defaultValue="automatic">
          <option value="automatic">Automatic (default)</option><option value="manual">Manual approval</option>
        </select></label>
        {error && <p role="alert">{error}</p>}
        <div className="identity-actions"><button disabled={busy}>Create end user</button><Link to="/people">Cancel</Link></div>
      </form>
    </article>
  </DesiredStatePageFrame>;
}

export function PolicyEditor({person,edit}:{person:Person;edit:boolean}): ReactElement {
  const {apiClient} = usePrincipal();
  const cache = useQueryClient();
  const [draft, setDraft] = useState<Person|null>(null);
  const [error, report] = useState("");
  const [jobs, setJobs] = useState<string[]|null>(null);
  const [busy, setBusy] = useState(false);
  async function submit(event: FormEvent<HTMLFormElement>): Promise<void> {
    event.preventDefault();
    if (!draft || busy) return;
    const data = new FormData(event.currentTarget);
    setBusy(true);
    report("");
    try {
      const result = await apiClient.request<{pending_jobs:string[]}>(path+"/"+person.id+"/enrollment-policy", {
        method:"POST",body:{...Object.fromEntries(data),policy_revision:draft.policy_revision}
      });
      setJobs(result.pending_jobs);
      setDraft(null);
    } catch (e) { report(String(e)); }
    finally { await cache.invalidateQueries(); setBusy(false); }
  }
  return <article className="summary-panel identity-form">
    <h3>Credential enrollment</h3>
    <div>Key provisioning · <strong>{methods[person.provisioning_policy ?? "generate"]}</strong></div>
    <div>Current policy · <strong>{policyName(person.enrollment_policy)}</strong></div>
    {edit && !draft && <div><button disabled={busy} onClick={()=>{setDraft(person);setJobs(null);report("");}}>Change policy</button></div>}
    {jobs && <div role="status">Policy saved. {jobs.map(id=><Link key={id} to={"/jobs/"+id}>Review job {id.slice(0,8)} </Link>)}</div>}
    {draft && <form onSubmit={submit}>
      <KeyProvisioning value={draft.provisioning_policy}/>
      <label><span>Credential enrollment policy</span><select name="enrollment_policy" required defaultValue={draft.enrollment_policy}>
        <option value="automatic">Automatic</option>
        <option value="manual">Manual approval</option>
      </select></label>
      <p>Changing the allowed method cancels incompatible requests and uncollected downloads. Review the removal jobs after saving. Downloaded keys and installed imports stay valid. Manual approval pauses queued automatic installations. Personal revocation stays automatic.</p>
      <Field label="Reason for change"><input name="reason" required maxLength={512} pattern=".*\S.*"/></Field>
      {error && <p role="alert">{error}</p>}
      {draft.policy_revision!==person.policy_revision && <p role="alert">Policy changed. Cancel and reopen to review the latest policy.</p>}
      <div className="identity-actions"><button disabled={busy || draft.policy_revision!==person.policy_revision}>Save changes</button>
        <button type="button" disabled={busy} onClick={()=>setDraft(null)}>Cancel</button></div>
    </form>}
  </article>;
}
