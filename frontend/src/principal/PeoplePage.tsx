import {ResourcePanel} from "../pages/ResourcePanel";
import {ReviewBadge} from "../pages/ControlCenter";
import { ResourceTable } from "../components/ResourceTable";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useState, type FormEvent, type ReactElement } from "react";
import { Link, Navigate, useLocation, useParams } from "react-router-dom";
import { listUsers } from "../api/operations";
import { usePrincipal } from "./PrincipalContext";
import { DesiredStatePageFrame, TableLink } from "../pages/desired-state/DesiredStateShared";
import { StatusBadge } from "../pages/admin/AdminPageFrame";
import { PolicyEditor, policyName, path } from "./EndUserForms";
import { Lifecycle } from "./Lifecycle";

type Grant = {
  id: string; target_id: string | null; target_name: string; effective: boolean;
  disabled: boolean; expires_at: string | null; expired: boolean; removal_job_id: string | null;
};
import {LoginProtection, type Protection} from "./LoginProtection";
export type Person = Protection & { provisioning_policy?: import("../components/KeyProvisioning").Method; policy_revision: number; enrollment_policy: string; id: string; username: string; is_active: boolean; entitlements: Grant[] };


export function PeoplePage(): ReactElement {
  const {apiClient: client, administrativeRole: role} = usePrincipal();
  const {personId} = useParams();
  const {hash} = useLocation();
  const people = useQuery({queryKey:["people"], queryFn:({signal}) => client.request<Person[]>(path,{signal})});
  if (hash.startsWith("#person-")) return <Navigate replace to={"/people/"+encodeURIComponent(hash.slice(8))}/>;
  if (people.error) return <p role="alert">{String(people.error)}</p>;
  if (!people.data) return <p>Loading end users…</p>;
  if (!personId) return <DesiredStatePageFrame title="End users" description="Manage portal sign-in and target account access for this root.">
    {!people.data.length ? <p>No end users in this root.</p> : <ResourceTable label="end users" rows={people.data} columns={[
      {label:"Username",value:p=>p.username,cell:p=><><TableLink to={"/people/"+p.id}>{p.username}</TableLink><ReviewBadge id={p.id}/></>},
      {label:"Portal status",value:p=>p.is_active?"Active":"Disabled",
        cell:p=><StatusBadge active={p.is_active} activeText="Active" inactiveText="Disabled"/>},
      {label:"Assigned target accounts",value:p=>p.entitlements.map(g=>g.target_name).join(", ")||"None assigned"},
      {label:"Key enrollment",value:p=>policyName(p.enrollment_policy)}
    ]}/>}
  </DesiredStatePageFrame>;
  const person = people.data.find(p=>p.id===personId);
  return person ? <PersonDetails key={person.id} people={people.data} person={person} edit={role==="platform_admin" || role==="access_manager"}
    reset={role==="platform_admin"}/> : <p>End user unavailable. <Link to="/people">Return to end users</Link></p>;
}

function PersonDetails({people,person,edit,reset}:{people:Person[];person:Person;edit:boolean;reset:boolean}): ReactElement {
  const {apiClient: client} = usePrincipal();
  const cache = useQueryClient();
  const targets = useQuery({queryKey:["people-targets"], enabled:edit, queryFn:() => listUsers(client)});
  const [status, report] = useState("");
  const [jobs, setJobs] = useState<string[]>([]);
  const [busy, setBusy] = useState(false);
  async function refresh(ids: string[]): Promise<void> {
    setJobs(ids);
    report(ids.length ? "Access disabled. Review and apply key removals before assuming Linux access has ended." : "Changes saved.");
    await cache.invalidateQueries();
  }
  async function save(event: FormEvent<HTMLFormElement>, url: string): Promise<void> {
    event.preventDefault();
    const form = event.currentTarget;
    const body = Object.fromEntries(new FormData(form));
    if (body.expires_at) body.expires_at = new Date(String(body.expires_at)).toISOString();
    else delete body.expires_at;
    setBusy(true);
    report("");
    try {
      await client.request(url, {method:"POST", body});
      form.reset();
      await refresh([]);
    } catch (e) { report(String(e)); }
    finally { setBusy(false); }
  }
  const password = <label><span>Temporary password</span><input name="password" type="password" autoComplete="new-password" minLength={15} maxLength={256} required/></label>;
  const url = path + "/" + person.id;
  const available = targets.data?.filter(t => t.enabled && !t.expired && !t.suspended &&
    !people.some(p => p.entitlements.some(g => g.target_id === t.id))) ?? [];
  return <DesiredStatePageFrame title={person.username} description="End user"
    actions={<StatusBadge active={person.is_active} activeText="Active" inactiveText="Disabled"/>}>
    <Link to="/people">← End users</Link>
    {(status || jobs.length>0) && <div role="status">{status} {jobs.map(id => <Link key={id} to={"/jobs/"+id}>Review job {id.slice(0,8)} </Link>)}</div>}
    <ResourcePanel id={person.id} kind="person">
    <PolicyEditor person={person} edit={edit}/>
    <article className="summary-panel identity-form">
      <h3>Assigned target accounts</h3>
      {targets.error && <p role="alert">{String(targets.error)}</p>}
        {!person.entitlements.length && <span>No assigned targets</span>}
        {person.entitlements.map(g => <section key={g.id} className="summary-panel">
          <strong>{g.target_name} · {g.expired ? "Expired" : g.disabled ? "Disabled" : g.effective ? "Active" : "Target unavailable"}</strong>
          {g.expires_at && <span>Expires {new Date(g.expires_at).toLocaleString()}</span>}
          {g.removal_job_id && <Link to={"/jobs/"+g.removal_job_id}>Check key removal job</Link>}
          {edit && <Lifecycle client={client} kind="entitlement" path={url+"/entitlements/"+g.id}
            name={g.target_name} active={!g.disabled} canRestore={person.is_active && !g.expired && !!g.target_id} refresh={refresh}/>}
        </section>)}
        {edit && person.is_active && available.length > 0 && <details><summary>Assign target account</summary><form onSubmit={e => save(e, url+"/entitlements")}>
          <label><span>Target account</span><select required name="target_id" defaultValue="">
            <option value="" disabled>Choose an account</option>
            {available.map(t => <option value={t.id} key={t.id}>{t.username}</option>)}
          </select></label>
          <label>Expires (optional, local time)<input type="datetime-local" name="expires_at" /></label>
          <button disabled={busy}>Assign target</button>
        </form></details>}
    </article>
    {edit && <article className="summary-panel identity-form">
      <h3>Portal account</h3>
      {reset&&<LoginProtection account={person} client={client} path={url} refresh={()=>cache.invalidateQueries()}/>}
      {reset && <details><summary>Reset password</summary><form onSubmit={e => save(e, url+"/reset")}>
        {password}<button disabled={busy}>Set temporary password</button>
      </form></details>}
      <details><summary>Account status</summary>
        <Lifecycle client={client} kind="end user" path={url+"/lifecycle"} name={person.username}
          active={person.is_active} refresh={refresh}/>
      </details>
    </article>}
    </ResourcePanel>
  </DesiredStatePageFrame>;
}
