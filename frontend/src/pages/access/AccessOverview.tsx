import {methods} from "../../components/KeyProvisioning";
import { useQuery } from "@tanstack/react-query";
import { useState, type ReactElement } from "react";
import { Link } from "react-router-dom";
import { usePrincipal } from "../../principal/PrincipalContext";
import type { Overview } from "./overview";
import { TargetAccess } from "./TargetAccess";
import "./overview.css";

const size = 20;
export function AccessOverview(): ReactElement {
  const {apiClient} = usePrincipal();
  const [text, edit] = useState("");
  const [search, find] = useState("");
  const [state, filter] = useState("all");
  const [offset, page] = useState(0);
  const query = useQuery({
    queryKey:["access-overview",search,state,offset], retry:false,
    queryFn:({signal}) => apiClient.request<Overview>("/access-overview?"+new URLSearchParams({
      search,state,offset:String(offset),limit:String(size)
    }),{signal})
  });
  const result = query.data;
  return <section className="page-stack access-overview">
    <header className="page-heading page-heading-with-actions">
      <div>
        <h2>Access overview</h2>
        <p>End user → Target account → Role → Folder → Grant{result && " under "+result.root}</p>
      </div>

    </header>
    <form className="summary-panel access-search" onSubmit={e => {
      e.preventDefault(); page(0); find(text.trim());
    }}>
      <label>Search access
        <input type="search" maxLength={255} value={text} placeholder="End user, account, folder or role"
          onChange={e => {edit(e.target.value); if (!e.target.value) {find("");page(0);}}}/>
      </label>
      <label>End users
        <select value={state} aria-label="End users" onChange={e => {filter(e.target.value); page(0);}}>
          <option value="all">All end users</option>
          <option value="active">Active</option>
          <option value="disabled">Disabled</option>
          <option value="unassigned">No target assigned</option>
        </select>
      </label>
      <button className="secondary-button">Search</button>
    </form>
    <div className="access-line">
      <p className="muted">Policy and recorded job results. Live SFTP connectivity and filesystem access are unverified.</p>
      <button className="primary-button" disabled={query.isFetching} onClick={() => void query.refetch()}>Refresh</button>
    </div>
    {query.isLoading && <p role="status">Loading access…</p>}
    {query.error && <p role="alert">Access overview unavailable. {query.error.message}</p>}
    {!query.error && result && <>
      <div className="access-line">
        <strong role="status">{result.total} {result.total === 1 ? "end user" : "end users"}</strong>
        <span className="muted">Updated {new Date(query.dataUpdatedAt).toLocaleTimeString()}</span>
      </div>
      {!result.people.length && <p>{search || state !== "all" ? "No matching end users." : "No end users on this page."}</p>}
      {result.people.map((person,index) => {
        const count = person.accounts.filter(a => a.access === "active").length;
        const waiting = person.accounts.some(a => a.access === "provisioning");
        const attention = person.accounts.some(a => a.access === "blocked" || ["failed","approval","rotation_required"].includes(a.credential.status) ||
          a.removals.some(r => r.status !== "succeeded"));
        return <details key={person.id} className="summary-panel access-person" open={index === 0}>
          <summary>
            <strong>{person.username}</strong>
            <span className="muted">{person.active ? "Active" : "Disabled"} · {person.accounts.length ? count+" of "+person.accounts.length+" assignments active" : "No target assigned"}</span>
            {waiting && <span className="status-pill">Provisioning</span>}
            {attention && <span className="status-pill error">Review needed</span>}
          </summary>
          <div className="access-line">
            <span>{methods[person.provisioning_policy ?? "generate"]}</span><span>{person.enrollment_policy === "automatic" ? "Automatic key enrollment" : "Manual key approval"}</span>
            <Link to={"/people#person-"+person.id}>Manage end user</Link>
          </div>
          {!person.accounts.length && <p>No SFTP accounts assigned.</p>}
          {person.accounts.map(a => <TargetAccess key={a.target_id ?? a.username} account={a}/>)}
        </details>;
      })}
      {(offset > 0 || result.total > size) && <div className="access-line">
        <button className="secondary-button" disabled={!offset} onClick={() => page(offset-size)}>Previous</button>
        <span>Page {offset/size+1} of {Math.ceil(result.total/size)}</span>
        <button className="secondary-button" disabled={offset+size >= result.total} onClick={() => page(offset+size)}>Next</button>
      </div>}
    </>}
  </section>;
}
