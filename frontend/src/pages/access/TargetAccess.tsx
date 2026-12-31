import { Fingerprint } from "../../components/Fingerprint";
import type { ReactElement } from "react";
import { Link } from "react-router-dom";
import { accessLabels, jobState, keyLabels, type Account, type Folder, type Progress } from "./overview";

const date = (value:string):string => new Date(value).toLocaleString();
const rights = (permission:string):string => permission === "write" ? "Read and write" : "Read only";

function Work({name, job}: {name:string; job:Progress}): ReactElement {
  return <div className="access-work">
    <Link to={"/jobs/"+job.id}>{name}</Link>
    <span>{jobState(job)}{job.total > 0 && " · "+job.applied+" of "+job.total+" applied"}</span>
  </div>;
}

function Path({folder}: {folder:Folder}): ReactElement {
  return <div className="access-path">
    <Link to={"/folders/"+folder.id}>{folder.path}</Link>
    <span>{rights(folder.permission)}</span>
    <details>
      <summary>{folder.sources.length === 1 ? folder.sources[0].role : folder.sources.length+" roles"}</summary>
      {folder.sources.length>1&&<p>These roles overlap. Removing one grant may leave access through another role.</p>}
      {folder.sources.map(source => <p key={source.role_id+source.permission}>
        <Link to={"/roles/"+source.role_id}>{source.role}</Link> · {rights(source.permission)}
        {source.grant_id&&<> · <Link to={"/grants?grant="+source.grant_id}>View grant</Link></>}
        {source.expires_at ? " until "+date(source.expires_at) : " · No grant expiry"}
      </p>)}
    </details>
  </div>;
}

export function TargetAccess({account}: {account:Account}): ReactElement {
  const {credential:key, provisioning:job} = account;
  const active = account.access === "active";
  const unfinished = account.removals.filter(r => r.status !== "succeeded");
  return <section className="account-access" aria-label={"SFTP account "+account.username}>
    <div className="access-line">
      <strong>{account.target_id ? <Link to={"/users/"+account.target_id}>{account.username}</Link> : account.username}</strong>
      <span className={"status-pill "+(active ? "ok" : account.access === "provisioning" ? "" : "error")}>
        {accessLabels[account.access] ?? account.access}
      </span>
      {account.other_assignments > 0 && <span className="shared-account">Assignment conflict · {account.other_assignments} other {account.other_assignments === 1 ? "assignment" : "assignments"}</span>}
    </div>
    {account.target_id&&<Link to={"/users/"+account.target_id+"?section=Health"}>Observed State →</Link>}
    {account.target_status !== "active" && <p>Target account · {account.target_status}</p>}
    {account.target_expires_on && <p>Target expires on {account.target_expires_on}</p>}
    {account.expires_at && <p>Entitlement expires {date(account.expires_at)}</p>}
    {job && <Work name="Provisioning job" job={job}/>}
    {unfinished.length > 0 && <p className="removal-alert">Key removal is unconfirmed. Previously issued keys may still work.</p>}
    {unfinished.map(removal => <Work key={removal.id} name="Key removal job" job={removal}/>)}
    <details className="access-key">
      <summary>Portal key · {key.status === "revoked" && unfinished.length ? "Removal unconfirmed" : keyLabels[key.status] ?? key.status}</summary>
      {key.origin && <p>Source · {key.origin==="imported" ? "Imported public key" : "Portal generated"}</p>}
      {key.fingerprint && <Fingerprint value={key.fingerprint}/>}
      {key.issued_at && <p>Issued {date(key.issued_at)}</p>}
      {key.downloaded_at && <p>Downloaded {date(key.downloaded_at)}</p>}
      {key.expires_at && <p>Key expiry · {date(key.expires_at)}</p>}
      {key.installation && <Work name="Key installation job" job={key.installation}/>}
      {account.removals.filter(r => r.status === "succeeded").map(r => <Work key={r.id} name="Key removal job" job={r}/>)}
      {!key.fingerprint && <p>No personal key is recorded for this assignment.</p>}
    </details>
    {key.installation && ["approval","pending","failed"].includes(key.status) &&
      <Link to={"/jobs/"+key.installation.id}>Review key installation</Link>}
    {account.folders.length ? <div>
      <h4>{active ? "Desired State · Folder access" : "Configured folders · Access inactive"}</h4>
      {account.folders.map(folder => <Path key={folder.id} folder={folder}/>)}
    </div> : <p className="muted">No active folder grants in this view.</p>}
  </section>;
}
