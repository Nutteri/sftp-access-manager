import {checkName,desiredState,observedState} from "./monitoring";
import {useSearchParams} from "react-router-dom";

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState, type ReactElement } from "react";
import { Link } from "react-router-dom";
import {ReadFailure,denied as accessDenied} from "../components/Foundation";
import { usePrincipal } from "../principal/PrincipalContext";

type Evidence = {
  attempted_at:string; observed_at:string|null; observed:string[]|null;
  previous_desired:string[]|null; revision:string|null;
};
type Row = {
  kind:string; resource_id:string; name:string; property:string; owner:string;
  desired:string[]; collector:string; coverage:string; difference:boolean;
  policy_revision:string; valid_until:string|null; evidence:Evidence|null;
};
type Report = {root:string; active_findings:number; checks:Row[]; differences:number; incomplete:number; resources:number; evaluated_at:string};

export function values(items:string[]|null|undefined): ReactElement {
  if (!items) return <span className="muted">Unknown</span>;
  if (!items.length) return <>None</>;
  return <>{items.map((item,i)=><div key={i} style={{overflowWrap:"anywhere"}}>
    {item.startsWith("SHA256:") ? <details><summary>{item.slice(0,15)}…</summary>{item}</details> : item}
  </div>)}</>;
}

export function HealthPage():ReactElement {
  const [params]=useSearchParams();
  const id=params.get("resource_id");
  return <>{id&&<Link to="/resource-health">Show all resources</Link>}<ResourceHealth key={id} resourceId={id||undefined}/></>;
}

export function ResourceHealth({resourceId}:{resourceId?:string} = {}): ReactElement {
  const cache = useQueryClient();
  const {apiClient,administrativeRole,rootPath} = usePrincipal();
  const [filter,setFilter] = useState("");
  const [attention,onlyAttention] = useState(false);
  const query = useQuery({queryKey:["resource-health"],retry:false,refetchInterval:30000,
    queryFn:({signal})=>apiClient.request<Report>("/resource-health",{signal})});
  const refresh = useMutation({
    mutationFn:()=>apiClient.request<Report>("/resource-health/refresh",{method:"POST"}),
    onSuccess:async()=>{await query.refetch(); await cache.invalidateQueries({queryKey:["findings"]});}
  });
  const denied = [query.error,refresh.error].some(accessDenied);
  const report = denied ? undefined : query.data;
  const rows = report?.checks.filter(row=>
    (!resourceId || row.resource_id===resourceId) && (!attention || row.difference || row.coverage!=="fresh") &&
    [row.name,row.kind,row.owner,row.property].join(" ").toLowerCase().includes(filter.toLowerCase()));
  const failed = query.isError || refresh.isError;
  return <section className="page-stack">
    <header className="page-heading page-heading-with-actions">
      <div><h2>Resource health</h2><p>Managed checks{report && " under "+report.root}. Folder checks cover the directory itself.</p></div>
      {administrativeRole!=="read_only_auditor" && <button className="primary-button" disabled={!report || refresh.isPending} onClick={()=>refresh.mutate()}>
        {refresh.isPending?"Refreshing…":"Refresh"}</button>}
    </header>
    {failed && <ReadFailure title="Health unavailable" root={rootPath} updated={query.dataUpdatedAt}
      error={(accessDenied(query.error)?query.error:refresh.error??query.error)!}
      retry={()=>{void query.refetch().then(result=>{if(result.isSuccess)refresh.reset();});}}/>}
    {query.isLoading && <p role="status">Loading observations…</p>}
    {report && <>
      {!resourceId && <div className="summary-panel">
        <strong>{failed && "Previous evaluation · "}{report.differences} {report.differences===1?"difference":"differences"} · {report.incomplete} incomplete checks · {report.resources} {report.resources===1?"resource":"resources"}</strong>
        {report.active_findings>0 && <p><Link to="/findings">Review active findings ({report.active_findings})</Link></p>}
        <p>Evaluated {new Date(report.evaluated_at).toLocaleString()}. Incomplete checks retain the last successful observation. {administrativeRole!=="read_only_auditor"&&"Use Refresh to collect new evidence."}</p>
        <label>Find resource, team or check <input type="search" value={filter} onChange={e=>setFilter(e.target.value)}/></label>{" "}
        <label><input type="checkbox" checked={attention} onChange={e=>onlyAttention(e.target.checked)}/> Needs attention only</label>
      </div>}
      {!rows?.length ? <p>{resourceId?"No managed checks for this resource.":report.resources?"No matching checks.":"No managed checks in this root."}</p> :
      <div className="table-wrap responsive-evidence health-checks" tabIndex={0} aria-label="Resource health checks">
        <table className="data-table">
        <thead><tr>
            <th scope="col">Resource / owner</th><th scope="col">Check</th><th scope="col">{desiredState}</th>
            <th scope="col">{observedState}</th><th scope="col">Health</th>
          </tr></thead>
        <tbody>{rows.map(r=><tr key={r.kind+r.resource_id+r.property}>
          <td data-label="Resource / owner"><strong>{r.name}</strong><div>{r.kind} · {r.owner}</div></td>
          <td data-label="Check">{checkName(r.property)}<details><summary>Evidence</summary>
            <div>Source · {r.collector} · {r.property}</div>
            {r.evidence && <div>Attempt · {new Date(r.evidence.attempted_at).toLocaleString()}</div>}
            {r.valid_until && <div>Valid until · {new Date(r.valid_until).toLocaleString()}</div>}
            {r.evidence?.revision && r.evidence.revision!==r.policy_revision && <>Earlier policy {values(r.evidence.previous_desired)}</>}
          </details></td>
          <td data-label="Desired state">{values(r.desired)}</td><td data-label="Observed state">{(failed||r.coverage!=="fresh")&&r.evidence?.observed&&<strong>Last known only</strong>}{values(r.evidence?.observed)}
            {r.evidence?.observed_at && <small>{new Date(r.evidence.observed_at).toLocaleString()}</small>}</td>
          <td data-label="Health">{r.difference && <span className="status-pill error">{!failed && r.coverage==="fresh"?"Different":"Last differed"}</span>}
            {r.coverage!=="fresh" ? <div>{r.coverage.replace("_"," ")}</div> :
              !r.difference && <span>{failed ? "Unverified" : "Matches"}</span>}
            {!!report.active_findings&&(r.difference||r.coverage!=="fresh")&&<div><Link to={"/findings?resource_id="+encodeURIComponent(r.resource_id)+"&search="+encodeURIComponent(r.property)}>Review findings →</Link></div>}</td>
        </tr>)}</tbody>
      </table></div>}
    </>}
  </section>;
}
