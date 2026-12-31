import {Message,Status,ReadFailure,denied} from "../components/Foundation";
import {checkName,desiredState,observedState,impact,procedure,resourcePath,supportsPlan} from "./monitoring";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState, type ReactElement } from "react";
import { Link, useParams, useSearchParams } from "react-router-dom";
import { usePrincipal } from "../principal/PrincipalContext";
import { RepairSteps, type Repair } from "./RepairSteps";
import { values } from "./ResourceHealth";

type Item = {
  id:string; resource_id:string; name:string; property:string; kind:string; rule:string; severity:string; state:string;
  owner:string; coverage:string; version:number; first_seen:string; last_seen:string; verified_at:string|null;
  expires_at:string|null; previous_id:string|null;
};
export type Queue = {active:number; affected:number; exceptions:number; total:number; items:Item[]};
type Comparison = {desired:string[]; collector:string; coverage:string;
  evidence:{observed:string[]|null; observed_at:string|null; previous_desired:string[]|null}|null};
type Detail = {item:Item; repair?:Repair|null; comparison:Comparison; current:Comparison|null; manage:boolean; mine:boolean;
  reason:string|null; history:{version:number; actor:string; action:string; at:string;
    details:{job_id?:string;outcome?:string;reason:string; comparison:Comparison; expires_at:string|null}}[]};

const date = (value:string|null)=>value ? new Date(value).toLocaleString() : "Never";
const human = (value:string)=>value.replaceAll("_"," ");

export function Findings(): ReactElement {
  const {id} = useParams();
  const [params] = useSearchParams();
  const resource = params.get("resource_id");
  return id ? <Incident key={id} id={id}/> : <List key={resource} resource={resource}/>;
}

const views:Record<string,string>={active:"Active",open:"Active without exceptions",drift:"Drift",coverage:"Coverage",reviews:"Review & verification",exceptions:"Accepted exceptions",resolved:"Resolved",all:"All"};

function List({resource}:{resource:string|null}): ReactElement {
  const {apiClient,rootPath} = usePrincipal();
  const [url,setUrl]=useSearchParams();
  const view=url.get("view")||"active";
  const severity=url.get("severity")||"";
  const search=url.get("search")||"";
  const offset=Math.max(0,Number.parseInt(url.get("offset")||"0",10)||0);
  const params=new URLSearchParams({view,search,offset:String(offset)});
  if(resource)params.set("resource_id",resource);
  if(severity)params.set("severity",severity);
  function update(key:string,value:string){
    const next=new URLSearchParams(url);
    next.delete("offset");
    if(value)next.set(key,value);else next.delete(key);
    setUrl(next,{replace:true,preventScrollReset:true});
  }
  const query = useQuery({queryKey:["findings",params.toString()], retry:false,refetchInterval:30000,
    queryFn:({signal})=>apiClient.request<Queue>("/findings?"+params,{signal})});
  const data = denied(query.error)?undefined:query.data;
  return <section className="page-stack">
    <header className="page-heading page-heading-with-actions">
      <div><h2>Findings</h2><p>Track differences, decisions and verification.</p></div>
      <Link className="primary-button" to="/resource-health">Resource health</Link>
    </header>
    {resource&&<div>Selected resource · <Link to="/findings">Clear selection</Link></div>}
    <div className="summary-panel finding-filters">
      <label>View<select value={view} onChange={e=>update("view",e.target.value)}>
        {Object.entries(views).map(([v,label])=><option key={v} value={v}>{label}</option>)}</select></label>
      <label>Severity<select value={severity} onChange={e=>update("severity",e.target.value)}>
        <option value="">All</option>{["critical","high","medium"].map(s=><option key={s}>{s}</option>)}</select></label>
      <label>Search<input type="search" value={search} placeholder="Resource, team or state" maxLength={255} onChange={e=>update("search",e.target.value)}/></label>
    </div>
    {query.error&&<ReadFailure title="Findings unavailable" error={query.error} root={rootPath}
      updated={query.dataUpdatedAt} retry={()=>void query.refetch()}/>}
    {!data && query.error ? null : !data ? <Message kind="loading" title="Loading findings…"/> : <>
      <div className="op-counts"><strong>{data.total} matching</strong><span>Root total · {data.active} active including {data.exceptions} accepted exceptions</span>
      <Link to={resource?"/findings?resource_id="+encodeURIComponent(resource):"/findings"}>Clear filters</Link></div>
      {!data.items.length ? <Message kind="empty" title="No matching findings">Check resource health for observation coverage.</Message> :
      <div className="m8-list"><div className="table-wrap"><table className="data-table">
        <thead><tr>{["Priority","Finding","Responsible team","State","First seen"].map(label=><th key={label} scope="col">{label}</th>)}</tr></thead>
        <tbody>{data.items.map(r=><tr key={r.id}>
          <td data-label="Priority"><Status tone={r.severity==="critical"?"critical":r.severity==="high"?"warning":"neutral"}>{r.severity}</Status></td>
          <td data-label="Finding"><div><Link to={"/findings/"+r.id+"?"+url}>{r.name} · {checkName(r.property)}</Link><div>{r.kind} · {r.rule} · {human(r.coverage)}</div></div></td>
          <td data-label="Team">{r.owner}</td><td data-label="State"><div>{human(r.state)}{r.state==="excepted" && <div>Until {date(r.expires_at)}</div>}</div></td>
          <td data-label="First seen">{date(r.first_seen)}</td></tr>)}</tbody>
      </table></div></div>}
      <div className="m8-tools">
        {offset>0 && <button onClick={()=>update("offset",String(Math.max(0,offset-30)))}>Previous</button>}
        {data.total>30&&<span>Page {Math.floor(offset/30)+1} of {Math.ceil(data.total/30)}</span>}
        {offset+30<data.total && <button onClick={()=>update("offset",String(offset+30))}>Next</button>}
      </div>
    </>}
  </section>;
}

function Incident({id}:{id:string}): ReactElement {
  const {apiClient,rootPath} = usePrincipal();
  const cache = useQueryClient();
  const [params]=useSearchParams();
  const {administrativeRole} = usePrincipal();
  const [reason,explain] = useState("");
  const [expiry,until] = useState("");
  const path = "/findings/"+encodeURIComponent(id);
  const query = useQuery<Detail>({queryKey:["finding",id],retry:false,refetchInterval:q=>q.state.data?.item.state==="executing"?5000:reason||expiry?false:30000,refetchOnWindowFocus:false,
    queryFn:({signal})=>apiClient.request<Detail>(path,{signal})});
  const save = useMutation({
    mutationFn:(action:string)=>apiClient.request(path,{method:"POST",body:{
      version:query.data?.item.version,action,reason,expires_at:action==="request_exception" && expiry ?
      new Date(expiry).toISOString():undefined}}),
    onSuccess:async()=>{explain(""); until(""); await query.refetch(); await cache.invalidateQueries({queryKey:["findings"]});}
  });
  const result = query.data;
  if(query.error)return <ReadFailure title="Finding unavailable" root={rootPath} error={query.error}
    updated={query.dataUpdatedAt} retry={()=>void query.refetch()}/>;
  if(!result)return <Message kind="loading" title="Loading finding…"/>;
  const {item:r,comparison:c,current} = result;
  const button = (action:string,label:string)=><button disabled={save.isPending || !reason.trim() ||
    (action==="request_exception" && !expiry)} onClick={()=>save.mutate(action)}>{label}</button>;
  const resource=resourcePath(r.kind,r.resource_id);
  const evidence=current??c;
  const fresh=r.coverage==="fresh";
  const active=r.state!=="resolved";
  const health="/resource-health?resource_id="+encodeURIComponent(r.resource_id);
  const needsProtection=r.property==="Directory identity"&&
    !["review required","replacement","write outcome uncertain"].includes(evidence.evidence?.observed?.[0]??"");
  const manual=r.rule==="coverage"||!supportsPlan(r.property)||!fresh||needsProtection;
  const inFlight=["awaiting_approval","executing","review_again","awaiting_verification"].includes(r.state);
  return <section className="page-stack incident">
    <div className="action-row"><Link to={"/findings?"+params}>← Findings</Link>
      {resource&&<Link to={resource}>Open {r.kind}</Link>}
      <Link to={health}>Resource health</Link>
      {["platform_admin","read_only_auditor"].includes(administrativeRole??"") && <Link to={"/audit?trace="+id}>Audit trail</Link>}
    </div>
    <header className="page-heading"><h2>{r.name} · {checkName(r.property)}</h2>
      <div className="op-counts"><Status tone={!active?"verified":r.severity==="critical"?"critical":"warning"}>{r.severity}</Status>
      <strong>{human(r.state)}</strong><span>Responsible team · {r.owner}</span></div></header>
    <section className="summary-panel">
      <h3>{active?"Access impact":"Verified resolution"}</h3>
      <p>{active?impact(r.property,r.rule):"A fresh check confirmed resolution. This record shows historical evidence."}</p>
      <div className="op-compare"><div><strong>{desiredState}</strong>{values(evidence.desired)}</div>
        <div><strong>{observedState}</strong>
          {!fresh&&<p><Status tone="warning">Unknown · {human(r.coverage)}</Status></p>}
          {fresh?values(evidence.evidence?.observed):evidence.evidence?.observed&&<details><summary>Last successful observation</summary>{values(evidence.evidence.observed)}</details>}
          <small>{date(evidence.evidence?.observed_at??null)}</small>
        </div></div>
      <div className="op-counts"><span>First seen {date(r.first_seen)}</span><span>Last detected {date(r.last_seen)}</span>
        <span>Last verified {date(r.verified_at)}</span></div>
      <details><summary>Evidence source</summary>{evidence.collector} · {r.property} · {human(r.coverage)}
        {evidence.evidence?.previous_desired&&<> · Earlier policy {values(evidence.evidence.previous_desired)}</>}
      </details>
      {r.previous_id && <Link to={"/findings/"+r.previous_id}>Previous occurrence</Link>}
    </section>
    {active&&manual&&<section className="summary-panel"><h3>Operator procedure</h3>
      <p>{procedure(r.property,r.coverage)}</p><Link to={health}>Inspect resource and check again →</Link></section>}
    {r.rule==="drift" && (!manual||inFlight||!active) && !["exception_requested","excepted"].includes(r.state) &&
      (r.state!=="resolved" || result.repair?.status==="succeeded") &&
      <RepairSteps key={r.version} id={id} state={r.state} version={r.version} manage={result.manage}
        repair={result.repair} fresh={fresh} reload={query.refetch}/>}
    {r.state!=="resolved" && <>
      <p>Only a fresh check can confirm resolution.</p>
      {result.reason && <p>Exception request · {result.reason} · Until {date(r.expires_at)}</p>}
      {result.manage && ["open","investigating","excepted","exception_requested"].includes(r.state) && <details className="summary-panel"
        open={r.state==="exception_requested" || r.state==="excepted" || r.rule==="coverage"}>
        <summary>Investigation and exceptions</summary><div className="page-stack">
        <label>Reason * <input required value={reason} maxLength={500} onChange={e=>explain(e.target.value)}/></label>
        {r.state==="open" && button("investigate","Start investigation")}
        {r.state==="investigating" && button("reopen","Return to open")}
        {r.state==="excepted" && button("reopen","Revoke exception")}
        {r.state==="exception_requested" && <>
          {result.mine ? <p>Awaiting an independent reviewer</p> :
            r.coverage==="fresh" && button("approve","Approve exception")}
          {button("reject",result.mine?"Withdraw request":"Reject exception")}
        </>}
        {r.rule==="drift" && r.coverage==="fresh" && ["open","investigating"].includes(r.state) &&
          <details><summary>Request a temporary exception</summary>
            <label>Local expiry within 30 days * <input type="datetime-local" value={expiry} onChange={e=>until(e.target.value)}/></label>
            {button("request_exception","Request exception")}</details>}
        {save.error && <p role="alert">{save.error.message} <button onClick={()=>{save.reset(); explain(""); until(""); void query.refetch();}}>Reload</button></p>}
      </div></details>}
    </>}
    <h3>Activity · {result.history.length}</h3>
    {result.history.map(e=><details key={e.version} className="summary-panel">
      <summary>{date(e.at)} · {human(e.action)} · {e.actor}</summary>
      <p>{e.details.reason} {e.details.expires_at && " · Until "+date(e.details.expires_at)}</p>
      {e.details.job_id && <p><Link to={"/jobs/"+e.details.job_id}>View job</Link> {human(e.details.outcome??"")}</p>}
      <p>Evidence · {human(e.details.comparison.coverage)}</p>
      {desiredState} {values(e.details.comparison.desired)} {observedState} {values(e.details.comparison.evidence?.observed)}
    </details>)}
  </section>;
}
