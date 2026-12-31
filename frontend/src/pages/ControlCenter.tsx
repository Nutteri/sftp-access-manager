import {getFleetReadiness} from "../api/operations";
import {desiredState,observedState} from "./monitoring";
import {ResourceTable} from "../components/ResourceTable";
import {useSearchParams} from "react-router-dom";
import { Message, Status, ReadFailure, denied } from "../components/Foundation";
import {useMutation, useQuery, useQueryClient} from "@tanstack/react-query";
import {Link} from "react-router-dom";
import {usePrincipal} from "../principal/PrincipalContext";
import type {Queue} from "./Findings";

type Resource = {owner:string; count:number; first:string|null; severity:string|null};
type Work = {id:string; state:string; label:string; finding_id:string|null; mine:boolean; created_at:string};
type Center = Queue & {overview:{resources:Record<string,Resource>; incomplete:number; checked:number;
  critical:number; work:Work[]; operations:Operations}};

export function useCenter() {
  const {apiClient, administrativeRole} = usePrincipal();
  return useQuery({queryKey:["findings","center"], refetchInterval:30000, retry:false, staleTime:5000,
    enabled:administrativeRole !== "approval_operator",
    queryFn:({signal})=>apiClient.request<Center>("/findings?overview=true&limit=8",{signal})});
}

export function ReviewBadge({id}:{id:string}) {
  const center = useCenter();
  const resource = center.data?.overview?.resources[id];
  if (!center.isEnabled) return null;
  if (center.isError) return <small>Review unavailable</small>;
  if (!resource) return null;
  return <div className="resource-review">
    <small>{resource.owner}</small>
    {resource.first && <Link className={"review-tag "+resource.severity}
      to={resource.count===1 ? "/findings/"+resource.first : "/findings?resource_id="+encodeURIComponent(id)}>
      {resource.count} to review</Link>}
  </div>;
}

type Signal = {resource_id?:string|null; category:string; severity:string; title:string; owner:string; impact:string; desired:string; observed:string;
  since:string|null; review_since:string|null; deadline:string|null; finding:string|null; job:string|null; person:string|null; service:string|null};
type Operations = {evaluated_at:string; signals:Signal[]; coverage:Record<string,number>; oldest_observation:string|null;
  next_stale:string|null; certificates:{service:string; attempted_at:string; expires_at:string|null}[]};

const stamp=(time:string)=>new Date(time).toLocaleString();
function duration(ms:number) {
  const minutes=Math.floor(Math.abs(ms)/60000);
  return minutes<1?"<1 min":minutes<60?minutes+" min":minutes<1440?Math.floor(minutes/60)+" h":Math.floor(minutes/1440)+" d";
}
function timing(item:Signal,at:number) {
  const since=item.review_since||item.since;
  const age=since?duration(at-Date.parse(since))+" "+(item.review_since?"in review":"open"):"";
  if(!item.deadline)return age||"Check now";
  const delta=Date.parse(item.deadline)-at;
  return [age,duration(delta)+(delta>0?" left":item.review_since?" overdue":" past expiry")].filter(Boolean).join(" · ");
}
function subject(item:Signal) {
  return item.title.replace(" · Group · "," · Role availability · ").replace(" · Group ID · "," · Role identity · ");
}
function destination(item:Signal) {
  if(item.finding)return "/findings/"+item.finding;
  if(item.job)return "/jobs/"+item.job;
  if(item.person)return "/people/"+item.person;
  return "/resource-health";
}
function Action({item,row=false}:{item:Signal;row?:boolean}){
  const label=row?subject(item):item.finding?"Review finding":item.job?"Review job":item.person?"Review end user":
    item.service?"Inspect certificate":"Inspect health";
  if(item.title==="Administrator sign-in restricted")return <span>{row?item.title:"Contact the superuser"}</span>;
  if(item.service)return <a href={"#"+item.service.replaceAll(" ","-")}>{label} →</a>;
  return <Link to={destination(item)}>{label} →</Link>;
}
const categories=["All","Drift","Enforcement","Deadlines","Decisions","Coverage"];
function Attention({op}:{op:Operations}){
  const [params,setParams]=useSearchParams();
  const filter=categories.find(c=>c===params.get("category"))||"All";
  const rows=op.signals.filter(i=>filter==="All"||i.category===filter||
    (filter==="Decisions"&&i.review_since)||(filter==="Enforcement"&&i.job&&!i.review_since))
    .map((i,n)=>({...i,id:i.job||i.finding||i.service||i.title+n}));
  return <section className="panel-list attention">
    <header><h3>Needs attention · {op.signals.length}</h3><Link to="/findings">All findings →</Link></header>
    <div className="categories">{categories.map(c=><button type="button" className="secondary-button" key={c}
      aria-pressed={filter===c} onClick={()=>setParams({category:c},{replace:true,preventScrollReset:true})}>{c}</button>)}</div>
    {!rows.length?<p>No items in this view.</p>:<ResourceTable label="attention items" rows={rows} columns={[
      {label:"Priority",value:i=>i.severity,cell:i=><Status tone={i.severity==="critical"?"critical":i.severity==="high"?"warning":"neutral"}>{i.severity}</Status>},
      {label:"Issue",value:i=>subject(i)+" "+i.category+" "+i.impact,cell:i=><><Action item={i} row/><small>{i.impact}</small></>},
      {label:"Owner",value:i=>i.owner},
      {label:"Age / due",value:i=>i.deadline||i.since||"",cell:i=><>{timing(i,Date.parse(op.evaluated_at))}
        {i.deadline&&<small>Due {stamp(i.deadline)}</small>}</>},
    ]}/>}
  </section>;
}

function UserCounters() {
  const {apiClient}=usePrincipal();
  const readiness=useQuery({queryKey:["center-readiness"],queryFn:()=>getFleetReadiness(apiClient),
    retry:false,staleTime:15000,refetchInterval:60000});
  const summary=readiness.isError?undefined:readiness.data?.summary;
  const attention=summary && summary.warning+summary.failed+summary.unknown;
  const counters=[
    ["Healthy users","healthy",summary?.healthy],
    ["Warning users","warning",summary?.warning],
    ["Failed users","failed",summary?.failed],
    ["Needs attention","attention",attention],
  ] as const;
  return <section aria-label="Target account readiness">
    <div className="summary-card-grid center-readiness">
      {counters.map(([label,tone,count])=><div key={tone} className={"summary-card "+tone}
        title={tone==="attention"?"Warning, failed and unknown users":undefined}>
        <span>{label}</span><strong>{count??"—"}</strong>
      </div>)}
    </div>
    {readiness.isError&&<small>User readiness unavailable</small>}
  </section>;
}

export function ControlCenter() {
  const {apiClient, administrativeRole,rootPath} = usePrincipal();
  const cache = useQueryClient();
  const query = useCenter();
  const refresh = useMutation({mutationFn:()=>apiClient.request("/resource-health/refresh",{method:"POST"}),
    onSuccess:async()=>{await Promise.all(["findings","resource-health","finding","center-readiness"].map(key=>cache.invalidateQueries({queryKey:[key]})));}});
  const data = query.data;
  if(query.error||denied(refresh.error))return <ReadFailure title="Control center unavailable"
    error={query.error??refresh.error!} root={rootPath} updated={query.dataUpdatedAt}
    retry={()=>{void query.refetch().then(result=>{if(result.isSuccess)refresh.reset();});}}/>;
  if (!data?.overview) return <Message kind="loading" title="Loading control center…"/>;
  const {checked,incomplete,operations:op} = data.overview;
  if(!op)return <Message kind="error" title="Operational data unavailable" retry={()=>void query.refetch()}/>;
  const decisions=op.signals.filter(i=>i.review_since).length;
  const open=data.active-data.exceptions;
  const lead=op.signals[0];
  const limited=administrativeRole!=="platform_admin";
  const uncertain=!!(incomplete||!checked||refresh.error||data.exceptions);
  const title=!checked?"No managed checks yet":refresh.error||incomplete?"Verification incomplete":
    data.exceptions?"Accepted exceptions in effect":"All managed checks verified";
  return <section className="page-stack center">
    <header className="page-heading page-heading-with-actions">
      <div><h2>Control center</h2><p>{limited?"Limited view · ":""}Selected root · Updated {new Date(query.dataUpdatedAt).toLocaleTimeString()}</p></div>
      {administrativeRole!=="read_only_auditor" && <button className="primary-button" disabled={refresh.isPending} onClick={()=>refresh.mutate()}>
        {refresh.isPending?"Refreshing…":"Refresh"}</button>}
    </header>
    <UserCounters/>
    {refresh.error && <p role="alert">Collection failed. Showing previous evidence. {refresh.error.message}</p>}
    <section className={"signal focus-issue "+(lead?.severity==="critical"?"urgent":lead||uncertain?"warning":"")}>
      {lead?<><div>
        <span className="eyebrow">{lead.severity} · {lead.category}</span>
        <h3>{subject(lead)}</h3><p>{lead.impact}</p>
        <Action item={lead}/>
      </div>
      <div>
        <div className="op-compare"><div><small>{desiredState}</small><span>{lead.desired}</span></div><div><small>{observedState}</small><span>{lead.observed}</span></div></div>
        <p>Owner <strong>{lead.owner}</strong> · {timing(lead,Date.parse(op.evaluated_at))}</p>
        {lead.deadline&&<p>Due {stamp(lead.deadline)}</p>}
      </div></>:<><h3>{title}</h3><Link to="/resource-health">Inspect health →</Link></>}
    </section>
    <div className="op-counts">
      <Link to="/findings">{open} open finding{open===1?"":"s"}</Link>
      <span>{data.affected} affected resource{data.affected===1?"":"s"}</span>
      <span>{decisions} pending decision{decisions===1?"":"s"}</span>
      <span>{data.exceptions} accepted exception{data.exceptions===1?"":"s"}</span>
      {(!checked||incomplete>0)&&<Link to="/resource-health"><Status tone="warning">{checked?incomplete+" incomplete check"+(incomplete===1?"":"s"):"No managed checks yet"} →</Status></Link>}
    </div>
    {!!op.signals.length&&<Attention op={op}/>}
    <section className="panel-list observation">
      <header><h3>Monitoring coverage</h3><Link to="/resource-health">Resource health →</Link></header>
      <p>{op.coverage.fresh||0} of {checked} managed checks fresh
        {Object.entries(op.coverage).filter(([k])=>k!=="fresh").map(([k,v])=><span key={k}> · {v} {k.replaceAll("_"," ")}</span>)}
        <small>Only managed resources are monitored. Fresh observations can still reveal drift.</small>
        {op.oldest_observation&&<small>Oldest observation {stamp(op.oldest_observation)}</small>}
        {op.next_stale&&<small>Next evidence expires {stamp(op.next_stale)}</small>}
      </p>
      <div className="op-compare">{op.certificates.map(c=><article tabIndex={-1} key={c.service} id={c.service.replaceAll(" ","-")}>
        <strong>{c.service}</strong>
        <div>{c.expires_at?"Expires "+stamp(c.expires_at):"Expiry unavailable"}</div>
        <small>Last check {stamp(c.attempted_at)} · Platform administrators</small>
        <details><summary>Verification and renewal</summary>
          {c.service==="Database TLS"?"Observed at the configured database.":"Installed public certificate. Verify the HTTPS listener serves the same certificate after renewal."}
          Ask the platform administrator to renew it before expiry and verify the new date here after one minute.
          This check observes expiry only and does not establish trust.
        </details>
      </article>)}</div>
    </section>
  </section>;
}
