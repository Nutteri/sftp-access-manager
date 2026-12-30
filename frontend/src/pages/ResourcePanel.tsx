import {lazy,Suspense,useState,type ReactNode} from "react";
import {useQuery} from "@tanstack/react-query";
import {Link,useSearchParams} from "react-router-dom";
import {listJobs,listUsers} from "../api/operations";
import type {Job} from "../api/types";
import {usePrincipal} from "../principal/PrincipalContext";
import {ReviewBadge,useCenter} from "./ControlCenter";
import {TargetAccess} from "./access/TargetAccess";
import type {Overview} from "./access/overview";
import "./access/overview.css";

const ResourceHealth = lazy(()=>import("./ResourceHealth").then(m=>({default:m.ResourceHealth})));
type Subject="person"|"target"|"folder"|"role"|"grant";
type Scope={id:string;kind:Subject};

function Paths({id,kind}:Scope){
  const {apiClient}=usePrincipal();
  const [offset,page]=useState(0);
  const query=useQuery({queryKey:["access-overview",kind,id,offset],retry:false,refetchInterval:30000,
    queryFn:({signal})=>apiClient.request<Overview>("/access-overview?"+new URLSearchParams({
      subject:kind,resource_id:id,offset:String(offset),limit:"20"
    }),{signal})});
  const members=useQuery({queryKey:["desired-state","users"],enabled:kind==="role",retry:false,
    queryFn:()=>listUsers(apiClient)});
  const accounts=members.data?.filter(u=>u.roles?.some(role=>role.id===id));
  const result=query.data;
  return <section className="page-stack access-overview">
    {kind==="role"&&<article className="summary-panel"><h3>Assigned target accounts</h3>
      {members.error?"Membership unavailable":!accounts?"Loading…":accounts.length?
        <div className="op-counts">{accounts.map(u=><Link key={u.id} to={"/users/"+u.id}>{u.username}</Link>)}</div>:"No assigned accounts."}</article>}
    <h3>End-user access paths</h3>
    {kind==="grant"&&<p>For current members of this role, the folder shows all remaining active grants, including access through other roles.</p>}
    <p>Desired State · Includes linked accounts and overlapping grants. Use Health to check observations.</p>
    {query.error?<p role="alert">Access paths unavailable. <button onClick={()=>void query.refetch()}>Retry</button></p>:
      !result?<p>Loading access…</p>:<>
        {!result.people.length&&<p>No linked end users on this page.</p>}
        {result.people.map(person=><article className="summary-panel" key={person.id}>
          <h3><Link to={"/people/"+person.id}>{person.username}</Link>{!person.active&&" · Disabled"}</h3>
          {!person.accounts.length&&<p>No target assigned.</p>}
          {person.accounts.map(a=><TargetAccess key={a.target_id??a.username} account={a}/>)}
        </article>)}
        {(offset>0||result.total>20)&&<div className="m8-tools">
          <button disabled={!offset} onClick={()=>page(offset-20)}>Previous</button>
          {offset/20+1} of {Math.ceil(result.total/20)}
          <button disabled={offset+20>=result.total} onClick={()=>page(offset+20)}>Next</button></div>}
      </>}
  </section>;
}

const references:Record<Subject,string[]>={person:["principal_id","end_user_id"],target:["user_id","target_id"],
  folder:["folder_id"],role:["role_id"],grant:["grant_id","permission_grant_id"]};
export function related(job:Job,kind:Subject,id:string):boolean{
  return !job.dry_run&&["pending","running","failed"].includes(job.status)&&
    references[kind].some(k=>job.payload?.[k]===id);
}

function Pending({id,kind}:Scope){
  const {apiClient}=usePrincipal();
  const center=useCenter();
  const jobs=useQuery({queryKey:["resource-work"],queryFn:()=>listJobs(apiClient),retry:false,refetchInterval:30000});
  if(jobs.error||center.error)return <p role="alert">Pending work unavailable.</p>;
  if(!jobs.data||!center.data)return <p>Loading work…</p>;
  const linked=new Set(center.data.overview.operations.signals.filter(i=>i.resource_id===id&&i.job).map(i=>i.job));
  const rows=jobs.data.filter(j=>related(j,kind,id)||linked.has(j.id));
  return <article className="summary-panel"><h3>Directly linked jobs</h3>
    {!rows.length&&<p>No pending or failed jobs with a direct reference.</p>}
    {rows.map(j=><p key={j.id}><Link to={"/jobs/"+j.id}>{j.kind.replaceAll("_"," ")}</Link> · {j.status} · {new Date(j.created_at).toLocaleString()}</p>)}
    <p>{kind!=="grant"&&<><Link to={"/findings?resource_id="+id}>Related findings</Link> · </>}<Link to="/jobs">Jobs &amp; workflows</Link> for shared work.</p>
  </article>;
}

export function ResourcePanel({id,kind,children,healthIds}:{id:string;kind:Subject;children:ReactNode;healthIds?:string[]}) {
  const {administrativeRole}=usePrincipal();
  const [params,set]=useSearchParams();
  if(!id||administrativeRole==="approval_operator")return <>{children}</>;
  const history=["platform_admin","read_only_auditor"].includes(administrativeRole??"");
  const tabs=["Overview","Access","Health","Pending work"];
  const tab=tabs.find(t=>t===params.get("section"))??"Overview";
  return <>
    <nav className="resource-sections" aria-label="Resource sections">
      {!healthIds&&<ReviewBadge id={id}/>}
      {tabs.map(t=><button type="button" className="secondary-button" key={t} aria-pressed={tab===t}
        onClick={()=>{const next=new URLSearchParams(params);next.set("section",t);set(next,{preventScrollReset:true});}}>{t}</button>)}
      {history&&<Link to={"/audit?trace="+encodeURIComponent(id)}>History →</Link>}
    </nav>
    <div hidden={tab!=="Overview"}><div className="page-stack">{children}</div></div>
    {tab==="Health"&&<Suspense fallback={<p>Loading comparison…</p>}>
      {healthIds&&<p>Role and folder observations cover all grants on these resources. They do not prove individual access.</p>}
      {(healthIds??[id]).map(key=><ResourceHealth key={key} resourceId={key}/>)}
    </Suspense>}
    {tab==="Access"&&<Paths key={id} id={id} kind={kind}/>}
    {tab==="Pending work"&&<Pending id={id} kind={kind}/>}
  </>;
}
