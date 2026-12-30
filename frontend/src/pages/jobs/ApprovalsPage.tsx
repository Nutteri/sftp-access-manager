import {Link} from "react-router-dom";
import {useQuery} from "@tanstack/react-query";
import {ResourceTable} from "../../components/ResourceTable";
import {usePrincipal} from "../../principal/PrincipalContext";
import type {Queue} from "../Findings";
import {ErrorPanel,LoadingPanel,OperatorPageFrame} from "./JobShared";
import {age,title,useWorkflows,waiting} from "./Workflow";

function Exceptions(){
  const {apiClient}=usePrincipal();
  const query=useQuery({queryKey:["findings","exception-queue"],retry:false,refetchInterval:30000,
    queryFn:async({signal})=>{
      const items:Queue["items"]=[];
      for(let offset=0;;offset+=100){
        const result=await apiClient.request<Queue>("/findings?view=reviews&limit=100"+(offset?"&offset="+offset:""),{signal});
        items.push(...result.items.filter(i=>i.state==="exception_requested"));
        if(offset+100>=result.total||!result.items.length)return items;
      }
    }});
  if(query.error)return <ErrorPanel title="Exception reviews unavailable" error={query.error}/>;
  if(!query.data?.length)return null;
  return <section className="summary-panel"><h3>Temporary exceptions</h3>
    {query.data.map(i=><p key={i.id}><Link to={"/findings/"+i.id}>{i.name} · {i.property}</Link> · {i.owner} · {i.severity}</p>)}
  </section>;
}

export function ApprovalsPage(){
  const {administrativeRole}=usePrincipal();
  const query=useWorkflows();
  const rows=(query.data??[]).flatMap(job=>{
    const actions=waiting(job);
    if(!actions.length)return [];
    const repair=!!job.finding_id;
    const restricted=repair&&administrativeRole==="approval_operator";
    const path=repair&&!restricted?"/findings/"+job.finding_id:"/jobs/"+job.id;
    const label=job.whole_request?"Access request":repair?"Repair":actions.length+" action"+(actions.length===1?"":"s");
    return [{id:job.id,job,path,label,actions,status:restricted?"Root administrator required":job.mine?"Your submission":"Needs review"}];
  }).sort((a,b)=>Number(a.status!=="Needs review")-Number(b.status!=="Needs review")||
    a.job.created_at.localeCompare(b.job.created_at));
  return <OperatorPageFrame title="Approvals" description="A different administrator must approve submitted work. The worker checks authority again before execution.">
    {administrativeRole==="platform_admin"&&<Exceptions/>}
    {query.error?<ErrorPanel title="Approval queue unavailable" error={query.error}/>:
      !query.data?<LoadingPanel label="Loading approval queue..."/>:
      !rows.length?<p>No job approvals waiting.</p>:
      <ResourceTable label="approvals" rows={rows} columns={[
        {label:"Change",value:r=>title(r.job)+" "+r.id,cell:r=><div><Link to={r.path}>{title(r.job)}</Link><small className="workflow-meta">{r.label} · {r.id.slice(0,8)}</small></div>},
        {label:"Status",value:r=>r.status},
        {label:"Scope",value:r=>[...new Set(r.actions.map(a=>a.scope).filter(Boolean))].join(", ")||"See change details"},
        {label:"Waiting",value:r=>r.job.created_at,cell:r=>age(r.job.created_at)},
        {label:"Actions",value:r=>r.actions.map(a=>a.kind).join(" "),cell:r=><details><summary>{r.actions.length} pending</summary>
          {r.actions.map(a=><div key={a.id}>{r.job.whole_request||r.job.finding_id?a.kind.replaceAll("_"," "):
            <Link to={r.path+"?action="+a.id}>{a.kind.replaceAll("_"," ")}</Link>}</div>)}</details>}
      ]}/>}
  </OperatorPageFrame>;
}
