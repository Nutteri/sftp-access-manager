import {useQuery} from "@tanstack/react-query";
import {Link} from "react-router-dom";
import {usePrincipal} from "../../principal/PrincipalContext";
import type {Job,JobAction} from "../../api/types";

export type Action={id:string;kind:string;scope:string|null;status:string;approved:boolean;required:boolean;closed:boolean;attempts:number};
export type Workflow={id:string;kind:string;status:string;created_at:string;workflow:string;subject:string|null;
  dry_run:boolean;finding_id:string|null;request_id:string|null;mine:boolean;automatic_removal:boolean;whole_request:boolean;actions:Action[]};

export function useWorkflows(enabled=true){
  const {apiClient}=usePrincipal();
  return useQuery({queryKey:["jobs","workflow-index"],enabled,retry:false,refetchInterval:15000,
    queryFn:({signal})=>apiClient.request<Workflow[]>("/jobs?workflow=true",{signal})});
}

export function waiting(row:Workflow){
  if(row.dry_run||row.status!=="pending"||row.automatic_removal)return [];
  return row.actions.filter(a=>a.required&&!a.closed&&!a.approved&&["pending","withdrawn"].includes(a.status));
}

export function title(row:Workflow){
  const name=row.automatic_removal?"Personal key removal":row.workflow.replaceAll("_"," ");
  return name+(row.subject?" · "+row.subject:"");
}

export function age(created:string){
  const start=Date.parse(/[zZ]|[+-]\d\d:\d\d$/.test(created)?created:created+"Z");
  const hours=Math.max(0,Math.floor((Date.now()-start)/3600000));
  return hours>=24?(hours-24)+" h overdue":hours?hours+" h waiting":"Under 1 h";
}

export function phase(row:Workflow){
  if(row.dry_run)return "Preview only";
  if(["cancelled","retired","rejected"].includes(row.status))return row.status;
  if(row.status==="failed"||row.actions.some(a=>["failed","refused"].includes(a.status)))return "Execution blocked";
  if(waiting(row).length)return row.mine?"Awaiting another reviewer":"Awaiting approval";
  if(row.status==="succeeded")return row.actions.length?"Applied":"No host change";
  return row.automatic_removal?"Removal pending":row.status==="running"?"Applying":"Queued";
}

export function Progress({current,skip=false,stopped=false,href}:{current:number;skip?:boolean;stopped?:boolean;href?:string}){
  return <ol className="workflow-stages" aria-label="Workflow progress">
    {["Review","Submit","Approve","Apply","Verify"].map((label,i)=>{
      const bypass=skip&&i===2;
      const active=i===current&&!bypass;
      return <li key={label} aria-current={active&&!stopped?"step":undefined}
        className={bypass?"skipped":active&&stopped?"stopped":i<current?"done":""}>
        {active&&href&&!stopped?(href.startsWith("#")
          ?<a href={href} onClick={e=>{e.preventDefault();document.getElementById(href.slice(1))?.scrollIntoView({block:"start"});}}>{i+1} {label} →</a>
          :<Link to={href}>{i+1} {label} →</Link>):<>{bypass?"—":i<current?"✓":i+1} {label}</>}{bypass?" · skipped":active&&stopped?" · stopped":""}
      </li>;
    })}
  </ol>;
}

export function JobProgress({job,actions}:{job:Job;actions:JobAction[]}){
  const {administrativeRole}=usePrincipal();
  const canInspect=administrativeRole!=="approval_operator";
  const repair=job.payload.workflow==="finding_repair";
  const stopped=["cancelled","retired","rejected","failed"].includes(job.status);
  const applied=job.status==="succeeded";
  const requires=actions.some(a=>a.approval_required&&!["portal-removal-policy","portal-enrollment-policy"].includes(a.approved_by??""));
  const resource=job.payload.user_id||job.payload.folder_id||job.payload.role_id;
  const health=resource?"/resource-health?resource_id="+encodeURIComponent(String(resource)):"/resource-health";
  const finding="/findings/"+String(job.payload.finding_id);
  const decision=requires&&actions.some(a=>a.approval_required&&!a.approved&&["pending","withdrawn","cancelled"].includes(a.apply_status));
  const failed=job.status==="failed"||actions.some(a=>["failed","refused"].includes(a.apply_status));
  if(job.dry_run)return <p>Preview only. No changes will run.</p>;
  if(!actions.length)return <p>{applied?"No host actions required. Approval and execution skipped.":"No visible actions. Check job status before proceeding."}
    {canInspect&&applied&&<Link to={health}> Review health →</Link>}</p>;
  return <section className="summary-panel">
    <Progress current={applied?4:failed?3:decision||job.status==="rejected"?2:3}
      skip={!requires&& !stopped} stopped={stopped||failed}
      href={repair?(canInspect?finding:undefined):applied?(canInspect?health:undefined):
        decision?"#decision-area":"#job-actions"}/>
    {failed?<p role="alert">Inspect failed actions and any changes already applied. Review current evidence before retrying or retiring this plan.</p>:
      stopped?<p>This workflow is closed. Earlier changes may remain in effect.</p>:
      applied?<p>Execution finished. Check current evidence before relying on access.</p>:
      decision?<p>Review the requested changes and their impact before approving.</p>:
      <p>The worker applies eligible actions automatically. Progress refreshes while this job is open.</p>}
    <div className="op-counts">
      {canInspect&&repair&&<Link to={"/findings/"+String(job.payload.finding_id)}>Review repair and verification →</Link>}
      {canInspect&&!repair&&<Link to={health}>Check resource health →</Link>}
      {canInspect&&!!job.payload.person_id&&<Link to={"/people/"+String(job.payload.person_id)+"?section=Access"}>Review end-user access →</Link>}
      {!canInspect&&repair&&<p>Repair decisions require a root administrator.</p>}
    </div>
  </section>;
}
