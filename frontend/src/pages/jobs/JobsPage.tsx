import {Link} from "react-router-dom";
import {ResourceTable} from "../../components/ResourceTable";
import {Status} from "../../components/Foundation";
import {formatDateTime} from "../admin/AdminPageFrame";
import {EmptyPanel,ErrorPanel,LoadingPanel,OperatorPageFrame} from "./JobShared";
import {phase,title,useWorkflows,waiting} from "./Workflow";

export function JobsPage(){
  const query=useWorkflows();
  const rows=query.data;
  return <OperatorPageFrame title="Jobs & workflows" description="Follow approvals, worker execution and verification.">
    {query.error?<ErrorPanel title="Jobs unavailable" error={query.error}/>:
      !rows?<LoadingPanel label="Loading jobs..."/>:
      !rows.length?<EmptyPanel title="No jobs" detail="No caller-visible jobs were returned by the backend."/>:
      <ResourceTable label="jobs" rows={rows} columns={[
        {label:"Workflow",value:r=>title(r)+" "+r.id,cell:r=><div><Link to={"/jobs/"+r.id}>{title(r)}</Link><small className="workflow-meta">{r.id.slice(0,8)}{r.mine?" · Your submission":""}</small></div>},
        {label:"Status",value:phase,cell:r=><Status tone={phase(r)==="Execution blocked"?"critical":waiting(r).length?"warning":"neutral"}>{phase(r)}</Status>},
        {label:"Approval",value:r=>r.actions.filter(a=>a.approved).length+" approved · "+waiting(r).length+" pending"},
        {label:"Execution",value:r=>r.actions.filter(a=>a.status==="applied").length+" of "+r.actions.length+" applied"},
        {label:"Created",value:r=>r.created_at,cell:r=>formatDateTime(r.created_at)}
      ]}/>}
  </OperatorPageFrame>;
}
