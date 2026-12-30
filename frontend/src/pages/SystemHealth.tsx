import {useQuery} from "@tanstack/react-query";
import {Link} from "react-router-dom";
import {useHealthCheck} from "../api/hooks";
import {usePrincipal} from "../principal/PrincipalContext";
import {Status,Message} from "../components/Foundation";
import {useCenter} from "./ControlCenter";

type Activity={result:string;at:string;job:string|null};
type Runtime={root:string;worker:Activity|null;scheduler:Record<string,Activity|null>};
const stamp=(time:string|number)=>new Date(time).toLocaleString();

function ActivityRow({label,activity,path}:{label:string;activity:Activity|null;path:string}){
  const failed=activity?.result==="failed";
  return <tr><th scope="row">{label}</th>
    <td><Status tone={failed?"critical":activity?"info":"neutral"}>{activity?.result??"No record"}</Status></td>
    <td>{activity?stamp(activity.at):"No activity recorded"}</td>
    <td><Link to={path}>{activity?.job?"Open job":"View history"}</Link></td></tr>;
}

export function SystemHealth(){
  const {apiClient}=usePrincipal();
  const api=useHealthCheck();
  const center=useCenter();
  const runtime=useQuery({queryKey:["system-health"],retry:false,refetchInterval:60000,
    queryFn:({signal})=>apiClient.request<Runtime>("/system-health",{signal})});
  const data=runtime.isError?undefined:runtime.data;
  const op=center.isError?undefined:center.data?.overview?.operations;
  const busy=api.isFetching||runtime.isFetching||center.isFetching;
  const available=api.isSuccess&&api.data?.status==="ok";
  return <section className="page-stack">
    <header className="page-heading page-heading-with-actions"><div><h2>System health</h2>
      <p>Operational evidence {data&&"· "+data.root} · Local time</p></div>
      <button className="primary-button" disabled={busy} onClick={()=>void Promise.all([api.refetch(),runtime.refetch(),center.refetch()])}>Refresh</button>
    </header>
    <p>Worker and scheduler rows show the last recorded outcome. They cannot confirm that a service is running now. Expiry checks cover certificate dates only.</p>
    {runtime.isError&&<Message kind="error" title="Runtime history unavailable">{runtime.error.message}</Message>}
    {center.isError&&<Message kind="error" title="Monitoring evidence unavailable">{center.error.message}</Message>}
    <div className="table-wrap system-evidence"><table><thead><tr><th>Component</th><th>State</th><th>Evidence</th><th>Next step</th></tr></thead>
      <tbody>
        <tr><th scope="row">Management API</th><td><Status tone={api.isPending?"neutral":available?"verified":"critical"}>{api.isPending?"Checking":available?"Available":"Unavailable"}</Status></td>
          <td>{available?stamp(api.dataUpdatedAt):"Awaiting successful response"}</td><td><Link to="/readiness">Readiness checks</Link></td></tr>
        {data&&<><ActivityRow label="Worker · last execution" activity={data.worker} path={data.worker?.job?"/jobs/"+data.worker.job:"/jobs"}/>
          {Object.entries(data.scheduler).map(([phase,activity])=><ActivityRow key={phase} label={"Scheduler · "+phase}
            activity={activity} path={"/audit?action=scheduled_"+phase}/>)}</>}
        {op&&<>
          <tr><th scope="row">Resource observations</th><td><Status tone={center.data?.overview.incomplete?"warning":op.coverage.fresh?"verified":"neutral"}>
            {center.data?.overview.incomplete?"Incomplete":op.coverage.fresh?"Fresh":"No checks"}</Status></td>
            <td>{Object.entries(op.coverage).map(([name,n])=>n+" "+name).join(" · ")||"No observations"}
            {op.oldest_observation&&<small>Oldest · {stamp(op.oldest_observation)}</small>}</td><td><Link to="/resource-health">Resource health</Link></td></tr>
          {op.certificates.map(c=>{
            const signal=op.signals.find(i=>i.service===c.service);
            const expired=c.expires_at&&Date.parse(c.expires_at)<=Date.parse(op.evaluated_at);
            return <tr key={c.service}><th scope="row">{c.service}</th>
              <td><Status tone={expired?"critical":signal||!c.expires_at?"warning":"verified"}>{!c.expires_at?"Unknown":expired?"Expired":signal?"Expiring soon":"Outside warning window"}</Status></td>
              <td>{c.expires_at&&"Expires "+stamp(c.expires_at)}<small>Checked · {stamp(c.attempted_at)}</small></td>
              <td><Link to={"/control#"+c.service.replaceAll(" ","-")}>Control center</Link></td></tr>;
          })}
        </>}
      </tbody></table></div>
    {busy&&<p role="status">Updating evidence…</p>}
  </section>;
}
