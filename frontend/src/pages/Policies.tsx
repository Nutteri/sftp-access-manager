import {Link} from "react-router-dom";
import {useQuery} from "@tanstack/react-query";
import {Message,Status} from "../components/Foundation";
import {visibleRoute} from "../components/Navigation";
import {usePrincipal} from "../principal/PrincipalContext";

type Policy={root:string; enrollment:string; version:number; certificate_days:number; key_days:number; review_hours:number};

export function Policies(){
  const {apiClient,administrativeRole}=usePrincipal();
  const query=useQuery({queryKey:["policies"],retry:false,
    queryFn:({signal})=>apiClient.request<Policy>("/policies",{signal})});
  const data=query.data;
  if(query.error)return <Message kind="error" title="Policies unavailable" retry={()=>void query.refetch()}>{query.error.message}</Message>;
  if(!data)return <Message kind="loading" title="Loading policies…"/>;
  const rules=[
    ["Key enrollment",data.enrollment==="automatic"?"Automatic":"Manual approval",
      "Default for new access requests. Individual end users can have a different policy. Pending reviews are preserved.","/people","End users"],
    ["Personal key revocation","Automatic","Revocation queues removal without approval. Confirm that removal and session termination succeeded.","/findings","Findings"],
    ["Independent review","Required","A different eligible administrator must review repairs and ownership transfers. Repairs require fresh verification.","/ownership","Ownership"],
    ["Data preservation","Enabled","Disable records before removal. Retiring a managed folder preserves its directory and customer files.","/folders","Folders"],
    ["Observation thresholds","Control center","Certificate expiry · "+data.certificate_days+" days. Personal key expiry · "+data.key_days+" days. Review overdue · "+data.review_hours+" hours.","/system-health","System health"]
  ];
  return <section className="page-stack">
    <header className="page-heading page-heading-with-actions"><div><h2>Policies</h2>
      <p>Read-only summary · {data.root} · Defaults revision {data.version}</p></div>
      <button className="primary-button" disabled={query.isFetching} onClick={()=>void query.refetch()}>Refresh</button>
    </header>
    {rules.map(([name,state,description,path,label])=><article className="summary-panel admin-rule" key={name}>
      <header><h3>{name}</h3><Status tone="info">{state}</Status></header>
      <p>{description}</p>
      {visibleRoute(path,administrativeRole)&&<Link to={path}>{label} →</Link>}
    </article>)}
  </section>;
}
