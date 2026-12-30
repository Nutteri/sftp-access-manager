import {phase,useWorkflows} from "../jobs/Workflow";
import {Confirmation} from "../../components/Foundation";
import { Link } from "react-router-dom";
import { useQuery } from "@tanstack/react-query";
import { useState, type ReactElement } from "react";
import { usePrincipal } from "../../principal/PrincipalContext";
import { base, type Draft, type Options } from "./request";
import { Wizard } from "./Wizard";
import "./onboarding.css";

export function RequestsPage(): ReactElement {
  const {apiClient} = usePrincipal();
  const [cancelling,confirm]=useState<Draft>();
  const [offset, page] = useState(0);
  const [active, open] = useState<Draft | null>();
  const [busy, setBusy] = useState(false);
  const [error, report] = useState("");
  const options = useQuery({queryKey:["onboarding-options"], queryFn:() => apiClient.request<Options>(base+"/options"),
    enabled:active === undefined, refetchOnWindowFocus:false});
  const list = useQuery({queryKey:["onboarding-list",offset],
    queryFn:() => apiClient.request<Draft[]>(base+"?limit=20&offset="+offset),enabled:active === undefined});
  const workflows=useWorkflows(active===undefined&&!!list.data?.some(d=>d.provisioning_job_id));
  async function cancel(item: Draft): Promise<void> {
    if(busy)return;
    setBusy(true);
    try {
      await apiClient.request(base+"/"+item.id+"/cancel",{method:"POST",body:{version:item.version}});
      await list.refetch();
      report("");
    } catch (e) {report(String(e));}
    finally {setBusy(false);confirm(undefined);}
  }
  const opts = options.data;
  if (options.error || list.error) return <p role="alert">{String(options.error || list.error)}</p>;
  if (!opts || !list.data) return <p role="status">Loading access requests…</p>;
  const disabled = busy || options.isFetching || list.isFetching;
  return <section className="page-stack onboarding">
    <header className="page-heading">
      <p className="eyebrow">SFTP root · {opts.root}</p>
      <h2>{active === undefined ? "Access requests" : active ? "Edit access request" : "New access request"}</h2>
    </header>
    {active !== undefined ? <Wizard options={opts} initial={active} close={() => {
      open(undefined); page(0); report("");
    }}/> : <>
      <div className="summary-panel">
        <p>Plan access for one end user. Drafts are private to you and this root. Changes begin only when you submit.</p>
        <button type="button" className="primary-button" disabled={disabled} onClick={() => open(null)}>New access request</button>
        <details><summary>Root defaults</summary>
          <p>New folders under {opts.defaults.parent} · Enrollment {opts.defaults.enrollment_policy}</p>
        </details>
      </div>
      <div className="op-counts"><h3>My requests</h3><Link to="/jobs">Jobs &amp; workflows →</Link></div>
      {cancelling&&<Confirmation title="Cancel saved request?" cancel={()=>{if(!busy)confirm(undefined);}} busy={busy}>
        <p>This closes draft {cancelling.id.slice(0,8)} permanently. Existing access stays unchanged.</p>
        <button type="button" className="danger-button" disabled={busy} onClick={()=>void cancel(cancelling)}>Confirm cancellation</button>
      </Confirmation>}
      {error && <p role="alert">{error}</p>}
      {!list.data.length && <p>No requests on this page.</p>}
      {list.data.map(item => {
        const name = item.intent.new_person || opts.people.find(p => p.id === item.intent.person_id)?.username ||
          (item.intent.person_id ? "Unavailable end user" : "Untitled");
        const job=workflows.data?.find(j=>j.id===item.provisioning_job_id);
        return <article className="summary-panel" key={item.id}>
          <strong>{name} · {item.status === "draft" ? "Draft" : item.status === "submitted" ? "Submitted" : "Cancelled"}</strong>
          <p>Folders · {item.intent.access.length} · Revision {item.version} · {item.id.slice(0,8)}</p>
          <details><summary>Requested access</summary>
            <p>Target · {item.intent.new_target||opts.targets.find(t=>t.id===item.intent.target_id)?.username||"Unavailable"}</p>
            {item.intent.access.map((g,i)=><p key={i}>{g.new_path||opts.folders.find(f=>f.id===g.folder_id)?.path||"Unavailable folder"}
              {" · "}{g.permission==="write"?"Read and write":"Read only"}{g.expires_at&&" · Until "+new Date(g.expires_at).toLocaleString()}</p>)}
            {item.intent.justification&&<p>Reason · {item.intent.justification}</p>}
          </details>
          {item.provisioning_job_id&&<p>Execution status · {workflows.error?"Unavailable":job?phase(job):workflows.isLoading?"Loading…":"Job unavailable"}</p>}
          {item.provisioning_job_id && <Link to={"/jobs/"+item.provisioning_job_id}>View provisioning job</Link>}
          {item.status === "draft" && <div className="form-actions">
            <button type="button" className="secondary-button" disabled={disabled} onClick={() => open(item)}>Resume</button>
            <button type="button" className="secondary-button" disabled={disabled} onClick={() => confirm(item)}>Cancel request</button>
          </div>}
        </article>;
      })}
      <div className="form-actions">
        {offset > 0 && <button className="secondary-button" onClick={() => page(offset-20)}>Previous</button>}
        {list.data.length === 20 && <button className="secondary-button" onClick={() => page(offset+20)}>Next</button>}
      </div>
    </>}
  </section>;
}
