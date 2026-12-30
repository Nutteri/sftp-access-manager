import { useMutation, useQueryClient } from "@tanstack/react-query";
import { Steps } from "../components/Foundation";
import { useState, type ReactElement } from "react";
import { Link } from "react-router-dom";
import { usePrincipal } from "../principal/PrincipalContext";

type Plan = {steps:string[]; impact:string; digest:string};
export type Repair = Plan & {job_id:string; status:string; requester:string; reviewer:string|null; reason:string; mine:boolean};
type Props = {id:string; state:string; version:number; manage:boolean; fresh?:boolean; repair?:Repair|null; reload:()=>Promise<unknown>};

export function RepairSteps({id,state,version,manage,fresh=true,repair,reload}:Props):ReactElement {
  const {apiClient,administrativeRole} = usePrincipal();
  const readOnly=administrativeRole==="read_only_auditor";
  const cache = useQueryClient();
  const [preview,review] = useState<Plan>();
  const [reason,explain] = useState("");
  const path = "/findings/"+encodeURIComponent(id)+"/";
  const pending = state==="awaiting_approval";
  const running = state==="executing";
  const verify = state==="awaiting_verification";
  const done = state==="resolved";
  const failed = state==="review_again" || repair?.status==="failed";
  const index = done ? 5 : verify ? 4 : running || failed ? 3 : pending ? 2 : preview ? 1 : 0;
  const plan = index>=2 ? repair : preview;
  const change = useMutation({
    mutationFn:async(action:string)=>{
      if (action==="preview") {
        review(await apiClient.request<Plan>(path+"preview",{method:"POST",body:{version}}));
        return;
      }
      if (action!=="refresh") {
        const decision = !["reconcile","verify"].includes(action);
        const body = action==="verify" ? {version} : {version,reason,digest:plan?.digest,
          ...(decision ? {job_id:repair?.job_id,decision:action} : {})};
        await apiClient.request(path+(decision?"review":action),{method:"POST",body});
      }
      review(undefined);
      explain("");
      await reload();
      await cache.invalidateQueries({queryKey:["findings"]});
      await cache.invalidateQueries({queryKey:["resource-health"]});
    }
  });
  const steps = ["Review","Submit","Approve","Apply","Verify"];
  const commands = ["preview","reconcile","approve","refresh","verify"];
  const canAct = [true,manage && !!reason.trim(), fresh && manage && !!repair && !repair.mine && !!reason.trim(),false,true];
  const secondary = (action:string,label:string)=><button className="secondary-button"
    disabled={change.isPending || !reason.trim()} onClick={()=>change.mutate(action)}>{label}</button>;
  return <section className="summary-panel page-stack" aria-label="Reconciliation">
    <h3>Reconciliation</h3>
    <Steps labels={steps} current={index} enabled={!readOnly && !change.isPending && canAct[index]}
      onStep={i=>change.mutate(commands[i])}/>
    {repair && <div><Link to={"/jobs/"+repair.job_id}>Job {repair.job_id.slice(0,8)}</Link> · {repair.status}
      {repair.reviewer && " · Approved by "+repair.reviewer}</div>}
    {plan && <div>
      <ol>{plan.steps.map((text,i)=><li key={i}>{text}</li>)}</ol>
      <p>{plan.impact}</p>
      {repair && index>=2 && <p>Requested by {repair.requester} · {repair.reason}</p>}
    </div>}
    {repair?.status==="succeeded" && index===0 && <p role="alert">Still different after execution. Review the current evidence before retrying.</p>}
    {preview && <p>Submit sends this plan for independent approval. Customer data is preserved.</p>}
    {pending && <p>{!fresh?"Refresh resource health before approval.":repair?.mine?"Waiting for a different root administrator.":"Approval allows the worker to execute automatically."}</p>}
    {running && <p>The worker executes approved actions automatically. Progress refreshes automatically.</p>}
    {verify && <p>Execution succeeded. Verify collects new evidence before closing this finding.</p>}
    {failed && <p>Review the job outcome and retire outstanding work before requesting another repair.</p>}
    {manage && !done && !verify && (preview || pending || running || failed) && <>
      <label>Repair reason * <input required maxLength={500} value={reason} onChange={e=>explain(e.target.value)}/></label>
      <div>{pending && secondary(repair?.mine?"cancel":"reject",repair?.mine?"Cancel request":"Reject repair")}
      {running && secondary("cancel","Cancel untouched job")}
      {failed && secondary("retire","Retire failed plan")}</div>
    </>}
    {preview && !manage && <p>Ask the responsible team to submit this plan.</p>}
    {change.error && <p role="alert">{change.error.message} <button onClick={()=>change.mutate("refresh")}>Reload</button></p>}
  </section>;
}
