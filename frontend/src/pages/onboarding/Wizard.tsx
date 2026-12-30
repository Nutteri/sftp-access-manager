import {Progress} from "../jobs/Workflow";
import { Link } from "react-router-dom";
import { useState, type ReactElement } from "react";
import { usePrincipal } from "../../principal/PrincipalContext";
import { base, issues, type Options, type Intent, type Draft, type Plan } from "./request";
import { Folders, Person, Target } from "./Steps";
import { Submit } from "./Submit";
import { Review } from "./Review";

const steps = ["End user", "SFTP account", "Folders", "Review"];
type Props = { initial: Draft | null; options: Options; close: () => void };

export function Wizard({initial, options, close}: Props): ReactElement {
  const {apiClient} = usePrincipal();
  const [draft, saved] = useState(initial);
  const [step, go] = useState(0);
  const [plan, preview] = useState<Plan>();
  const [dirty, setDirty] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, report] = useState("");
  const [data, setData] = useState<Intent>(() => ({
    ...initial?.intent, access:initial?.intent.access.length ? initial.intent.access : [{permission:"read"}]
  }));
  function change(patch: Partial<Intent>): void {
    setDirty(true);
    setData({...data,...patch});
    report("");
    preview(undefined);
  }
  async function save(exit: boolean): Promise<void> {
    if (busy) return;
    const intent = {...data, access:data.access.filter(g => g.folder_id || g.new_path)};
    if (!exit && step === 0 && data.person_id && !options.people.some(p => p.id === data.person_id))
      return report("Choose an available end user.");
    if (!exit && step === 1 && data.target_id && !options.targets.some(t => t.id === data.target_id))
      return report("Choose an available SFTP account.");
    if (!exit && step === 2) {
      if(!data.justification?.trim())return report("Enter a reason for access before review.");
      const problem = issues(data,options);
      if (problem) return report(problem);
    }
    if (!exit && step === 1 && data.entitlement_expires_at && Date.parse(data.entitlement_expires_at) <= Date.now())
      return report("Choose a future account expiry.");
    setBusy(true);
    report("");
    try {
      let current = draft;
      if (!current || dirty) {
        current = await apiClient.request<Draft>(current ? base + "/" + current.id : base,
          {method:current ? "PUT" : "POST",body:{version:current?.version, intent}});
        saved(current);
        setDirty(false);
      }
      if (exit) return close();
      if (step === 2) {
        const result = await apiClient.request<Plan>(base + "/" + current.id + "/preview",
          {method:"POST",body:{version:current.version}});
        if (result.defaults_version !== options.version) return report("Root defaults changed. Reopen this draft to review the current settings.");
        preview(result);
      }
      go(step+1);
    } catch (e) { report(e instanceof Error ? e.message : "Could not save this step."); }
    finally { setBusy(false); }
  }
  if (draft?.status === "submitted") return <section className="summary-panel">
    <h3>Request submitted</h3>
    <p role="status">Check the provisioning job for approvals and progress. Failed or cancelled jobs keep portal access blocked.</p>
    <Link to={"/jobs/"+draft.provisioning_job_id}>View provisioning job</Link>
    <button type="button" className="secondary-button" onClick={close}>My requests</button>
  </section>;
  const props = {data, options, change};
  return <form className="summary-panel" onSubmit={e => {e.preventDefault(); if (!plan) void save(false);}}>
    <ol aria-label="Onboarding progress">
      {steps.map((name,i) => <li key={name} aria-current={i === step ? "step" : undefined}>{i+1} · {name}</li>)}
    </ol>
    <fieldset disabled={busy} className="step-body">
      <legend>{steps[step]}</legend>
      {step === 0 && <Person {...props}/>}
      {step === 1 && <Target {...props}/>}
      {step === 2 && <Folders {...props}/>}
      {plan&&<Progress current={plan.blockers.length?0:1} href={plan.blockers.length?undefined:"#submit-request"}/>}
      {plan && <Review plan={plan} intent={data}/>}
      {plan && draft && !plan.blockers.length && <Submit draft={draft} plan={plan} busy={busy} setBusy={setBusy} done={saved}/>}
      {error && <p role="alert">{error}</p>}
      <div className="form-actions">
        {step > 0 && <button className="secondary-button" type="button"
          onClick={() => {go(step-1); preview(undefined); report("");}}>Back</button>}
        {!plan && <button className="primary-button" type="submit">{busy ? "Saving…" : step === 2 ? "Review access" : "Continue"}</button>}
        {plan ? <button className="secondary-button" type="button" onClick={close}>Return to drafts</button> :
          <button type="button" className="secondary-button" onClick={() => void save(true)}>Save and exit</button>}
        {!plan && <button type="button" className="secondary-button" onClick={() => {
          if (window.confirm("Leave this step? Changes since the last save will be lost.")) close();
        }}>Leave without saving</button>}
      </div>
      {!plan && <p>Continue saves each step. Empty folder rows are omitted. * Required</p>}
    </fieldset>
  </form>;
}
