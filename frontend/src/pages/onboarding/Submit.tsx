import { useState, type ReactElement } from "react";
import { usePrincipal } from "../../principal/PrincipalContext";
import { base, type Draft, type Plan } from "./request";

type Props = { draft: Draft; plan: Plan; busy: boolean; setBusy: (busy: boolean) => void; done: (item: Draft) => void };

export function Submit({draft, plan, busy, setBusy, done}: Props): ReactElement {
  const {apiClient} = usePrincipal();
  const [error, report] = useState("");
  async function submit(form: HTMLFormElement | null): Promise<void> {
    if (!form || busy || !form.reportValidity()) return;
    const values = new FormData(form);
    if (values.get("password") !== values.get("confirmation")) {
      report("Temporary passwords do not match.");
      return;
    }
    setBusy(true);
    report("");
    try {
      const result = await apiClient.request<Draft>(base + "/" + draft.id + "/submit", {
        method:"POST", body:{version:draft.version, digest:plan.digest,
          password:plan.create_person ? values.get("password") : undefined}
      });
      done(result);
    } catch (e) {
      report(e instanceof Error ? e.message : "Check My requests before retrying.");
    } finally {setBusy(false);}
  }
  return <section className="grant-row" id="submit-request">
    <strong>Submit for provisioning</strong>
    <p>Submission saves the accounts and access settings immediately. Review the request in its provisioning job.
      Portal access to this account waits for successful provisioning.</p>
    {plan.create_person && <>
      <div className="form-grid">
        <label><span>Temporary portal password</span>
          <input type="password" name="password" required minLength={15} maxLength={256} autoComplete="new-password"/>
        </label>
        <label><span>Confirm temporary password</span>
          <input type="password" name="confirmation" required minLength={15} maxLength={256} autoComplete="new-password"/>
        </label>
      </div>
      <p>Use 15–256 characters. Share securely with the end user for their first portal sign-in.</p>
    </>}
    <label className="confirm-request"><input type="checkbox" required/>
      <span>{plan.create_target ? "I have reviewed this access request" :
        "I have reviewed inherited access and the impact on everyone sharing this account"} *</span>
    </label>
    {error && <p role="alert">{error}</p>}
    <button className="primary-button" type="button" disabled={busy}
      onClick={e => void submit(e.currentTarget.form)}>{busy ? "Submitting…" : "Submit request"}</button>
  </section>;
}
