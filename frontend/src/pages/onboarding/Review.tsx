import {methods} from "../../components/KeyProvisioning";
import type { ReactElement } from "react";
import { rights, type Intent, type Plan } from "./request";

const operations = {
  inherited: "Already inherited",
  assign_role: "Reuse role",
  create_role_and_grant: "Create role and grant"
};
export function Review({plan, intent, submitted = false}: {plan: Plan; intent: Intent; submitted?: boolean}): ReactElement {
  return <>
    {!submitted && <p role="status">Draft saved. No accounts, folders or permissions have been changed. Host verification is still required.</p>}
    {plan.blockers.map(b => <p role="alert" key={b}>{b}</p>)}
    <div><strong>{plan.create_person ? "New" : "Existing"} end user · {plan.person}</strong>
      <p>Key provisioning · {methods[plan.provisioning_policy ?? "generate"]}</p><p>{plan.enrollment_policy === "automatic" ? "Automatic enrollment" : "Manual key approval"}</p></div>
    <div><strong>{plan.create_target ? "Dedicated" : "Existing"} SFTP account · {plan.target}</strong>
      <p>{intent.entitlement_expires_at ? "Access until " + new Date(intent.entitlement_expires_at).toLocaleString() : "Ongoing access"}</p></div>
    {plan.warnings.map(w => <p className="notice" key={w}>{w}</p>)}
    {!plan.create_target && <section>
      <strong>Other end users affected · {plan.existing_end_users}</strong>
      {Object.entries(plan.inherited).map(([path,permission]) => <p key={path}>Inherited · {path} · {rights[permission]}</p>)}
    </section>}
    {plan.access.map(g => <section key={g.path} className="grant-row">
      <strong>{g.new_folder ? "New folder" : "Existing folder"} · {g.path}</strong>
      <p>{rights[g.permission]}{g.expires_at && " until " + new Date(g.expires_at).toLocaleString()}</p>
      <p>{operations[g.operation]} {g.role}</p>
      {(g.linux_group || g.new_folder) && <details><summary>Linux details</summary>
        {g.linux_group && <p>Role group · {g.linux_group}</p>}
        {g.new_folder && <p>Linux manages folder ownership. Role grants control access.</p>}
      </details>}
    </section>)}
    {intent.justification && <p>Reason · {intent.justification}</p>}
  </>;
}
