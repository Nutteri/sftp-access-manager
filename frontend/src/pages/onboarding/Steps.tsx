import {KeyProvisioning} from "../../components/KeyProvisioning";
import type { ReactElement } from "react";
import { expiry, localTime, rights, type Grant, type Intent, type Options, type Policy } from "./request";

type Props = { data: Intent; options: Options; change: (patch: Partial<Intent>) => void };

export function Person({data, options, change}: Props): ReactElement {
  const policy = options.defaults.enrollment_policy;
  return <>
    <label><span>End user</span>
      <select aria-label="End user" required value={data.person_id ?? "new"} onChange={e => change({
        person_id: e.target.value === "new" ? null : e.target.value, new_person: null, enrollment_policy: null, provisioning_policy:null
      })}>
        <option value="new">Create a new end user</option>
        {data.person_id && !options.people.some(item => item.id === data.person_id) &&
            <option disabled value={data.person_id}>Unavailable end user - choose another</option>}
          {options.people.map(p => <option key={p.id} value={p.id}>{p.username}</option>)}
      </select>
    </label>
    {data.person_id ? <p>The existing credential enrollment policy stays in effect.</p> : <>
      <label><span>Portal username</span>
        <input required autoComplete="off" maxLength={255} pattern="[a-zA-Z0-9][a-zA-Z0-9_.@\-]*"
          title="Start with a letter or digit. Use letters, digits, dots, underscores, @ or hyphens."
          value={data.new_person ?? ""} onChange={e => change({new_person:e.target.value || null})}/>
      </label>
      <KeyProvisioning value={data.provisioning_policy ?? "generate"} change={provisioning_policy=>change({provisioning_policy})}/>
      <label><span>Credential enrollment</span>
        <select aria-label="Credential enrollment" required value={data.enrollment_policy ?? policy}
          onChange={e => change({enrollment_policy:e.target.value as Policy})}>
          <option value="automatic">Automatic{policy === "automatic" && " (default)"}</option>
          <option value="manual">Manual approval{policy === "manual" && " (default)"}</option>
        </select>
      </label>
      <p>{(data.enrollment_policy ?? policy) === "automatic"
        ? "Public keys are installed automatically."
        : "An administrator must approve public key installation."}</p>
    </>}
  </>;
}

export function Target({data, options, change}: Props): ReactElement {
  return <>
    <label><span>SFTP account</span>
      <select aria-label="SFTP account" required value={data.target_id ?? "new"} onChange={e => change({
        target_id:e.target.value === "new" ? null : e.target.value, new_target:null
      })}>
        <option value="new">Dedicated account (default)</option>
        {data.target_id && !options.targets.some(item => item.id === data.target_id) &&
            <option disabled value={data.target_id}>Unavailable account - choose another</option>}
          {options.targets.map(t => <option key={t.id} value={t.id}>{t.username}</option>)}
      </select>
    </label>
    {data.target_id ? <p className="notice">The end user inherits this account’s existing access. New permissions also apply to everyone sharing the account.</p>
      : <><p>A dedicated username will be suggested at review.</p>
        <details open={!!data.new_target}><summary>Customize account name</summary>
          <label><span>SFTP username</span><input value={data.new_target ?? ""} maxLength={32}
            pattern="[a-z_][a-z0-9_\-]*[$]?" title="Use a Linux account name starting with a lowercase letter or underscore."
            onChange={e => change({new_target:e.target.value || null})}/></label>
        </details></>}
    <label><span>Account access expires (local time)</span>
      <input type="datetime-local" value={localTime(data.entitlement_expires_at)}
        onChange={e => change({entitlement_expires_at:expiry(e.target.value)})}/>
    </label>
    <p>Leave blank for ongoing access. Expiry ends this end user’s entitlement.</p>
  </>;
}

export function Folders({data, options, change}: Props): ReactElement {
  const parent = options.defaults.parent === "/" ? "/" : options.defaults.parent + "/";
  const rows = data.access;
  function update(index: number, patch: Partial<Grant>): void {
    change({access:rows.map((row,i) => i === index ? {...row,...patch} : row)});
  }
  return <>
    <p>Matching roles are reused only when they grant exactly the requested access.</p>
    {rows.map((row,i) => <fieldset className="grant-row" key={i}>
      <legend>Folder {i+1}</legend>
      <div className="form-grid">
        <label><span>Folder</span>
          <select aria-label="Folder" required value={row.folder_id ?? "new"} onChange={e => update(i,{
            folder_id:e.target.value === "new" ? null : e.target.value, new_path:null, role_id:null
          })}>
            <option value="new">Create a new folder</option>
            {row.folder_id && !options.folders.some(item => item.id === row.folder_id) &&
            <option disabled value={row.folder_id}>Unavailable folder - choose another</option>}
          {options.folders.map(f => <option value={f.id} key={f.id}>{f.path}</option>)}
          </select>
        </label>
        <label><span>Permission</span>
          <select aria-label="Permission" required value={row.permission} onChange={e => update(i,{permission:e.target.value as Grant["permission"],role_id:null})}>
            <option value="read">{rights.read} (default)</option><option value="write">{rights.write}</option>
          </select>
        </label>
      </div>
      {!row.folder_id && <label><span>Folder name under {parent}</span>
        <input required maxLength={255} pattern="[a-zA-Z0-9_][a-zA-Z0-9_.\-]*"
          title="Enter one folder name without slashes. Start with a letter, digit or underscore."
          value={row.new_path?.startsWith(parent) ? row.new_path.slice(parent.length) : row.new_path ?? ""}
          onChange={e => update(i,{new_path:e.target.value ? parent + e.target.value : null})}/>
      </label>}
      <details open={!!row.expires_at || !!row.role_id}><summary>Expiry and role options</summary>
        <label><span>Folder access expires (local time)</span>
          <input type="datetime-local" disabled={!!data.target_id && !row.expires_at} value={localTime(row.expires_at)}
            onChange={e => update(i,{expires_at:expiry(e.target.value),role_id:null})}/>
        </label>
        {data.target_id && <p>Folder expiry requires a dedicated account.</p>}
        {row.folder_id && !row.expires_at && <label><span>Access role</span>
          <select aria-label="Access role" value={row.role_id ?? ""} onChange={e => update(i,{role_id:e.target.value || null})}>
            <option value="">Automatic exact match or new role (default)</option>
            {row.role_id && !options.roles.some(item => item.id === row.role_id) &&
            <option disabled value={row.role_id}>Unavailable role - choose another</option>}
          {options.roles.map(r => <option value={r.id} key={r.id}>{r.name}</option>)}
          </select>
        </label>}
      </details>
      {rows.length > 1 && <button className="secondary-button" type="button"
        onClick={() => change({access:rows.filter((_,index) => index !== i)})}>Remove folder {i+1}</button>}
    </fieldset>)}
    <button className="secondary-button" type="button" disabled={rows.length >= 100}
      onClick={() => change({access:[...rows,{permission:"read"}]})}>Add another folder</button>
    <label><span>Reason for access *</span>
      <textarea maxLength={500} placeholder="Explain the business need. Leave out passwords and keys." value={data.justification ?? ""}
        onChange={e => change({justification:e.target.value || null})}/>
    </label>
  </>;
}
