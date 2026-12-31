import {useState, type FormEvent} from "react";
import {useQuery} from "@tanstack/react-query";
import type {ApiClient} from "../api/client";

export type Protection = {restrictions?: Record<string,string>; last_login?: string|null};
type Props = {account:Protection & {username:string}; client:ApiClient; path:string; refresh:()=>Promise<unknown>};

export function LoginProtection({account,client,path,refresh}:Props) {
  const [busy,setBusy]=useState(false);
  const [message,setMessage]=useState("");
  const limits=Object.entries(account.restrictions??{});
  async function submit(event:FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const reason=String(new FormData(event.currentTarget).get("reason")??"").trim();
    if(!reason)return setMessage("Enter a reason.");
    setBusy(true);
    try {
      await client.request(path+"/reset-restrictions",{method:"POST",body:{reason}});
      setMessage("Login restrictions reset.");
      await refresh();
    } catch(error) { setMessage(String(error)); }
    finally { setBusy(false); }
  }
  return <section>
    <p>Login protection · {limits.length?"Temporarily restricted":"Normal"}</p>
    {account.last_login&&<small>Last successful sign-in · {new Date(account.last_login).toLocaleString()}</small>}
    {limits.map(([scope,expiry])=><p key={scope}>{scope==="source"?"Source cooldown":"Account restriction"} until {new Date(expiry).toLocaleString()}</p>)}
    {limits.length>0&&<details><summary>Reset login restrictions</summary>
      <form onSubmit={submit}>
        <p>Clear restrictions for {account.username}? The password, active sessions and assigned access stay unchanged.</p>
        <label>Reason * <input required name="reason" maxLength={512}/></label>
        <button disabled={busy}>Confirm reset</button>
      </form>
    </details>}
    {message&&<p role="status">{message}</p>}
  </section>;
}

type Window = {plane:string;first_at:string;last_at:string;invalid:number;restricted:number;capacity:number;total:number};
export function LoginEvidence({client}:{client:ApiClient}) {
  const [open,setOpen]=useState(false);
  const query=useQuery({queryKey:["login-evidence"],enabled:open,refetchInterval:open?30000:false,
    queryFn:()=>client.request<{current:Window[];completed:Window[]}>("/identity/login-evidence")});
  return <details className="summary-panel" onToggle={e=>setOpen(e.currentTarget.open)}>
    <summary>Denied sign-ins</summary>
    {query.isError&&<p role="alert">Sign-in evidence unavailable.</p>}
    {query.data&&<><p>Counts include requests handled by the application. Denials are grouped into 15-minute windows.</p>
      {!query.data.current.length&&<p>No recorded denials.</p>}
      <div style={{overflowX:"auto"}}><table><thead><tr>
        {["Interface","First denial","Last denial","Invalid","Restricted","At capacity","Total"].map(label=><th key={label}>{label}</th>)}
      </tr></thead><tbody>{[...query.data.current,...query.data.completed].map(row=>
        <tr key={row.plane+row.first_at}><td>{row.plane}</td><td>{new Date(row.first_at).toLocaleString()}</td>
        <td>{new Date(row.last_at).toLocaleString()}</td><td>{row.invalid}</td><td>{row.restricted}</td>
        <td>{row.capacity}</td><td>{row.total}</td></tr>)}</tbody></table></div></>}
  </details>;
}
