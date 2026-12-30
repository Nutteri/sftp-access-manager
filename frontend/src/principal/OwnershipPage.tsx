import {Status,ReadFailure} from "../components/Foundation";
import {ReviewBadge} from "../pages/ControlCenter";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState, type ReactElement } from "react";
import { usePrincipal } from "./PrincipalContext";

type Team = { id:string; name:string; members:string[]; selectable:boolean; gap:boolean };
type Resource = {
  kind:string; resource_id:string; name:string; team:string|null; revision:number;
  pending:boolean; mine:boolean; destination:string|null; requester:string|null; reason:string|null;
};
type Register = {manage:boolean; administrators:Record<string,string>; teams:Team[]; items:Resource[]};
type Change = {path:string; body:unknown};

export function OwnershipPage(): ReactElement {
  const cache=useQueryClient();
  const [scope,setScope]=useState("all");
  const {apiClient,teamId,selectTeam,administrativeRole,rootPath} = usePrincipal();
  const [search,filter] = useState("");
  const [review,open] = useState<Resource>();
  const [destination,choose] = useState("");
  const [reason,explain] = useState("");
  const query = useQuery({queryKey:["ownership"], retry:false,
    queryFn:({signal})=>apiClient.request<Register>("/ownership",{signal})});
  const save = useMutation({
    mutationFn:({path,body}:Change)=>apiClient.request("/ownership/"+path,{method:path==="teams"?"PUT":"POST",body}),
    onSuccess:async()=>{open(undefined); await Promise.all([query.refetch(),
      ...["findings","resource-health","audit","finding"].map(key=>cache.invalidateQueries({queryKey:[key]}))]);}
  });
  const data = query.isError?undefined:query.data;
  if(query.error)return <ReadFailure title="Ownership unavailable" root={rootPath} updated={query.dataUpdatedAt}
    error={query.error} retry={()=>{open(undefined);void query.refetch();}}/>;
  if(!data)return <p role="status">Loading ownership…</p>;
  const label = (id:string|null)=>id ? data.teams.find(t=>t.id===id)?.name ?? "Unavailable" : "Root administrators";
  const choices = data.teams.filter(t=>t.selectable && !t.gap);
  function transfer(action:string):void {
    if (review) save.mutate({path:"transfers",body:{action,kind:review.kind,resource_id:review.resource_id,
      revision:review.revision,destination:destination||null,reason}});
  }
  const gap=(r:Resource)=>data.teams.some(t=>t.id===r.team&&t.gap);
  const rows=data.items.filter(r=>(scope==="all"||(scope==="pending"?r.pending:gap(r)))&&
    [r.name,r.kind,label(r.team),r.pending?label(r.destination):""].join(" ").toLowerCase().includes(search.trim().toLowerCase()));
  return <section className="page-stack">
    <header className="page-heading page-heading-with-actions"><div><h2>Ownership</h2>
      <p>Business responsibility for this SFTP root. Grants depend on both the role and folder teams.</p>
    </div><button className="primary-button" disabled={query.isFetching||save.isPending} onClick={()=>{open(undefined);void query.refetch()}}>Refresh</button></header>
    <div className="op-counts"><strong>{data.items.length} resources</strong><span>{data.items.filter(r=>r.pending).length} pending transfers</span>
      <span>{data.teams.filter(t=>t.gap).length} teams without active members</span></div>
    {save.error && <p role="alert">{save.error.message}</p>}

    {save.isSuccess && <p role="status">Saved</p>}
    {administrativeRole!=="read_only_auditor" && (choices.length>0 || teamId) && <label>Team for new resources in this session{" "}
      <select value={teamId} onChange={e=>selectTeam?.(e.target.value)}>
        <option value="">{data.manage?"Root administrators (default)":choices.length===1?choices[0].name+" (default)":"Choose a team"}</option>
        {choices.map(t=><option key={t.id} value={t.id}>{t.name}</option>)}
      </select></label>}
    {data.manage && <details className="summary-panel"><summary>Manage teams ({data.teams.length})</summary>
      <p>Creating the first team restricts delegated managers to their teams. Root administrators retain oversight.</p>
      {[...data.teams,undefined].map(t=><details key={t?.id ?? "new"}>
        <summary>{t?.name ?? "Create team"}{t?.gap && " · No active members"}</summary>
        <form className="page-stack" key={t?.members.join() ?? query.dataUpdatedAt} onSubmit={e=>{
          e.preventDefault();
          const fields = new FormData(e.currentTarget);
          save.mutate({path:"teams",body:{name:t?.name ?? fields.get("name"),members:fields.getAll("members"),previous:t?.members}});
        }}>
          {!t && <label>Team name * <input required name="name" maxLength={63}/></label>}
          <fieldset><legend>Administrators *</legend>
            {Object.entries(data.administrators).map(([id,name])=><label key={id}>
              <input type="checkbox" name="members" value={id} defaultChecked={t?.members.includes(id)}/> {name} </label>)}
          </fieldset>
          <button className="primary-button" disabled={save.isPending}>Save team</button>
        </form></details>)}
    </details>}
    {review && <section className="summary-panel page-stack">
      <h3 id="transfer-review" tabIndex={-1}>Review transfer · {review.name}</h3>
      <div className="op-compare"><div><small>Current team</small>{label(review.team)}</div>
        <div><small>Proposed team</small>{label(destination)}</div></div>
      {review.pending ? <p>Requested by {review.requester ?? "unavailable administrator"} · {review.reason}</p> :
        <label>New accountable team * <select value={destination} onChange={e=>choose(e.target.value)}>
          <option value="">Root administrators</option>
          {choices.map(t=><option key={t.id} value={t.id}>{t.name}</option>)}
        </select></label>}
      <p>This changes who can manage connected resources.
        A different administrator must approve. SFTP permissions, personal keys, customer files and Linux ownership stay unchanged.</p>
      <label>Reason * <input required maxLength={500} value={reason} onChange={e=>explain(e.target.value)}/></label>
      <div>
        {!review.pending && <button className="primary-button" disabled={!reason.trim() || save.isPending || destination===(review.team??"")}
          onClick={()=>transfer("request")}>Request transfer</button>}
        {review.pending && <>
          {review.mine ? <span>Awaiting another administrator </span> :
            <button className="primary-button" disabled={!reason.trim() || save.isPending} onClick={()=>transfer("approve")}>Approve transfer</button>}
          <button className="danger-button" disabled={!reason.trim() || save.isPending} onClick={()=>transfer("reject")}>{review.mine?"Withdraw":"Reject"}</button>
        </>}
        <button onClick={()=>open(undefined)}>Close</button>
      </div>
    </section>}
    <div className="m8-tools"><label>Responsibility <select value={scope} onChange={e=>setScope(e.target.value)}>
      <option value="all">All resources</option><option value="pending">Pending transfers</option><option value="gap">Team without active members</option>
    </select></label><label>Find resource <input type="search" value={search} onChange={e=>filter(e.target.value)}/></label>
    </div>{!rows.length?<p>No matching resources.</p>:<div className="table-wrap responsive-evidence"><table><thead><tr><th>Resource</th><th>Type</th><th>Accountable team</th><th>Responsibility</th></tr></thead>
      <tbody>{rows.map(r=>
        <tr key={r.kind+r.resource_id}><td data-label="Resource" style={{overflowWrap:"anywhere"}}>{r.name}{administrativeRole&&<ReviewBadge id={r.resource_id}/>}</td><td data-label="Type">{r.kind}</td>
          <td data-label="Accountable team">{label(r.team)}{r.pending&&<> → {label(r.destination)}</>}
            <div><Status tone={gap(r)?"critical":r.pending?"warning":"verified"}>{gap(r)?"Root administrator review needed":r.pending?"Transfer pending":"Assigned"}</Status></div></td>
          <td data-label="Responsibility">{data.manage ? <button className="secondary-button" onClick={()=>{
            save.reset(); open(r); requestAnimationFrame(()=>document.getElementById("transfer-review")?.focus()); choose((r.pending?r.destination:r.team)??""); explain("");
          }}>{r.pending?"Review pending transfer":"Review transfer"}</button> : "View only"}</td>
        </tr>)}</tbody></table></div>}
  </section>;
}
