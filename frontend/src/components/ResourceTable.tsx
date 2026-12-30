import type {ReactElement,ReactNode} from "react";
import {useSearchParams} from "react-router-dom";
import {Message} from "./Foundation";

type Column<T>={label:string;value:(row:T)=>string;cell?:(row:T)=>ReactNode};
const compare=new Intl.Collator(undefined,{numeric:true,sensitivity:"base"});
const size=15;

// Only for complete root-scoped lists. Paged operational APIs retain server filtering.
export function ResourceTable<T extends {id:string}>({rows,columns,label}:{
  rows:readonly T[];columns:Column<T>[];label:string;
}):ReactElement {
  const [params,setParams]=useSearchParams();
  const search=params.get("q")??"";
  const sort=columns.find(c=>c.label===params.get("sort"));
  const descending=params.get("dir")==="desc";
  const status=columns.find(c=>c.label.toLowerCase().includes("status"));
  const filter=params.get("status")??"";
  const choices=status?[...new Set(rows.map(status.value))].sort():[];
  const filtered=rows.filter(r=>(!status||!filter||status.value(r)===filter)&&
    columns.some(c=>c.value(r).toLocaleLowerCase().includes(search.trim().toLocaleLowerCase())));
  if(sort) filtered.sort((a,b)=>compare.compare(sort.value(a),sort.value(b))*(descending?-1:1));
  const pages=Math.max(1,Math.ceil(filtered.length/size));
  const page=Math.min(pages,Math.max(1,Math.floor(Number(params.get("page")))||1));
  function update(values:Record<string,string>):void {
    const next=new URLSearchParams(params);
    next.delete("page");
    for(const [key,value] of Object.entries(values)) {
      if(value)next.set(key,value);else next.delete(key);
    }
    setParams(next,{replace:true,preventScrollReset:true});
  }
  return <section className="m8-list" aria-label={label}>
    <div className="m8-tools">
      <input type="search" placeholder={"Search "+label+"…"} aria-label={"Search "+label}
        value={search} onChange={event=>update({q:event.target.value})}/>
      {status && <select aria-label="Filter by status" value={filter} onChange={event=>update({status:event.target.value})}>
        <option value="">All statuses</option>
        {choices.map(c=><option key={c} value={c}>Status · {c}</option>)}
      </select>}
      <span aria-live="polite">{filtered.length} of {rows.length}</span>
      {(search||filter||sort) && <button type="button" onClick={()=>update({q:"",sort:"",dir:"",status:""})}>Clear filters</button>}
    </div>
    {!filtered.length?<Message kind="empty" title="No matches">Try another search or clear the filters.</Message>:
      <div className="table-wrap"><table className="data-table"><thead><tr>
        {columns.map(c=><th key={c.label} scope="col" aria-sort={sort!==c?"none":descending?"descending":"ascending"}>
          <button type="button" onClick={()=>update({sort:c.label,dir:sort===c&&!descending?"desc":""})}>
            {c.label}<span aria-hidden="true">{sort!==c?" ↕":descending?" ↓":" ↑"}</span>
          </button>
        </th>)}
      </tr></thead><tbody>
        {filtered.slice((page-1)*size,page*size).map(r=><tr key={r.id}>
          {columns.map(c=><td key={c.label} data-label={c.label}><div>{c.cell?c.cell(r):c.value(r)}</div></td>)}
        </tr>)}
      </tbody></table></div>}
    {pages>1 && <div className="m8-tools">
      <button type="button" disabled={page===1} onClick={()=>update({page:String(page-1)})}>Previous</button>
      Page {page} of {pages}
      <button type="button" disabled={page===pages} onClick={()=>update({page:String(page+1)})}>Next</button>
    </div>}
  </section>;
}
