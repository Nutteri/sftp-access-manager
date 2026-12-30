import { useState, type ReactElement } from "react";
import { useQuery } from "@tanstack/react-query";
import { usePrincipal } from "../../principal/PrincipalContext";
import { modeDisplay } from "./DesiredStateShared";

type Stat = {path:string; owner:string; group:string; mode:number; file_type:string};
type Entry = {entry_type:string; qualifier:string | null; permissions:string; default:boolean};

export function LinuxFolder({path}: {path:string}): ReactElement {
  const {apiClient} = usePrincipal();
  const [open, setOpen] = useState(false);
  const query = useQuery({
    queryKey:["linux-folder",path], enabled:open, retry:false, gcTime:0,
    queryFn:async () => {
      const suffix = "?path=" + encodeURIComponent(path);
      const stat = await apiClient.request<Stat>("/inventory/filesystem" + suffix);
      if (stat.path !== path || stat.file_type !== "directory") throw Error("Directory unavailable");
      const entries = await apiClient.request<Entry[]>("/inventory/acls" + suffix);
      return {stat,entries};
    }
  });
  const result = query.data;
  return <details className="form-panel" onToggle={event => setOpen(event.currentTarget.open)}>
    <summary>Linux filesystem details</summary>
    {open && <>
      <p>Read-only information from the server. Changing the description has no effect on access.</p>
      <button className="secondary-button" disabled={query.isFetching} onClick={() => void query.refetch()}>Refresh Linux details</button>
      {query.isFetching ? <p role="status">Checking the folder…</p> : query.isError ?
        <p role="alert">Cannot verify this directory and its permissions. Check provisioning and server access.</p> :
        result && <>
          <p>Last checked {new Date(query.dataUpdatedAt).toLocaleString()}</p>
          <dl className="detail-grid">
            <div><dt>Owner</dt><dd>{result.stat.owner}</dd></div>
            <div><dt>Group</dt><dd>{result.stat.group}</dd></div>
            <div><dt>Mode</dt><dd>{modeDisplay(result.stat.mode)}</dd></div>
          </dl>
          <p>With an ACL mask, the group digits show the mask. The owning group can have fewer rights.</p>
          {[false,true].map(value => {
            const rows = result.entries.filter(entry => entry.default === value);
            return <section key={String(value)}><h4>{value ? "Default ACL for new children" : "Access ACL"}</h4>
              {rows.length ? <ul>{rows.map((entry,i) => <li key={i}><code>{entry.entry_type}:{entry.qualifier}:{entry.permissions}</code></li>)}</ul> : <p>No entries returned.</p>}
            </section>;
          })}
        </>}
    </>}
  </details>;
}
