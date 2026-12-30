import { Fingerprint } from "../../components/Fingerprint";
import { useState, type ReactElement, type ReactNode } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { useQuery } from "@tanstack/react-query";


import type { AuditEvent } from "../../api/types";
import { usePrincipal } from "../../principal/PrincipalContext";
import { formatDateTime } from "../admin/AdminPageFrame";
import { EmptyPanel, ErrorPanel, LoadingPanel, OperatorPageFrame, statusClass } from "../operator/OperatorShared";

type AuditFilters = {
  outcome:string;
  eventType: string;
  actor: string;
  resource: string;
  startDate: string;
  endDate: string;
};

type Page={root:string; counts:Record<string,number>; actors:string[]; event_types:string[]; items:AuditEvent[]};
const views=["All events","Access","Configuration","Administrative"];
const size=25;

export function AuditPage():ReactElement {
  const [params]=useSearchParams();
  return <AuditResults key={JSON.stringify([params.get("trace"),params.get("action")])}/>;
}

function AuditResults():ReactElement {
  const {apiClient}=usePrincipal();
  const [params,navigate]=useSearchParams();
  const view=views.find(v=>v===params.get("view"))??views[0];
  const trace=params.get("trace");
  const [selected,select]=useState<string|null>(null);
  const offset=Math.max(0,Number.parseInt(params.get("offset")??"0",10)||0);
  const [filters,setFilters]=useState<AuditFilters>({eventType:params.get("action")??"",actor:"",resource:params.get("resource")??"",startDate:"",endDate:"",outcome:""});
  const query=new URLSearchParams({view,limit:String(size),offset:String(offset)});
  if(trace)query.set("trace",trace);
  if(filters.eventType)query.set("action",filters.eventType);
  if(filters.actor)query.set("actor",filters.actor);
  if(filters.resource)query.set("resource",filters.resource);
  if(filters.outcome)query.set("outcome",filters.outcome);
  if(filters.startDate)query.set("start",new Date(filters.startDate+"T00:00:00").toISOString());
  if(filters.endDate){
    const end=new Date(filters.endDate+"T00:00:00");
    end.setDate(end.getDate()+1);
    query.set("end",end.toISOString());
  }
  const audit=useQuery({queryKey:["audit","evidence",query.toString()],retry:false,
    queryFn:({signal})=>apiClient.request<Page>("/audit-events?"+query,{signal})});
  const data=audit.error?undefined:audit.data;
  const events=data?.items??[];
  const current=events.find(e=>e.id===selected)??events[0];
  const total=data?.counts[view]??0;
  function show(nextView:string,nextOffset=0,clear=false){
    const next=new URLSearchParams({view:nextView});
    if(trace&&!clear)next.set("trace",trace);
    if(nextOffset)next.set("offset",String(nextOffset));
    select(null);
    navigate(next,{preventScrollReset:true});
  }
  const filtered=!!trace||view!==views[0]||Object.values(filters).some(Boolean);
  return <OperatorPageFrame title="Audit" description="Review recorded changes, approvals and outcomes."
    actions={<button className="primary-button" disabled={audit.isFetching} onClick={()=>void audit.refetch()}>Refresh</button>}>
    <div className="categories audit-tabs" aria-label="Audit views">
      {views.map(v=><button key={v} className="secondary-button" type="button" aria-pressed={view===v}
        onClick={()=>show(v)}>{v}{data?" ("+(data.counts[v]??0)+")":""}</button>)}
    </div>
    {view==="Access"&&<p>Access records show authorization, credentials and checks. They do not prove a file transfer.</p>}
    {view==="Configuration"&&<p>Review policy changes and resource definitions. Compare the recorded values before and after each change.</p>}
    {view==="Administrative"&&<p>Review identity management, delegation, approvals and exceptions.</p>}
    {trace&&<p className="trace">Linked records · {trace} <button type="button" onClick={()=>show(view,0,true)}>Clear trace</button></p>}
    <AuditFiltersPanel filters={filters} eventTypes={data?.event_types??[]} actors={data?.actors??[]}
      onChange={next=>{setFilters(next);select(null);if(offset)show(view);}}/>
    {audit.error?<ErrorPanel title="Audit events unavailable" error={audit.error}/>:!data?<LoadingPanel label="Loading audit events..."/>:<>
      <div className="op-counts"><strong>{data.root}</strong><span>{total} matching events · Newest first · Local time</span></div>
      {!events.length?(filtered?<EmptyPanel title="No matching audit events" detail="No audit events matched the current filters."/>:
        <EmptyPanel title="No audit events" detail="No audit events were returned by the backend."/>):
        <AuditEventsTable events={events} selectedEventId={current?.id??null} onSelect={id=>{
          select(id);document.getElementById("audit-detail")?.focus();
        }}/>}
      {(offset>0||total>size)&&<div className="m8-tools">
        <button disabled={!offset} onClick={()=>show(view,Math.max(0,offset-size))}>Previous</button>
        Page {Math.floor(offset/size)+1} of {Math.max(1,Math.ceil(total/size))}
        <button disabled={offset+size>=total} onClick={()=>show(view,offset+size)}>Next</button>
      </div>}
      {current&&<AuditEventDetail event={current}/>}
    </>}
  </OperatorPageFrame>;
}

function AuditFiltersPanel({
  filters,
  eventTypes,
  actors,
  onChange
}: {
  filters: AuditFilters;
  eventTypes: string[];
  actors: string[];
  onChange: (filters: AuditFilters) => void;
}): ReactElement {
  return (
    <section className="placeholder-card" aria-label="Audit filters">
      <div className="filter-row evidence-filters">
        <label>
          <span>Event type</span>
          <select value={filters.eventType} onChange={(event) => onChange({ ...filters, eventType: event.target.value })}>
            <option value="">all</option>
            {eventTypes.map((eventType) => (
              <option key={eventType} value={eventType}>
                {eventType}
              </option>
            ))}
          </select>
        </label>
        <label>
          <span>Actor</span>
          <select value={filters.actor} onChange={(event) => onChange({ ...filters, actor: event.target.value })}>
            <option value="">all</option>
            {actors.map((actor) => (
              <option key={actor} value={actor}>
                {actor}
              </option>
            ))}
          </select>
        </label>
        <label>
          <span>Resource</span>
          <input
            value={filters.resource}
            onChange={(event) => onChange({ ...filters, resource: event.target.value })}
            maxLength={255} placeholder="Name, ID or path"
          />
        </label>
        <label>
          <span>Outcome</span>
          <select value={filters.outcome} onChange={e=>onChange({...filters,outcome:e.target.value})}>
            <option value="">All outcomes</option>
            {["success","failed","denied","refused","error"].map(v=><option key={v}>{v}</option>)}
          </select>
        </label>
        <label>
          <span>Start date</span>
          <input
            type="date"
            value={filters.startDate}
            onChange={(event) => onChange({ ...filters, startDate: event.target.value })}
          />
        </label>
        <label>
          <span>End date</span>
          <input
            type="date"
            value={filters.endDate}
            onChange={(event) => onChange({ ...filters, endDate: event.target.value })}
          />
        </label>
        <button
          className="secondary-button"
          type="button"
          onClick={() => onChange({ outcome:"",eventType: "", actor: "", resource: "", startDate: "", endDate: "" })}
        >
          Clear filters
        </button>
      </div>
    </section>
  );
}

function AuditEventsTable({
  events,
  selectedEventId,
  onSelect
}: {
  events: AuditEvent[];
  selectedEventId: string | null;
  onSelect: (eventId: string) => void;
}): ReactElement {
  return (
    <div className="table-wrap audit-events m8-list" tabIndex={0} aria-label="Audit event list">
      <table className="data-table">
        <thead>
          <tr>
            <th>Timestamp</th>
            <th>Event type</th>
            <th>Actor</th>
            <th>Resource</th>
            <th>Trace</th>
            <th>Status</th>
            <th>Detail</th>
          </tr>
        </thead>
        <tbody>
          {events.map((event) => (
            <tr key={event.id}>
              <td data-label="Timestamp">{formatDateTime(event.timestamp)}</td>
              <td data-label="Event type">
                <EventTypeBadge eventType={event.action} />
              </td>
              <td data-label="Actor">{event.actor}</td>
              <td data-label="Resource">{displayResource(event)}</td>
              <td data-label="Trace">{correlationId(event)??jobId(event)?.slice(0,8)??"—"}</td>
              <td data-label="Status">{event.result !== null ? <ResultBadge result={event.result} /> : "not exposed"}</td>
              <td data-label="Detail">
                <button className="secondary-button compact" type="button" onClick={() => onSelect(event.id)}>
                  {selectedEventId === event.id ? "Viewing" : "View"}
                </button>
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

function AuditEventDetail({ event }: { event: AuditEvent }): ReactElement {
  const links = relatedLinks(event);
  const fields={...event.metadata,...event.details};
  const reason=firstString(event,["reason","justification","approval_reason","request_reason"]);
  const team=fields.responsibility??fields.responsible_team;
  const transfer=event.action.startsWith("ownership.")&&"source_name" in fields;
  const before=transfer?fields.source_name:fields.before;
  const after=transfer?fields.destination_name:fields.after;
  return (
    <article className="placeholder-card detail-card audit-detail" tabIndex={-1} id="audit-detail" aria-label="Audit event detail">
      <div className="card-title-row">
        <div>
          <h3>{event.action}</h3>
          <p className="muted">{event.id}</p>
        </div>
        {event.result !== null ? <ResultBadge result={event.result} /> : null}
      </div>
      <div className="op-counts"><strong>{event.actor}</strong><span>{formatDateTime(event.timestamp)}</span>
        <span>{resourceLabel(event)}</span></div>
      {reason&&<p>Reason · {reason}</p>}
      {team!=null&&<details><summary>Responsibility at event time</summary>{renderStructuredValue(team)}</details>}
      {(before!==undefined||after!==undefined)&&<div className="op-compare">
        <div><strong>Before</strong>{renderStructuredValue(before)}</div>
        <div><strong>{transfer&&event.action!=="ownership.approve"?"Proposed":"After"}</strong>{renderStructuredValue(after)}</div>
      </div>}
      <details><summary>Identifiers and recorded message</summary>
      <dl className="detail-grid">
        <div>
          <dt>Timestamp</dt>
          <dd>{formatDateTime(event.timestamp)}</dd>
        </div>
        <div>
          <dt>Actor</dt>
          <dd>{event.actor}</dd>
        </div>
        <div>
          <dt>Event type</dt>
          <dd>{event.action}</dd>
        </div>
        <div>
          <dt>Resource</dt>
          <dd>{resourceLabel(event)}</dd>
        </div>
        <div>
          <dt>Correlation ID</dt>
          <dd>{correlationId(event) ?? "not exposed"}</dd>
        </div>
        <div>
          <dt>Job ID</dt>
          <dd>{jobId(event) ?? "not exposed"}</dd>
        </div>
        <div>
          <dt>Action ID</dt>
          <dd>{actionId(event) ?? "not exposed"}</dd>
        </div>
        <div>
          <dt>Message</dt>
          <dd>{event.message ?? "not exposed"}</dd>
        </div>
      </dl>
      </details>
      {links.length > 0 ? (
        <div className="detail-section">
          <h4>Related resources</h4>
          <div className="action-row">
            {links.map((link) => (
              <Link key={`${link.label}:${link.to}`} className="secondary-button compact" to={link.to}>
                {link.label}
              </Link>
            ))}
          </div>
        </div>
      ) : null}
      <details><summary>Technical evidence</summary><div className="dashboard-grid">
        <StructuredFields title="Event information" value={event.metadata} />
        <StructuredFields title="Details" value={event.details} />
      </div></details>
    </article>
  );
}

function StructuredFields({ title, value }: { title: string; value: Record<string, unknown> }): ReactElement {
  const entries = Object.entries(value);
  return (
    <section className="metadata-panel" aria-label={title}>
      <h4>{title}</h4>
      {entries.length === 0 ? (
        <p className="muted">No {title.toLowerCase()} fields were returned.</p>
      ) : (
        <dl className="metadata-list">
          {entries.map(([key, fieldValue]) => (
            <div key={key}>
              <dt>{key}</dt>
              <dd>{renderStructuredValue(fieldValue, key)}</dd>
            </div>
          ))}
        </dl>
      )}
    </section>
  );
}

function renderStructuredValue(value: unknown, field = ""): ReactNode {
  if (typeof value === "string" && field.includes("fingerprint")) return <Fingerprint value={value}/>;
  if (typeof value === "string" && field === "public_key") return <details className="key-technical"><summary>Public key</summary><code>{value}</code></details>;
  if (value === null || value === undefined) {
    return "not exposed";
  }
  if (typeof value === "string" || typeof value === "number" || typeof value === "boolean") {
    return String(value);
  }
  if (Array.isArray(value)) {
    if (value.length === 0) {
      return "empty list";
    }
    return (
      <ul className="compact-list">
        {value.map((item, index) => (
          <li key={`${index}:${String(item)}`}>{renderStructuredValue(item)}</li>
        ))}
      </ul>
    );
  }
  if (typeof value === "object") {
    const entries = Object.entries(value as Record<string, unknown>);
    if (entries.length === 0) {
      return "empty object";
    }
    return (
      <dl className="metadata-list nested">
        {entries.map(([key, nestedValue]) => (
          <div key={key}>
            <dt>{key}</dt>
            <dd>{renderStructuredValue(nestedValue, key)}</dd>
          </div>
        ))}
      </dl>
    );
  }
  return String(value);
}

function EventTypeBadge({ eventType }: { eventType: string }): ReactElement {
  return <span className="readiness-badge unknown">{eventType}</span>;
}

function ResultBadge({ result }: { result: string }): ReactElement {
  return <span className={`readiness-badge ${statusClass(result)}`}>{result}</span>;
}

function displayResource(event: AuditEvent): string {
  const fields={...event.metadata,...event.details};
  for (const key of ["resource_name","resource","username","path","account","name"]) {
    const value=fields[key];
    if(typeof value==="string"&&value) return value;
  }
  return resourceLabel(event);
}

function resourceLabel(event: AuditEvent): string {
  return `${event.target_type}${event.target_id !== null ? `:${event.target_id}` : ""}`;
}

function correlationId(event: AuditEvent): string | null {
  return firstString(event, ["correlation_id", "correlationId", "request_id", "requestId"]);
}

function jobId(event: AuditEvent): string | null {
  if (event.target_type === "job" && event.target_id !== null) {
    return event.target_id;
  }
  return firstString(event, ["job_id", "jobId"]);
}

function actionId(event: AuditEvent): string | null {
  if (["action", "job_action", "job-action"].includes(event.target_type) && event.target_id !== null) {
    return event.target_id;
  }
  return firstString(event, ["action_id", "actionId"]);
}

function userId(event: AuditEvent): string | null {
  if (event.target_type === "user" && event.target_id !== null) {
    return event.target_id;
  }
  return firstString(event, ["user_id", "userId", "related_user_id", "relatedUserId"]);
}

function firstString(event: AuditEvent, keys: string[]): string | null {
  for (const key of keys) {
    const value = event.metadata[key] ?? event.details[key] ?? valueForKey(event.metadata, key) ?? valueForKey(event.details, key);
    if (typeof value === "string" && value.length > 0) {
      return value;
    }
  }
  return null;
}

function valueForKey(source: Record<string, unknown>, key: string): unknown {
  if (key in source) {
    return source[key];
  }
  for (const value of Object.values(source)) {
    if (typeof value === "object" && value !== null && !Array.isArray(value)) {
      const nested = valueForKey(value as Record<string, unknown>, key);
      if (nested !== undefined) {
        return nested;
      }
    }
  }
  return undefined;
}

function relatedLinks(event: AuditEvent): Array<{ label: string; to: string }> {
  const links: Array<{ label: string; to: string }> = [];
  const relatedUserId = userId(event);
  const relatedJobId = jobId(event);
  const finding = event.target_type==="finding"?event.target_id:firstString(event,["finding_id"]);
  if (finding) links.push({label:"Open finding",to:"/findings/"+encodeURIComponent(finding)});
  const trace = relatedJobId ?? firstString(event,["access_request_id"]) ?? correlationId(event) ?? event.target_id ?? event.id;
  const routes:Record<string,string>={folder:"/folders/",role:"/roles/",account:"/users/",grant:"/grants?grant=",permission_grant:"/grants?grant=","end user":"/people/"};
  if(event.target_id&&routes[event.target_type])links.push({label:"Open "+event.target_type.replace("_"," "),to:routes[event.target_type]+encodeURIComponent(event.target_id)});
  if (trace) links.push({label:"Trace related events",to:"/audit?trace="+encodeURIComponent(trace)});
  if (relatedUserId !== null) {
    links.push({ label: "Open user", to: `/users/${encodeURIComponent(relatedUserId)}` });
  }
  if (relatedJobId !== null) {
    links.push({ label: "Open job", to: `/jobs/${encodeURIComponent(relatedJobId)}` });
  }
  return links;
}
