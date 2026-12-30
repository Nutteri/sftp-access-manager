import {ApiError} from "../api/client";
import { useLayoutEffect, useRef, type ReactElement, type ReactNode } from "react";

type Tone="neutral"|"verified"|"warning"|"critical"|"info";
export function Status({tone,children}:{tone:Tone;children:ReactNode}):ReactElement {
  return <span className={"m8-status "+tone}>{children}</span>;
}

export function Message({kind,title,children,retry}:{
  kind:"empty"|"loading"|"stale"|"error"; title:string; children?:ReactNode; retry?:()=>void;
}):ReactElement {
  return <article className={"m8-message "+kind} role={kind==="error"?"alert":"status"}>
    <strong>{title}</strong>{children && <div>{children}</div>}
    {retry && <button className="secondary-button" type="button" onClick={retry}>Try again</button>}
  </article>;
}

export function Evidence({title,children}:{title:string;children:ReactNode}):ReactElement {
  return <details className="m8-evidence"><summary>{title}</summary>{children}</details>;
}

export function Steps({labels,current,enabled,onStep}:{
  labels:readonly string[];current:number;enabled:boolean;onStep:(index:number)=>void;
}):ReactElement {
  return <ol className="m8-steps" aria-label="Progress">
    {labels.map((label,i)=><li key={label}>
      <button type="button" aria-current={i===current?"step":undefined}
        className={i<current?"complete":i===current?"primary-button":"secondary-button"}
        disabled={i!==current||!enabled} onClick={()=>onStep(i)}>{i<current?"✓":i+1} {label}</button>
    </li>)}
  </ol>;
}

export function Field({label,children,hint,error}:{
  label:string;children:ReactNode;hint?:string;error?:string;
}):ReactElement {
  return <label><span>{label}</span>{children}
    {hint && <small>{hint}</small>}{error && <small className="inline-error" role="alert">{error}</small>}
  </label>;
}

export function Confirmation({title,children,cancel,busy}:{
  title:string;children:ReactNode;cancel:()=>void;busy:boolean;
}):ReactElement {
  const ref=useRef<HTMLDialogElement>(null);
  useLayoutEffect(()=>{
    const dialog=ref.current;
    if (!dialog) return;
    const opener=document.activeElement;
    if (dialog.showModal) dialog.showModal();
    else dialog.open=true;
    return ()=>{
      dialog.close?.();
      if(opener instanceof HTMLElement && opener.isConnected) opener.focus({preventScroll:true});
    };
  },[]);
  return <dialog ref={ref} aria-label={title} className="m8-confirm identity-form"
    onCancel={event=>{event.preventDefault();if(!busy)cancel();}}>
    <h3>{title}</h3>{children}
  </dialog>;
}

export function LifecycleStatus({label}:{label:string}):ReactElement {
  return <Status tone={label==="Active"?"verified":label==="Disabled"?"neutral":"warning"}>{label}</Status>;
}

export function denied(error:unknown):boolean {
  return error instanceof ApiError && [401,403].includes(error.status);
}

export function ReadFailure({title,error,root,updated,retry}:{
  title:string;error:Error;root?:string;updated?:number;retry:()=>void;
}):ReactElement {
  const restricted=denied(error);
  const stale=!restricted && !!updated;
  return <Message kind={stale?"stale":"error"} title={restricted?"Access unavailable":title} retry={retry}>
    {root&&<strong>{root} · </strong>}
    {restricted?"Check your root assignment or sign in again.":error.message}
    {stale&&<p>Last retrieved {new Date(updated).toLocaleString()}. Current state is unverified.</p>}
  </Message>;
}
