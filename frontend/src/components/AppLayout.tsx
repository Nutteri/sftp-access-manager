import { useEffect, useState, useRef, type ReactElement } from "react";
import { Link, Navigate, Outlet, useLocation } from "react-router-dom";
import { useHealthCheck } from "../api/hooks";
import { usePrincipal } from "../principal/PrincipalContext";
import { CurrentPrincipalPanel } from "./CurrentPrincipalPanel";
import { Navigation, SymbolIcon, visibleRoute } from "./Navigation";
import { Status } from "./Foundation";

export function AppLayout():ReactElement {
  const {pathname,search}=useLocation();
  const {principalKind,administrativeRole:role,principalSource}=usePrincipal();
  const [open,setOpen]=useState(false);
  const trigger=useRef<HTMLButtonElement>(null);
  const drawer=useRef<HTMLDialogElement>(null);
  const main=useRef<HTMLElement>(null);
  const health=useHealthCheck();
  useEffect(()=>{ if(open) drawer.current?.showModal(); },[open]);
  useEffect(()=>{
    drawer.current?.close?.();
    main.current?.focus({preventScroll:true});
    if(window.scrollY) window.scrollTo(0,0);
  },[pathname]);
  const auditView=pathname==="/audit"?new URLSearchParams(search).get("view"):null;
  useEffect(()=>{
    if(auditView) main.current?.focus({preventScroll:true});
  },[auditView]);
  useEffect(()=>{
    const media=window.matchMedia?.("(min-width:851px)");
    const close=()=>drawer.current?.close?.();
    media?.addEventListener("change",close);
    return ()=>media?.removeEventListener("change",close);
  },[]);
  const navigation=<>
    <div className="brand"><SymbolIcon index={7}/>SFTP Manager</div>
    {!role && principalSource!=="session" && <CurrentPrincipalPanel/>}
    <Navigation administrativeRole={role} principalKind={principalKind}/>
  </>;
  const restricted=principalSource==="session" && !["platform_admin","approval_operator","access_manager","read_only_auditor"].includes(role??"");
  const jobs=["/jobs","/workflows"].includes(pathname);
  const readiness=["/system-health","/dashboard","/readiness"].includes(pathname);
  return <div className="app-shell m8">
    <a className="skip-content" href="#management-content">Skip to page content</a>
    <aside className="sidebar">{restricted?null:navigation}</aside>
    <dialog id="management-menu" onClose={()=>{
      setOpen(false);
      if(document.activeElement===document.body) trigger.current?.focus();
    }} className="mobile-nav" aria-label="Management menu" ref={drawer}
      onClick={e=>{if((e.target as Element).closest("a"))drawer.current?.close?.();}}>
      <button type="button" onClick={()=>drawer.current?.close?.()}>Close menu</button>
      {open && !restricted && navigation}
    </dialog>
    <main className="content" ref={main} tabIndex={-1}>
      <div className="mobile-tools"><button ref={trigger} type="button" aria-expanded={open} aria-controls="management-menu" aria-haspopup="dialog" onClick={()=>setOpen(true)}>☰ Menu</button></div>
      {!health.isSuccess && <Status tone={health.isError?"critical":"neutral"}>{health.isError?"API unavailable":"Checking API…"}</Status>}
      {restricted?<p role="alert">No active administrator assignment for this root.</p>:
        !visibleRoute(pathname,role)?<Navigate replace to={role==="approval_operator"?"/approvals":"/control"}/>:<>
          {jobs && visibleRoute("/workflows",role) && <nav className="sub-nav" aria-label="Operations">
            <Link to="/jobs" aria-current={pathname==="/jobs"?"page":undefined}>Job history</Link>
            <Link to="/workflows" aria-current={pathname==="/workflows"?"page":undefined}>Workflow overview</Link>
          </nav>}
          {readiness && <nav className="sub-nav" aria-label="System health">
            <Link to="/system-health" aria-current={pathname==="/system-health"?"page":undefined}>Service evidence</Link>
            <Link to="/readiness" aria-current={pathname==="/readiness"?"page":undefined}>Readiness checks</Link>
            <Link to="/dashboard" aria-current={pathname==="/dashboard"?"page":undefined}>Operational overview</Link>
          </nav>}
          <div id="management-content" tabIndex={-1}><Outlet/></div>
        </>}
    </main>
  </div>;
}
