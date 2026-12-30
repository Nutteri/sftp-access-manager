import type { ReactElement } from "react";
import { Link, useLocation } from "react-router-dom";
import { usePrincipal, type PrincipalKind } from "../principal/PrincipalContext";

const icons=['M3 12h4l3-8 4 16 3-8h4','M12 3 2 21h20L12 3ZM12 10v4m0 3v1','M4 4h16v16H4ZM7 14l3-4 3 3 4-6','M3 4h7v7H3ZM14 4h7v7h-7ZM3 15h7v5H3ZM14 15h7v5h-7Z','M16 8a4 4 0 1 1-8 0 4 4 0 1 1 8 0ZM4 21a8 7 0 0 1 16 0','M3 4h18v13H3ZM12 17v4m-5 0h10M7 9h3','M2 6h8l2 2h10v12H2ZM2 6V4h7l2 2','M12 3 4 6v6q0 6 8 10 8-4 8-10V6ZM9 12l2 2 4-5','M14 10a6 6 0 1 1-4-4l1 1 5-5h6v5h-4v3h-4Z','M5 4h14v17H5ZM9 2h6v4H9Zm0 9h6m-6 5h4','M3 12l6 6L21 5','M12 5v14M5 12h14','M3 4h7v6H3Zm11 10h7v6h-7ZM6 10v7h8','M4 3h16v18H4ZM8 8h8m-8 4h8m-8 4h5','M12 2v4m0 12v4M2 12h4m12 0h4M5 5l3 3m8 8 3 3M5 19l3-3m8-8 3-3M17 12a5 5 0 1 1-10 0 5 5 0 1 1 10 0'];

type Item = readonly [to:string, label:string, icon:number];
const sections: [string, Item[]][] = [
  ["Monitor", [["/control","Control center",0],["/findings","Findings",1],["/resource-health","Resource health",2]]],
  ["Access", [["/access","Access overview",3],["/people","End users",4],["/users","Target accounts",5],
    ["/folders","Folders",6],["/roles","Roles",7],["/grants","Grants",8]]],
  ["Changes", [["/onboarding","Access requests",9],["/approvals","Approvals",10],
    ["/create-end-user","Create end user",11],["/create-target-account","Create target account",11],
    ["/create-folder","Create folder",11],["/create-role","Create role",11],["/create-grant","Create grant",11],
    ["/jobs","Jobs & workflows",12]]],
  ["Audit", [["/audit?view=Access","Access",13],["/audit?view=Configuration","Configuration",13],
    ["/audit?view=Administrative","Administrative",13]]],
  ["Administration", [["/ownership","Ownership",4],["/policies","Policies",7],["/system-health","System health",14]]]
];
const legacy: Item[] = [["/admin/principals","Principals",4],["/admin/roles","Admin roles",7],
  ["/admin/scopes","Scopes",3],["/admin/assignments","Assignments",9]];

export function useCanManage(scope:"resources"|"keys"="resources"):boolean {
  const {administrativeRole:role,principalSource}=usePrincipal();
  return (!role && principalSource!=="session") || role==="platform_admin" || (scope==="resources" && role==="access_manager");
}

export function visibleRoute(path:string,role?:string): boolean {
  const section="/"+path.split(/[/?]/)[1].toLowerCase();
  if (!role || role==="platform_admin") return true;
  if (role==="approval_operator") return ["/approvals","/jobs"].includes(section);
  if (role==="read_only_auditor") return !section.startsWith("/create-") && !["/onboarding","/approvals"].includes(section);
  if (role==="access_manager") return !["/approvals","/audit","/dashboard","/readiness","/system-health"].includes(section);
  return false;
}

export function SymbolIcon({index}:{index:number}):ReactElement {
  return <svg width="17" height="17" aria-hidden="true" viewBox="0 0 24 24" fill="none" stroke="currentColor"
    strokeWidth="1.75" strokeLinecap="round" strokeLinejoin="round"><path d={icons[index]}/></svg>;
}

export function Navigation({principalKind,administrativeRole}:{principalKind:PrincipalKind;administrativeRole?:string}):ReactElement {
  const {pathname,search}=useLocation();
  const view=new URLSearchParams(search).get("view");
  const path=pathname.toLowerCase().replace(/\/$/,"");
  const active=path==="/audit" ? "/audit?view="+(view??"") :
    path==="/workflows"?"/jobs":["/dashboard","/readiness"].includes(path)?"/system-health":"/"+path.split("/")[1];
  const groups:[string,Item[]][]=principalKind==="superuser"?[["Superuser",legacy]]:
    principalKind==="administrative_user"?sections:[];
  return <nav className="side-nav" aria-label="Application navigation">
    {groups.map(([heading,items])=>{
      const links=items.filter(([to])=>visibleRoute(to,administrativeRole));
      return links.length>0 && <div className="nav-group" key={heading}>
        <div className="nav-heading">{heading}</div>
        {links.map(([to,label,index])=><Link key={to} to={to} className={active===to?"active":undefined}
          aria-current={active===to?"page":undefined}><SymbolIcon index={index}/>{label}</Link>)}
      </div>;
    })}
  </nav>;
}
