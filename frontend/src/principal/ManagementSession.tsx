import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect, useMemo, useState, type FormEvent, type ReactElement, type ReactNode } from "react";
import { createApiClient, type ApiClient } from "../api/client";
import { Portal } from "../portal/Portal";
import { Lifecycle } from "./Lifecycle";
import { PrincipalContext } from "./PrincipalContext";

type Root = { id: string; path: string };
type Teams = Record<string, Record<string, string>>;
type Assignment = {root_id: string; role: string; team_ids: string[]};
import {LoginEvidence, LoginProtection, type Protection} from "./LoginProtection";
type Account = Protection & { assignments?: Assignment[]; version?: string; teams?: Teams; id: string; is_active: boolean; username: string; roots: Root[] };
type Login = Account & {
  principal_type: "superuser" | "administrative_user" | "end_user";
  csrf_token: string;
  must_change: boolean;
};
const baseUrl = import.meta.env.VITE_API_BASE_URL || (import.meta.env.PROD ? "/backend" : "");

export function ManagementSession({ children, portal = false, onRootChange }: { children: ReactNode; portal?: boolean; onRootChange?:()=>void }): ReactElement {
  const cache = useQueryClient();
  const [session, setSession] = useState<Login | null>();
  const [teamId, selectTeam] = useState("");
  const [selected, select] = useState("");
  const [change, setChange] = useState(false);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const rootId = portal ? undefined : selected || session?.roots[0]?.id;
  function clear(): void {
    setSession(null);
    setChange(false);
    selectTeam("");
    select("");
    cache.clear();
  }
  const administrativeRole=session?.assignments?.find(a=>a.root_id===rootId)?.role;
  const scopedClient=useMemo(()=>createApiClient({
    baseUrl,csrfToken:session?.csrf_token,rootId,teamId,onUnauthorized:clear,
    readOnly:administrativeRole==="read_only_auditor"
  }),[session,rootId,teamId,administrativeRole]);
  const client = useMemo(() => createApiClient({
    baseUrl, csrfToken: session?.csrf_token, rootId, teamId, onUnauthorized: clear
  }), [session, rootId, teamId]);
  useEffect(() => {
    let active = true;
    createApiClient({baseUrl}).request<Login>("/auth/session")
      .then(data => { if (active) setSession(data); })
      .catch(() => { if (active) setSession(null); });
    return () => { active = false; };
  }, []);

  async function submit(event: FormEvent<HTMLFormElement>): Promise<void> {
    event.preventDefault();
    const { confirmation, ...data } = Object.fromEntries(new FormData(event.currentTarget));
    if (session && data.password !== confirmation) {
      setError("New passwords do not match. Enter the same password in both fields.");
      return;
    }
    setBusy(true);
    setError("");
    try {
      if (session) {
        await client.request("/auth/password", {method: "POST", body: data});
        clear();
        setError("Password updated. Sign in again.");
      } else {
        const result = await client.request<Login>("/auth/login", {
          method: "POST", body: {...data, plane: portal ? "portal" : "management"}
        });
        setSession(result);
      }
    } catch (e) { setError(String(e)); }
    finally { setBusy(false); }
  }
  if (session === undefined) return <p>Checking session…</p>;
  const logout = <button onClick={async () => {
    try { await client.request("/auth/logout", {method: "POST"}); clear(); setError(""); }
    catch (e) { setError(String(e)); }
  }}>Sign out</button>;
  if (session && (session.principal_type === "end_user") !== portal) return <main className="summary-panel">
    <p>Sign out to switch accounts, or return to your <a href={portal ? "/" : "/portal"}>{portal ? "management console" : "SFTP portal"}</a>.</p>
    {logout}{error && <p role="alert">{error}</p>}
  </main>;
  if (!session || session.must_change || change) return (
    <main className="identity-form summary-panel" style={{ maxWidth: 430, margin: "10vh auto", padding: 32 }}>
      <p className="eyebrow">{portal ? "SFTP access portal" : "SFTP Access Manager"}</p>
      <h1>{session ? "Change password" : portal ? "End-user sign in" : "Management sign in"}</h1>
      {portal && !session && <p>Sign in with your personal account to manage your SFTP keys.</p>}
      <form className={session ? undefined : "sign-in"} key={session?.id} onSubmit={submit} style={{display:"grid", gap:16}}>
        {session ? <label>Current password <input type="password" autoComplete="current-password" name="current_password" required /></label>
          : <label>Username <input name="username" autoComplete="username" required /></label>}
        <label>{session ? "New password (15–256 characters)" : "Password"} <input type="password" name="password"
          autoComplete={session ? "new-password" : "current-password"} minLength={session ? 15 : 1} maxLength={256} required /></label>
        {session && <label>Confirm new password <input type="password" name="confirmation"
          autoComplete="new-password" minLength={15} maxLength={256} required /></label>}
        <button disabled={busy}>{session ? "Save password" : "Sign in"}</button>
      </form>
      {session && logout}
      {error && <p role="status">{error}</p>}
    </main>
  );
  if (portal) return <Portal client={client} username={session.username} logout={logout}
    error={error} changePassword={() => {setError(""); setChange(true);}}/>;

  const admin = session.principal_type === "administrative_user";
  return <>
    <header className={"top-bar session-bar"+(admin && rootId?" management-session":"")}>
      <strong>{session.username}</strong>
      {admin && <label>SFTP root <select value={rootId} onChange={event => {
        void cache.cancelQueries();
        cache.clear();
        selectTeam("");
        select(event.target.value);
        onRootChange?.();
      }}>{session.roots.map(r => <option value={r.id} key={r.id}>{r.path}</option>)}</select></label>}
      {admin && <span>{roles[administrativeRole ?? ""]}</span>}
      <button onClick={() => {setError(""); setChange(true);}}>Change password</button>
      {logout}
      {error && <span role="alert">{error}</span>}
    </header>
    {!admin ? <Delegation client={client} roots={session.roots} teams={session.teams ?? {}} /> :
      !rootId ? <p>No roots assigned.</p> :
      <PrincipalContext.Provider key={rootId} value={{
        administratorId: session.id, administrativeRole, teamId, selectTeam, rootPath:session.roots.find(r=>r.id===rootId)?.path, apiClient: scopedClient, apiBaseUrl: baseUrl, selectedUsername: session.username, principalKind: session.principal_type,
        principalSource: "session", principalMode: "auto", setPrincipalMode: () => {}, setSelectedUsername: () => {},
        currentPrincipal: null, isLoadingPrincipal: false, principalError: null
      }}>{children}</PrincipalContext.Provider>}
  </>;
}

const roles: Record<string, string> = {
  read_only_auditor: "Read-only auditor",
  access_manager: "Access manager",
  approval_operator: "Approval operator",
  platform_admin: "Platform administrator"
};

function RootChoice({root, current, teams}: {root: Root; current?: Assignment; teams: Record<string, string>}): ReactElement {
  const [checked, check] = useState(Boolean(current));
  const [role, choose] = useState(current?.role ?? "read_only_auditor");
  return <div style={{marginBlock:12}}>
    <label><input type="checkbox" name="root" value={root.id} checked={checked}
      onChange={event => check(event.target.checked)} /> {root.path}</label>
    {checked && <div style={{paddingInlineStart:24}}>
      <label>Role for {root.path} * <select name={"role-"+root.id} value={role} onChange={e => choose(e.target.value)}>
        {Object.entries(roles).map(([id, title]) => <option key={id} value={id}>{title}</option>)}
      </select></label>
      <p>{role === "platform_admin" ? "Full authority across this root, including team management." :
        role === "access_manager" ? Object.keys(teams).length ? "Manage access for assigned teams. Select a team to manage its resources." :
          "No teams yet. Access management applies across this root until the first team is created." :
        role === "approval_operator" ? "Review and decide eligible jobs across this root." :
          "View records without making changes."}</p>
      {Object.keys(teams).length > 0 && <fieldset><legend>Teams (optional)</legend>
        {Object.entries(teams).map(([id, name]) => <label key={id}>
          <input type="checkbox" name={"team-"+root.id} value={id} defaultChecked={current?.team_ids.includes(id)}/> {name}
        </label>)}
      </fieldset>}
    </div>}
  </div>;
}

function Delegation({client, roots, teams}: {client: ApiClient; roots: Root[]; teams: Teams}): ReactElement {
  const path = "/identity/administrators";
  const admins = useQuery({queryKey: ["delegates"], queryFn: () => client.request<Account[]>(path)});
  const [status, report] = useState("");
  const [busy, setBusy] = useState(false);
  const [generation, resetForm] = useState(0);
  async function save(event: FormEvent<HTMLFormElement>, account?: Account, reset = false): Promise<void> {
    event.preventDefault();
    const form = event.currentTarget;
    const data = new FormData(form);
    const root_ids = data.getAll("root");
    if (!reset && !root_ids.length) return report("Select at least one SFTP root.");
    const assignments = root_ids.map(id => ({root_id:id, role:data.get("role-"+id), team_ids:data.getAll("team-"+id)}));
    const password = data.get("password");
    setBusy(true);
    report("");
    try {
      await client.request(account ? path + "/" + account.id + (reset ? "/reset" : "/roots") : path, {
        method: !account || reset ? "POST" : "PUT",
        body: !account ? {username: data.get("username"), password, root_ids, assignments} : reset ? {password} : {root_ids, assignments, version:account.version}
      });
      if (!account) resetForm(value => value + 1);
      if (reset) form.reset();
      await admins.refetch();
      report(reset ? "Temporary password set." : "Administrator saved.");
    } catch (e) { report(String(e)); }
    finally { setBusy(false); }
  }
  const choices = (account?: Account) => <fieldset><legend>Assigned SFTP roots</legend>
    {roots.map(root => <RootChoice key={root.id} root={root} teams={teams[root.id] ?? {}}
      current={account?.assignments?.find(a => a.root_id === root.id)} />)}
  </fieldset>;
  const password = <label>Temporary password <input type="password" required name="password" autoComplete="new-password" minLength={15} maxLength={256}/></label>;
  return <main className="content identity-form" style={{maxWidth:900, margin:"auto"}}>
    <h1>Administrators</h1>
    <form key={generation} className="summary-panel" onSubmit={event => save(event)}>
      <h2>New administrator</h2>
      <label>Username <input required name="username" autoComplete="off" /></label> {password}
      {choices()}
      <button disabled={busy}>Create administrator</button>
    </form>
    <p role="status">{admins.error ? String(admins.error) : status}</p>
    <LoginEvidence client={client}/>
    {admins.data?.map(account => <section className="summary-panel" key={account.id + account.version}>
      <h2>{account.username} · {account.is_active ? "Active" : "Disabled"}</h2>
      <LoginProtection account={account} client={client} path={path+"/"+account.id} refresh={()=>admins.refetch()}/>
      <Lifecycle client={client} kind="administrator" path={path+"/"+account.id+"/lifecycle"}
        active={account.is_active} name={account.username}
        refresh={async () => { await admins.refetch(); report("Administrator updated."); }} />
      {!account.version ? <p role="alert">Unsupported assignments. Review before changing access.</p> :
        account.assignments?.some(a => a.team_ids.some(id => !teams[a.root_id]?.[id])) ?
          <p role="alert">Team list changed. Reload before editing.</p> :
          <form onSubmit={event => save(event, account)}>{choices(account)}
            <p>Changes sign this administrator out of all sessions.</p>
            <button disabled={busy}>Save roles and teams</button>
          </form>}
      <form onSubmit={event => save(event, account, true)}>{password} <button disabled={busy}>Reset password</button></form>
    </section>)}
  </main>;
}
