import {ImportKey} from "./ImportKey";
import { KeyHelp } from "./KeyHelp";
import { Fingerprint } from "../components/Fingerprint";
import { useQuery } from "@tanstack/react-query";
import { useState, type FormEvent, type ReactElement } from "react";
import type { ApiClient } from "../api/client";
import "./portal.css";

const states = {
  imported:"Key imported", none: "No key", pending: "Awaiting provisioning", failed: "Provisioning failed",
  ready: "Ready to download", downloaded: "Key Downloaded", expired: "Expired",
  revoked: "Revoked", unavailable: "Access unavailable", host_changed: "Rotation required"
};
type Account = {
  access: string; awaiting_approval: boolean;
  folders: {path:string; permission:string; changes_at:string | null}[];
  provisioning_policy?: "generate" | "import" | "choice";
  enrollment_policy: "automatic" | "manual";
  id: string; username: string; expires_at: string | null; key_id: string | null;
  fingerprint: string | null; status: keyof typeof states; issued_at: string | null;
  downloaded_at: string | null; key_expires_at: string | null; removal_status: string | null;
};
type Overview = {
  username: string; display_name: string | null; email: string | null;
  host: string | null; host_fingerprints?: string[]; port: number; key_days: number; targets: Account[];
  activity: {timestamp: string; event: string; account: string; fingerprint: string}[];
};
type Props = { client: ApiClient; username: string; logout: ReactElement; error: string; changePassword: () => void };
type Mode = "import" | "issue" | "download" | "revoke" | "";
const date = (value: string) => new Date(value).toLocaleString();

export function Portal({client, username, logout, error, changePassword}: Props): ReactElement {
  const overview = useQuery({queryKey:["portal", username], queryFn: () => client.request<Overview>("/api/portal/me"),
    retry:false, refetchOnWindowFocus:true,
    refetchInterval: query => !query.state.error && query.state.dataUpdateCount < 60 && query.state.data?.targets.some(t => t.status === "pending" || t.access === "provisioning" || ["pending","removing","delayed"].includes(t.removal_status ?? "")) ? 5000 : false});
  const data = overview.data;
  return <div className="portal">
    <header><div><strong>SFTP access portal</strong><span>{username}</span>
      <button onClick={changePassword}>Change password</button>{logout}</div></header>
    <main>
      <div className="portal-heading"><div><p className="eyebrow">Personal access</p><h1>My SFTP accounts</h1></div>
        <div className="portal-actions">{data && <KeyHelp accounts={data.targets.map(t => t.username)}/>}
          <button onClick={() => void overview.refetch()} disabled={overview.isFetching}>Refresh</button></div></div>
      {(overview.error || error) && <p role="alert">{String(overview.error || error)}</p>}
      {overview.isLoading && <p>Loading accounts...</p>}
      {data && !overview.error && <>
        {data.targets.some(t => !["downloaded","imported"].includes(t.status) && (t.provisioning_policy ?? "generate")==="generate") && <p>Request a key, save it once, then connect with your SFTP client. Anyone with the file can use it. Keep it private.</p>}
        {!data.host && <p role="alert">Your administrator needs to configure the SFTP server.</p>}
        {data.targets.length === 0 && <p className="portal-card">No accounts assigned. Contact your administrator for access.</p>}
        {data.targets.map(target => <Target key={target.id} target={target} client={client} data={data}
          refresh={async () => {await overview.refetch();}}/>)}
        <details className="portal-card"><summary>Recent key activity</summary>
          {!data.activity.length && <span>No key activity yet.</span>}
          {data.activity.map((e,i) => <div className="portal-event" key={i}>
            <strong>{e.account}</strong><span>Key {e.event.replace(/^portal_/, "")}</span>
            <time>{date(e.timestamp)}</time><Fingerprint value={e.fingerprint}/>
          </div>)}
        </details>
        <details className="portal-card"><summary>My profile</summary>
          <strong>{data.display_name || data.username}</strong> {data.email && <span>{data.email}</span>}
          <p>Portal username: {data.username}</p>
        </details>
      </>}
    </main>
  </div>;
}

function Target({client, target: t, data, refresh}: {
  client: ApiClient; target: Account; data: Overview; refresh: () => Promise<void>;
}): ReactElement {
  const [selection, select] = useState<{action: Mode; version: string}>();
  const version = JSON.stringify([t.key_id, t.status, data.host, data.port, t.enrollment_policy, t.provisioning_policy]);
  const mode = selection?.version === version ? selection.action : "";
  const [receipt, setReceipt] = useState<{id:string; proof:string}>();
  const proof = receipt && receipt.id === t.key_id ? receipt.proof : undefined;
  const [copy, setCopy] = useState("");
  const [busy, setBusy] = useState(false);
  const [message, report] = useState("");
  const [error, fail] = useState("");
  const method = t.provisioning_policy ?? "generate";
  const name = t.status==="imported" ? "PATH_TO_PRIVATE_KEY" : "sftp-" + t.username + ".key";
  const canIssue = !!data.host && t.status !== "unavailable";
  const issueLabel = method==="choice" ? (t.key_id ? "Rotate with generated key" : "Generate and download key") : t.key_id ? "Rotate key" : "Request key";
  const command = "sftp -i " + name + " -P " + data.port + " -o IdentitiesOnly=yes " + t.username + "@" + data.host;
  async function copyCommand(): Promise<void> {
    try {
      await navigator.clipboard.writeText(command);
      setCopy("Command copied");
    } catch { setCopy("Select the command above and copy it manually."); }
  }
  function choose(action: Mode): void { select({action, version}); fail(""); report(""); }
  async function submit(event: FormEvent<HTMLFormElement>): Promise<void> {
    event.preventDefault();
    if (busy) return;
    const form = event.currentTarget;
    const fields = new FormData(form);
    const path = "/api/portal/targets/" + t.id + "/keys";
    setBusy(true);
    fail("");
    try {
      if (mode === "issue") {
        const issued = await client.request<{key_id:string; confirmation:string}>(path, {method:"POST", body:{
          password:fields.get("password"), previous:t.key_id}});
        setReceipt({id:issued.key_id, proof:issued.confirmation});
        window.setTimeout(() => setReceipt(current => current?.id === issued.key_id ? undefined : current), 300000);
        report(t.key_id ? "Rotation submitted. Check the previous key removal status above." :
          "Key requested. Check progress below.");
      } else if (mode === "download") {
        const file = await client.request<Blob>(path + "/" + t.key_id + "/download",
          {method:"POST", body:proof ? {confirmation:proof} : {password:fields.get("password")}});
        setReceipt(undefined);
        if (!(file instanceof Blob) || !file.size) throw Error("No key file received. Refresh to check its status.");
        const href = URL.createObjectURL(file);
        const link = document.createElement("a");
        link.href = href;
        link.download = name;
        document.body.appendChild(link);
        link.click();
        link.remove();
        window.setTimeout(() => URL.revokeObjectURL(href), 30000);
        report("Download started. Move the file to a private location and restrict access to your user.");
      } else if (mode === "revoke") {
        await client.request(path + "/" + t.key_id + "/revoke", {method:"POST", body:{confirm:fields.get("confirm")}});
        setReceipt(undefined);
        report("Revocation submitted. Check the removal status above.");
      }
      form.reset();
      select(undefined);
      await refresh();
    } catch (e) {
      form.reset();
      if (mode === "download") setReceipt(undefined);
      fail(String(e));
      await refresh();
    }
    finally { setBusy(false); }
  }
  return <article className="portal-card">
    <div className="portal-heading"><h2>{t.username}</h2><strong className={"portal-state " + t.status}>{t.status === "revoked" && t.removal_status !== "applied" ? (t.removal_status === "failed" ? "Removal failed" : "Revocation requested") : states[t.status]}</strong></div>
    <dl><div><dt>Server</dt><dd>{data.host || "Unconfigured"}</dd></div>
      <div><dt>Port</dt><dd>{data.port}</dd></div><div><dt>Target username</dt><dd>{t.username}</dd></div>
      <div><dt>Access expires</dt><dd>{t.expires_at ? date(t.expires_at) : "No scheduled expiry"}</dd></div>
    </dl>
    <div aria-live="polite">
      {t.status === "none" && <p>{t.enrollment_policy === "manual"
        ? "Set up your personal key. An administrator must approve installation."
        : "Set up your personal key. Your public key will be installed automatically."}</p>}
      {t.status === "pending" && <p>{t.awaiting_approval ? "Waiting for administrator approval." : "Installing your public key."} Use Refresh to check again.</p>}
      {t.status === "ready" && <p>Your public key is installed. Save the private key now. There is no second download.</p>}
      {t.status === "failed" && <p role="alert">Installation failed. Contact your administrator before retrying.</p>}
      {t.status === "unavailable" && <p>{t.access === "provisioning" ? "Preparing your account. Check back shortly." :
        t.access === "expired" ? "Account access expired. Contact your administrator for renewal." :
        "Account access is unavailable. Contact your administrator."}</p>}
      {t.status === "host_changed" && <p>Rotate your key to use the current server and key format.</p>}
      {t.status === "expired" && <p>Your key expired. Replace it before connecting again.</p>}
      {t.status === "revoked" && t.removal_status === "applied" && <p>Request a new key if you still need access.</p>}
      {t.removal_status === "pending" && <p role="alert">Removal pending. A previous key may still work until host removal completes.</p>}
      {t.removal_status === "removing" && <p role="status">Removing key. Existing connections may still be active.</p>}
      {t.removal_status === "delayed" && <p role="alert">Removal has taken over 30 seconds. Access may still work. Contact your administrator.</p>}
      {t.removal_status === "failed" && <p role="alert">Key removal failed. Contact your administrator immediately. Access may still work.</p>}
      {t.removal_status === "applied" && <p>Key removal verified on the server.</p>}
    </div>
    {["downloaded","imported"].includes(t.status) && data.host && <details className="connection">
      <summary>Connect with SFTP</summary>
      {t.status==="imported" ? <p>Select the matching private key on your device. Replace PATH_TO_PRIVATE_KEY with its path.</p> :
      <p>Use the server, port and target username above. Choose private key authentication and select <code>{name}</code>. No passphrase is needed.</p>}
      {data.host_fingerprints?.length ? <>
        <strong>Check the server fingerprint before accepting the connection. Stop if none match.</strong>
        {data.host_fingerprints.map(value => <code className="command" key={value}>{value}</code>)}
      </> : <p>Confirm the server fingerprint with your administrator before connecting.</p>}
      <h3>OpenSSH and scheduled transfers</h3>
        <p>On Linux or macOS restrict the file to its owner (mode 600). Run from the directory containing the file.</p>
        <code className="command">{command}</code>
        <button onClick={() => void copyCommand()}>Copy command</button> <span role="status">{copy}</span>
        <p>Verify the host first. For unattended transfers keep host checking enabled and use the private file path in your transfer job. Update it after rotation.</p>
    </details>}
    <section className={["downloaded","imported"].includes(t.status) ? "key-actions" : undefined} aria-label="Key actions">
    {t.status === "downloaded" && <p><strong>One-time download used.</strong> Rotate if the file is lost. Revoke immediately if exposed.</p>}
    {!mode && <div className="portal-actions">
      {t.status === "ready" && <button className="portal-primary" onClick={() => choose("download")}>Download once</button>}
      {canIssue && t.status !== "pending" && method!=="generate" && <button className={t.key_id ? "" : "portal-primary"} onClick={()=>choose("import")}>{t.key_id ? "Rotate with imported key" : "Import public key"}</button>}
      {canIssue && method!=="import" && t.status !== "pending" && <button className={t.key_id ? "" : "portal-primary"} onClick={() => choose("issue")}>{issueLabel}</button>}
      {t.key_id && <button onClick={() => choose("revoke")}>Revoke key</button>}
    </div>}
    {mode==="import" && <ImportKey client={client} path={"/api/portal/targets/"+t.id+"/keys"}
      previous={t.key_id} name={t.username} cancel={()=>choose("")} complete={async()=>{
        setReceipt(undefined); choose(""); report("Public key submitted. Check installation status above."); await refresh();
      }}/>}
    {mode && mode!=="import" && <form onSubmit={submit}>
      {(mode === "revoke" || (mode === "issue" && t.key_id)) &&
        <p>The key may still work until removal is enforced. Enforcement disconnects all active transfers for {t.username}, including other users sharing the account. Other valid keys can reconnect. For urgent cutoff, contact your administrator immediately.</p>}
      {mode === "issue" && <>
        <p>Use your sign-in password to confirm your identity for five minutes. Your new RSA key lasts up to {data.key_days} days, limited by your access expiry. This file works without a passphrase. Store it where only your transfer account can read it.</p>
        {t.key_id && <p>Rotation immediately cancels any unclaimed download and queues removal of the previous public key. Access may be interrupted.</p>}
      </>}
      {mode === "download" && <p>You can download this file only once. If the transfer fails, rotate your key.</p>}
      {mode === "revoke" ? <label>Type {t.username} to revoke this key *<input name="confirm" required autoComplete="off"/></label>
        : mode === "download" && proof ? <p>Identity confirmed for this download.</p>
        : <label>Confirm your portal password<span aria-hidden="true"> *</span><input aria-label="Confirm your portal password" name="password" type="password" required autoComplete="current-password"/></label>}
      <div className="portal-actions"><button className="portal-primary" disabled={busy}>
        {mode === "issue" ? issueLabel : mode === "download" ? "Save key file" : "Confirm revocation"}</button>
        <button type="button" disabled={busy} onClick={() => choose("")}>Cancel</button></div>
    </form>}
    {message && <p role="status">{message}</p>}
    {error && <p role="alert">{error}</p>}
    </section>
    {t.access === "active" && <section className="folders"><h3>Assigned folders</h3>
      {!t.folders.length && <p>No folders assigned. Contact your administrator.</p>}
      {t.folders.map(folder => <div className="portal-heading" key={folder.path}>
        <code>{folder.path}</code><strong>{folder.permission === "write" ? "Read and write" : "Read only"}</strong>
        {folder.changes_at && <span>Rights change {date(folder.changes_at)}</span>}
      </div>)}
      {!!t.folders.length && <small>Paths start at your SFTP home. These are assigned permissions. Server changes may still be pending.</small>}
    </section>}
    {(t.fingerprint || t.key_expires_at || t.issued_at || t.downloaded_at) && <details><summary>Key details</summary>
      {t.fingerprint && <p>Personal key fingerprint <Fingerprint value={t.fingerprint}/></p>}
      {t.issued_at && <p>Issued {date(t.issued_at)}</p>}
      {t.downloaded_at && <p>Downloaded {date(t.downloaded_at)}</p>}
      {t.key_id && t.key_expires_at && <p>Key expires {date(t.key_expires_at)}
        {["downloaded","imported","ready"].includes(t.status) && Date.parse(t.key_expires_at) - Date.now() <= 7 * 86400000 &&
          <strong> · Expires soon. Plan a rotation and update scheduled transfers.</strong>}</p>}
    </details>}
  </article>;
}
