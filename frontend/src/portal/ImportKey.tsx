import {useState, type FormEvent, type ReactElement} from "react";
import type {ApiClient} from "../api/client";

type Preview = {algorithm:string; fingerprint:string; challenge:string};
type Props = {client:ApiClient; path:string; previous:string|null; name:string;
  cancel:()=>void; complete:()=>Promise<void>};

export function ImportKey({client,path,previous,name,cancel,complete}:Props):ReactElement {
  const [value,setValue] = useState("");
  const [preview,setPreview] = useState<Preview>();
  const [signature,setSignature] = useState("");
  const [error,fail] = useState("");
  const [busy,setBusy] = useState(false);
  function change(text:string):void {
    setPreview(undefined);
    setSignature("");
    fail("");
    if (/PRIVATE KEY/i.test(text) || new TextEncoder().encode(text).length > 4096) {
      setValue("");
      fail("Use a public key only, up to 4096 bytes.");
    } else setValue(text);
  }
  async function load(file?:File):Promise<void> {
    if (!file) return;
    if (file.size > 4096 || !file.name.toLowerCase().endsWith(".pub")) {
      change("");
      fail("Choose a .pub file up to 4096 bytes.");
      return;
    }
    setBusy(true);
    try { change(await file.text()); }
    catch { change(""); fail("Unable to read this file."); }
    finally { setBusy(false); }
  }
  async function loadSignature(file?:File):Promise<void> {
    setSignature("");
    fail("");
    if (!file) return;
    setBusy(true);
    try {
      if (!file.name.endsWith(".sig") || file.size > 4096) throw new Error();
      const text = (await file.text()).trim();
      if (!/^-----BEGIN SSH SIGNATURE-----\r?\n[A-Za-z0-9+/=\r\n]+\r?\n-----END SSH SIGNATURE-----$/.test(text)) throw new Error();
      setSignature(text);
    } catch { fail("Select the .sig file created by ssh-keygen."); }
    finally { setBusy(false); }
  }
  async function submit(event:FormEvent<HTMLFormElement>):Promise<void> {
    event.preventDefault();
    if (busy || (preview && !signature)) return;
    const form = event.currentTarget;
    setBusy(true);
    fail("");
    try {
      if (!preview) {
        setSignature("");
        setPreview(await client.request<Preview>(path+"/validate",{method:"POST",body:{public_key:value}}));
      } else {
        const password = new FormData(form).get("password");
        form.reset();
        await client.request(path+"/import",{method:"POST",body:{public_key:value,password,previous,
          challenge:preview.challenge,signature}});
        await complete();
      }
    } catch (e) { fail(String(e)); setPreview(undefined); }
    finally { setBusy(false); }
  }
  return <form onSubmit={submit}>
    <p>Paste one Ed25519 or RSA (3072–8192 bit) public key, or choose its .pub file. Never submit your private key.</p>
    <label>SSH public key *<textarea required rows={4} disabled={busy} value={value}
      autoComplete="off" spellCheck={false} onChange={e=>change(e.target.value)}/></label>
    <label>Choose .pub file<input type="file" accept=".pub" disabled={busy}
      onChange={e=>{void load(e.target.files?.[0]); e.target.value="";}}/></label>
    {preview && <>
      <p role="status">{preview.algorithm} · Check this fingerprint against your local key.</p>
      <code className="command">{preview.fingerprint}</code>
      <p>Prove you own the key for {name}. <a download="sftp-challenge.txt"
        href={"data:text/plain;charset=utf-8,"+encodeURIComponent(preview.challenge)}>Download challenge</a> (valid for 5 minutes).</p>
      <p>In the download folder, run this command with the path to your private key. Keep the key on your device.</p>
      <code className="command">ssh-keygen -Y sign -f "PATH_TO_PRIVATE_KEY" -n sftp-manager-enrollment sftp-challenge.txt</code>
      <label>Signed challenge (.sig) *<input type="file" accept=".sig" disabled={busy}
        onChange={e=>{void loadSignature(e.target.files?.[0]);}}/></label>
      {previous && <p>The previous key may still work until removal is enforced. Enforcement disconnects all transfers for {name}. Other valid keys can reconnect. Any unused download is cancelled.</p>}
      <label>Confirm your portal password *<input name="password" type="password" required autoComplete="current-password"/></label>
    </>}
    {error && <p role="alert">{error}</p>}
    <div className="portal-actions"><button className="portal-primary" disabled={busy || (!!preview && !signature)}>
      {preview ? "Confirm and enroll" : "Validate key"}</button>
      <button type="button" disabled={busy} onClick={cancel}>Cancel</button></div>
  </form>;
}
