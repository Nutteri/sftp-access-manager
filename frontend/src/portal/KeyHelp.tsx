import { useRef, useState, type ReactElement } from "react";

export function permissionCommands(username: string): [string,string] | null {
  if (!/^[a-zA-Z0-9_-]+$/.test(username)) return null;
  const file = "sftp-" + username + ".key";
  return [`& {
  $ErrorActionPreference = 'Stop'
  $key = Get-Item -LiteralPath '.\\${file}'
  if ($key -isnot [IO.FileInfo] -or ($key.Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw 'Expected a regular file' }
  $sid = [Security.Principal.WindowsIdentity]::GetCurrent().User
  $type = [Security.Principal.SecurityIdentifier]
  $acl = Get-Acl -LiteralPath $key.FullName
  if ($acl.GetOwner($type) -ne $sid) { throw 'You must own this key' }
  $acl.SetAccessRuleProtection($true, $false)
  foreach ($ace in $acl.GetAccessRules($true, $false, $type)) {
    $acl.PurgeAccessRules($ace.IdentityReference)
  }
  $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($sid, 'FullControl', 'Allow'))
  Set-Acl -LiteralPath $key.FullName -AclObject $acl
  $check = Get-Acl -LiteralPath $key.FullName
  $rules = $check.GetAccessRules($true, $true, $type)
  if (!$check.AreAccessRulesProtected -or $check.GetOwner($type) -ne $sid -or $rules.Count -ne 1 -or $rules[0].IdentityReference -ne $sid -or $rules[0].AccessControlType -ne 'Allow') { throw 'Check key permissions' }
  'Verified access for your account only'
}`, "chmod 600 './" + file + "'"];
}

function Command({text}: {text:string}): ReactElement {
  const [message,setMessage] = useState("");
  async function copy(): Promise<void> {
    try { await navigator.clipboard.writeText(text); setMessage("Copied"); }
    catch { setMessage("Select and copy the command below."); }
  }
  return <><button type="button" onClick={() => void copy()}>Copy command</button>
    <span role="status"> {message}</span><pre>{text}</pre></>;
}

export function KeyHelp({accounts}: {accounts:string[]}): ReactElement {
  const modal = useRef<HTMLDialogElement>(null);
  const [selection,select] = useState("");
  const account = accounts.includes(selection) ? selection : accounts[0];
  const commands = account && permissionCommands(account);
  if (!commands) return <></>;
  return <><button type="button" onClick={() => modal.current?.showModal()}>Key permission help</button>
    <dialog ref={modal} className="key-help" aria-labelledby="key-help-title">
      <div className="portal-heading"><h2 id="key-help-title">Key permission help</h2>
        <button type="button" onClick={() => modal.current?.close()}>Close</button></div>
      {accounts.length > 1 && <label>SFTP account <select value={account} onChange={e => select(e.target.value)}>
        {accounts.map(name => <option key={name}>{name}</option>)}</select></label>}
      <p>Save the key in a private folder outside shared or synced locations. Open your terminal in that folder.
        Check that the file is named <strong>sftp-{account}.key</strong> before running a command. If the browser added a number, rename the new file without overwriting an existing key.</p>
      <p>If someone else could have copied the key, revoke it and request a replacement.</p>
      {["Windows","Linux","macOS"].map((os,i) => <details key={os+account}><summary>{os}</summary>
        <p>{i === 0 ? "Use PowerShell as the Windows user who will run SFTP. On NTFS this replaces file permissions, removes inherited access and verifies only your account is listed." :
          "Use Terminal as the file owner. This gives only you read and write access to the key. Check for additional access lists with ls -le on macOS or getfacl on Linux."}</p>
        <Command text={commands[i===0 ? 0 : 1]}/>
      </details>)}
    </dialog></>;
}
