import {ResourcePanel} from "../ResourcePanel";
import {ReviewBadge} from "../ControlCenter";
import { useCanManage } from "../../components/Navigation";
import { useCreation } from "./useCreation";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Link, useSearchParams } from "react-router-dom";
import type { BatchResult } from "../../api/grants";
import { BatchReceipt, Expiry, GrantBatch } from "./GrantBatch";
import { GrantManagement } from "./GrantManagement";
import { Fragment, useEffect, useState, type FormEvent, type ReactElement } from "react";

import { createPermissionGrant, listAccessRoles, listFolders, listPermissionGrants } from "../../api/operations";
import type { AccessRole, Folder, PermissionGrant, PermissionGrantCreate } from "../../api/types";
import { usePrincipal } from "../../principal/PrincipalContext";
import {
  DesiredStatePageFrame,
  EmptyBlock,
  ErrorBlock,
  InlineMutationError,
  LoadingBlock,
  folderLabel,
  roleLabel
} from "./DesiredStateShared";
import { desiredStateQueryKeys } from "./queryKeys";

const permissions: PermissionGrantCreate["permission"][] = ["read", "write"];

export function GrantsPage({creating=false}:{creating?:boolean}): ReactElement {
  const { apiClient,administrativeRole } = usePrincipal();
  const {cancel,created,successMessage} = useCreation("/grants");
  const queryClient = useQueryClient();
  const [params] = useSearchParams();
  const selected = params.get("folder");
  const focus=params.get("grant");
  const showCreateForm = creating || (!!selected && administrativeRole!=="read_only_auditor");
  const [jobId, setJobId] = useState<string | null>(null);
  const grantsQuery = useQuery({
    queryKey: desiredStateQueryKeys.grants,
    queryFn: () => listPermissionGrants(apiClient),
    refetchInterval: query => query.state.data?.some(grant => grant.expires_at) ? 30000 : false,
    retry: false
  });
  const rolesQuery = useQuery({
    queryKey: desiredStateQueryKeys.roles,
    queryFn: () => listAccessRoles(apiClient),
    retry: false
  });
  const foldersQuery = useQuery({
    queryKey: desiredStateQueryKeys.folders,
    queryFn: () => listFolders(apiClient),
    retry: false
  });
  const detail=grantsQuery.data?.find(g=>g.id===focus);
  const createMutation = useMutation({
    mutationFn: (payload: PermissionGrantCreate) => createPermissionGrant(apiClient, payload),
    onSuccess: async () => {
      setJobId(null);
      await queryClient.invalidateQueries({ queryKey: desiredStateQueryKeys.grants });
      created("Created permission grant.");
    }
  });

  return (
    <DesiredStatePageFrame
      title={showCreateForm?"Create grant":"Grants"}
      description="Manage role access to folders. Preview changes and check Linux enforcement before deleting a disabled grant."
    >
      {showCreateForm && (foldersQuery.error || rolesQuery.error) ? <ErrorBlock title="Grant options unavailable" error={(foldersQuery.error ?? rolesQuery.error)!}/> : showCreateForm ? (
        <GrantForm
          roles={(rolesQuery.data ?? []).filter(role => role.enabled !== false)}
          folders={(foldersQuery.data ?? []).filter(folder => folder.enabled !== false && !folder.retirement_job_id && (!selected || folder.id === selected))}
          loadingDependencies={rolesQuery.isLoading || foldersQuery.isLoading}
          busy={createMutation.isPending}
          onCancel={cancel}
          onSubmit={(payload) => createMutation.mutateAsync(payload)}
          error={createMutation.error}
        />
      ) : <>
      {jobId && <p className="success-message" role="status">Request recorded. <Link to={"/jobs/" + jobId}>Review job</Link></p>}
      {successMessage ? <p className="success-message" role="status">{successMessage}</p> : null}
      {grantsQuery.isLoading || rolesQuery.isLoading || foldersQuery.isLoading ? (
        <LoadingBlock label="Loading grants..." />
      ) : null}
      {grantsQuery.error !== null ? <ErrorBlock title="Grants unavailable" error={grantsQuery.error} /> : null}
      {focus&&<Link to="/grants">← All grants</Link>}
      {focus&&grantsQuery.data&&!detail&&<p>Grant unavailable.</p>}
      {detail&&<GrantDetail grant={detail} roles={rolesQuery.data??[]} folders={foldersQuery.data??[]} onResult={setJobId}/>}
      {!focus&&grantsQuery.data !== undefined && grantsQuery.data.length === 0 ? (
        <EmptyBlock title="No grants" detail="No permission grants were returned by the backend." />
      ) : null}
      {!focus&&grantsQuery.data !== undefined && grantsQuery.data.length > 0 ? (
        <GrantsTable grants={grantsQuery.data} roles={rolesQuery.data ?? []} folders={foldersQuery.data ?? []}
          onResult={id => { setJobId(id); }} />
      ) : null}
      </>}
    </DesiredStatePageFrame>
  );
}

function GrantForm({
  roles,
  folders,
  loadingDependencies,
  busy,
  onSubmit,
  onCancel,
  error
}: {
  roles: AccessRole[];
  folders: Folder[];
  loadingDependencies: boolean;
  busy: boolean;
  onSubmit: (payload: PermissionGrantCreate) => Promise<PermissionGrant>;
  onCancel: () => void;
  error: Error | null;
}): ReactElement {
  const [roleId, setRoleId] = useState(roles[0]?.id ?? "");
  const [folderId, setFolderId] = useState(folders[0]?.id ?? "");
  const [permission, setPermission] = useState<PermissionGrantCreate["permission"]>("read");
  const [recursive, setRecursive] = useState(false);
  const [expires, setExpires] = useState("");
  const [expiryReason, setExpiryReason] = useState("");
  const temporary = new Date(expires);
  const canSubmit = roles.some(role => role.id === roleId) && folders.some(folder => folder.id === folderId) &&
    (!expires || (temporary.valueOf() > Date.now() && expiryReason.trim().length > 0));

  useEffect(() => {
    if (roleId.length === 0 && roles.length > 0) {
      setRoleId(roles[0].id);
    }
    if (folderId.length === 0 && folders.length > 0) {
      setFolderId(folders[0].id);
    }
  }, [folderId.length, folders, roleId.length, roles]);

  async function submit(event: FormEvent<HTMLFormElement>): Promise<void> {
    event.preventDefault();
    if (canSubmit) {
      await onSubmit({
        role_id: roleId, folder_id: folderId, permission, recursive,
        ...(expires ? { expires_at: temporary.toISOString(), schedule_reason: expiryReason.trim() } : {})
      }).catch(() => undefined);
    }
  }

  return (
    <form className="form-panel" aria-label="Create permission grant" onSubmit={(event) => void submit(event)}>
      <div className="form-grid">
        <label>
          <span>Role</span>
          <select
            required value={roleId}
            onChange={(event) => setRoleId(event.target.value)}
            disabled={loadingDependencies || roles.length === 0}
          >
            {roles.length === 0 ? <option value="">No roles available</option> : null}
            {roles.map((role) => (
              <option key={role.id} value={role.id}>
                {role.name}
              </option>
            ))}
          </select>
        </label>
        <label>
          <span>Folder</span>
          <select
            required value={folderId}
            onChange={(event) => setFolderId(event.target.value)}
            disabled={loadingDependencies || folders.length < 2}
          >
            {folders.length === 0 ? <option value="">No folders available</option> : null}
            {folders.map((folder) => (
              <option key={folder.id} value={folder.id}>
                {folder.path}
              </option>
            ))}
          </select>
        </label>
        <label>
          <span data-default="Default read">Permission</span>
          <select required value={permission} onChange={(event) => setPermission(event.target.value as PermissionGrantCreate["permission"])}>
            {permissions.map((value) => (
              <option key={value} value={value}>
                {value === "read" ? "Read only" : "Read and write"}
              </option>
            ))}
          </select>
        </label>
        <p>Read (r-x) allows listing and traversal. Write (rwx) also allows creating, renaming and deleting entries.
          File permissions and other host restrictions still apply. Neither level grants administrative privileges.</p>
        <label>Expiration (optional, local time)
          <input type="datetime-local" value={expires} onChange={event => setExpires(event.target.value)} />
        </label>
        {expires && <label>Expiration reason
          <input required maxLength={512} value={expiryReason} onChange={event => setExpiryReason(event.target.value)} />
          <span>{temporary.valueOf() > Date.now() ? temporary.toUTCString() : "Choose a future time"}</span>
        </label>}
        <label className="checkbox-field">
          <input type="checkbox" checked={recursive} onChange={(event) => setRecursive(event.target.checked)} />
          <span>Recursive</span>
        </label>
      </div>
      <InlineMutationError error={error} />
      <div className="form-actions">
        <button className="primary-button" type="submit" disabled={busy || !canSubmit}>
          Create grant
        </button>
        <button className="secondary-button" type="button" disabled={busy} onClick={onCancel}>
          Cancel
        </button>
      </div>
    </form>
  );
}

function GrantsTable({
  grants,
  roles,
  folders,
  onResult
}: {
  onResult: (id: string | null) => void;
  grants: PermissionGrant[];
  roles: AccessRole[];
  folders: Folder[];
}): ReactElement {
  const [selected, setSelected] = useState<string | null>(null);
  const manage=useCanManage();
  const [picked, setPicked] = useState<string[]>([]);
  const [receipt, setReceipt] = useState<BatchResult | null>(null);
  const eligible = (grant: PermissionGrant) => grant.enabled !== false && grant.access_enabled !== false &&
    (!grant.expires_at || new Date(grant.expires_at).valueOf() > Date.now());
  const selection = grants.filter(grant => eligible(grant) && picked.includes(grant.id));
  return (
    <>
    {receipt && <BatchReceipt result={receipt} />}
    {!manage ? null : selection.length > 0 ? <GrantBatch
      key={JSON.stringify(selection)}
      grants={selection}
      clear={() => setPicked([])}
      complete={result => { setReceipt(result); setPicked([]); }}
    /> : <p>Select up to 100 active grants to disable them together or schedule expiration.</p>}
    <div className="table-wrap">
      <table className="data-table">
        <thead>
          <tr>
            <th>Select</th>
            <th>Role</th>
            <th>Folder</th>
            <th>Permission</th>
            <th>Recursive</th>
            <th>Expiration</th>
            <th>Management</th>
          </tr>
        </thead>
        <tbody>
          {grants.map((grant) => (
            <Fragment key={grant.id}>
            <tr>
              <td><input type="checkbox" checked={eligible(grant) && picked.includes(grant.id)}
                aria-label={["Select", roleLabel(grant.role_id, roles), folderLabel(grant.folder_id, folders), grant.permission].join(" ")}
                disabled={!manage || !eligible(grant) || (selection.length >= 100 && !picked.includes(grant.id))}
                onChange={event => {
                  const ids = selection.map(item => item.id);
                  setPicked(event.target.checked ? [...ids, grant.id] : ids.filter(id => id !== grant.id));
                  setReceipt(null); setSelected(null); onResult(null);
                }} /></td>
              <td><Link to={"/roles/"+grant.role_id}>{roleLabel(grant.role_id, roles)}</Link><ReviewBadge id={grant.role_id}/></td>
              <td><Link to={"/folders/"+grant.folder_id}>{folderLabel(grant.folder_id, folders)}</Link><ReviewBadge id={grant.folder_id}/></td>
              <td><Link to={"/grants?grant="+grant.id}>{grant.permission==="read"?"Read only":"Read and write"}</Link>{grant.enabled === false && " (disabled)"}</td>
              <td>{grant.recursive ? "yes" : "no"}</td>
              <td><Expiry grant={grant} /></td>
              <td><button disabled={!manage} className="secondary-button" aria-expanded={selected === grant.id}
                onClick={() => { setSelected(selected === grant.id ? null : grant.id); setPicked([]); setReceipt(null); onResult(null); }}>
                {selected === grant.id ? "Close" : "Manage"}
              </button></td>
            </tr>
            {selected === grant.id && <tr><td colSpan={7}>
              <GrantManagement key={grant.permission + String(grant.enabled)} grant={grant}
                onComplete={job => onResult(job.id)} />
            </td></tr>}
            </Fragment>
          ))}
        </tbody>
      </table>
    </div>
    </>
  );
}


function GrantDetail({grant,roles,folders,onResult}:{grant:PermissionGrant;roles:AccessRole[];folders:Folder[];onResult:(id:string)=>void}){
  const manage=useCanManage();
  return <>
    <div className="op-counts">
      <div>Role · <Link to={"/roles/"+grant.role_id}>{roleLabel(grant.role_id,roles)}</Link><ReviewBadge id={grant.role_id}/></div>
      <div>Folder · <Link to={"/folders/"+grant.folder_id}>{folderLabel(grant.folder_id,folders)}</Link><ReviewBadge id={grant.folder_id}/></div>
      <strong>{grant.permission==="read"?"Read only":"Read and write"}</strong>
      <span>{grant.enabled===false?"Disabled":grant.access_enabled===false?"Inactive":"Enabled"}</span><Expiry grant={grant}/>
    </div>
    <ResourcePanel kind="grant" id={grant.id} healthIds={[grant.role_id,grant.folder_id]}>
      <p>Disabling this grant does not remove other access paths. Review overlapping roles under Access and verify folder permissions under Health.</p>
      {manage&&<GrantManagement key={grant.id+grant.permission+String(grant.enabled)} grant={grant} onComplete={job=>onResult(job.id)}/>}
    </ResourcePanel>
  </>;
}
