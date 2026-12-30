import { ResourceTable } from "../../components/ResourceTable";
import { useCreation } from "./useCreation";
import { ReviewBadge } from "../ControlCenter";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState, type FormEvent, type ReactElement } from "react";

import { createUser, listFolders, listUsers } from "../../api/operations";
import type { Folder, User, UserCreate } from "../../api/types";
import { usePrincipal } from "../../principal/PrincipalContext";
import {
  DesiredStatePageFrame,
  EmptyBlock,
  ErrorBlock,
  InlineMutationError,
  LoadingBlock,
  TableLink,
  roleNamesForUser
} from "./DesiredStateShared";
import { AccountStatus } from "./UserRetirement";
import { ProfileFields, profilePatch } from "./EditUser";
import { desiredStateQueryKeys } from "./queryKeys";

export function UsersPage({creating=false}:{creating?:boolean}): ReactElement {
  const { apiClient } = usePrincipal();
  const {cancel,created,successMessage} = useCreation("/users");
  const queryClient = useQueryClient();
  const usersQuery = useQuery({
    enabled: !creating,
    queryKey: desiredStateQueryKeys.users,
    queryFn: () => listUsers(apiClient),
    retry: false
  });
  const foldersQuery = useQuery({
    enabled: creating,
    queryKey: desiredStateQueryKeys.folders,
    queryFn: () => listFolders(apiClient),
    retry: false
  });
  const createMutation = useMutation({
    mutationFn: (payload: UserCreate) => createUser(apiClient, payload),
    onSuccess: async (user: User) => {
      await queryClient.invalidateQueries({ queryKey: desiredStateQueryKeys.users });
      created(`Created ${user.username}.`);
    }
  });

  return (
    <DesiredStatePageFrame
      title={creating?"Create target account":"Target accounts"}
      description="Register target accounts and review their access. Provisioning requires an approved job."
    >
      {creating && foldersQuery.error ? <ErrorBlock title="Managed roots unavailable" error={foldersQuery.error}/> : creating ? (
        <UserForm
          folders={(foldersQuery.data ?? []).filter(folder => folder.enabled !== false)}
          foldersLoading={foldersQuery.isLoading}
          busy={createMutation.isPending}
          onCancel={cancel}
          onSubmit={(payload) => createMutation.mutateAsync(payload)}
          error={createMutation.error}
        />
      ) : <>
      {successMessage ? <p className="success-message" role="status">{successMessage}</p> : null}
      {usersQuery.isLoading ? <LoadingBlock label="Loading target accounts..." /> : null}
      {usersQuery.error !== null ? <ErrorBlock title="Target accounts unavailable" error={usersQuery.error} /> : null}
      {usersQuery.data !== undefined && usersQuery.data.length === 0 ? (
        <EmptyBlock title="No target accounts" detail="This root has no managed target accounts." />
      ) : null}
      {usersQuery.data !== undefined && usersQuery.data.length > 0 ? <UsersTable users={usersQuery.data} /> : null}
      </>}
    </DesiredStatePageFrame>
  );
}

function UserForm({
  folders,
  foldersLoading,
  busy,
  onSubmit,
  onCancel,
  error
}: {
  folders: Folder[];
  foldersLoading: boolean;
  busy: boolean;
  onSubmit: (payload: UserCreate) => Promise<User>;
  onCancel: () => void;
  error: Error | null;
}): ReactElement {
  const [username, setUsername] = useState("");
  const [enabled, setEnabled] = useState(true);
  const [sftpRootFolderId, setSftpRootFolderId] = useState("");

  async function submit(event: FormEvent<HTMLFormElement>): Promise<void> {
    event.preventDefault();
    await onSubmit({
      username,
      enabled,
      ...profilePatch(new FormData(event.currentTarget)),
      sftp_root_folder_id: sftpRootFolderId.length > 0 ? sftpRootFolderId : null
    }).catch(() => undefined);
  }

  return (
    <form className="form-panel" aria-label="Create target account form" onSubmit={(event) => void submit(event)}>
      <div className="form-grid">
        <label>
          <span>Username</span>
          <input required value={username} onChange={(event) => setUsername(event.target.value)} />
        </label>
        <label>
          <span>Managed root</span>
          <select
            value={sftpRootFolderId}
            onChange={(event) => setSftpRootFolderId(event.target.value)}
            disabled={foldersLoading}
          >
            <option value="">Use the registered root</option>
            {folders.map((folder) => (
              <option key={folder.id} value={folder.id}>
                {folder.path}
              </option>
            ))}
          </select>
        </label>
        <ProfileFields />
        <label className="checkbox-field">
          <input type="checkbox" checked={enabled} onChange={(event) => setEnabled(event.target.checked)} />
          <span data-default="Default">Enabled</span>
        </label>
      </div>
      <InlineMutationError error={error} />
      <div className="form-actions">
        <button className="primary-button" type="submit" disabled={busy}>
          Create target account
        </button>
        <button className="secondary-button" type="button" disabled={busy} onClick={onCancel}>
          Cancel
        </button>
      </div>
    </form>
  );
}

function UsersTable({ users }: { users: User[] }): ReactElement {
  return <ResourceTable label="target accounts" rows={users} columns={[
    {label:"Username",value:u=>u.username,cell:u=><><TableLink to={"/users/"+u.id}>{u.username}</TableLink><ReviewBadge id={u.id}/></>},
    {label:"Status",value:u=>u.suspended?"Suspended":u.expired&&!u.disable_applied?"Expired":u.enabled?"enabled":"disabled",
      cell:u=><AccountStatus user={u}/>},
    {label:"Assigned roles",value:roleNamesForUser},
    {label:"Managed root",value:u=>u.sftp_root_path??"Registered root"}
  ]}/>;
}
