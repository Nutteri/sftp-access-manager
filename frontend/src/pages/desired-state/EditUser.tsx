import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState, type ReactElement } from "react";
import { editUser, listFolders } from "../../api/operations";
import type { User, UserPatch, UserProfile } from "../../api/types";
import { usePrincipal } from "../../principal/PrincipalContext";
import { InlineMutationError } from "./DesiredStateShared";
import { desiredStateQueryKeys } from "./queryKeys";

export function profilePatch(data: FormData, user?: User): UserProfile {
  const patch: UserProfile = {};
  for (const field of ["description", "owner", "contact_email"] as const) {
    if (!data.has(field)) continue;
    const value = String(data.get(field)).trim() || null;
    if (value !== (user?.[field] ?? null)) patch[field] = value;
  }
  return patch;
}

export function ProfileFields({ user }: { user?: User }): ReactElement {
  return (
    <>
      <label>Description
        <textarea name="description" rows={2} maxLength={1024} defaultValue={user?.description ?? ""} />
      </label>
      <label>Account owner
        <input name="owner" maxLength={255} defaultValue={user?.owner ?? ""} />
      </label>
      <label>Contact email
        <input name="contact_email" type="email" maxLength={254} defaultValue={user?.contact_email ?? ""} />
      </label>
    </>
  );
}

export function EditUser({ user }: { user: User }): ReactElement {
  const { apiClient } = usePrincipal();
  const client = useQueryClient();
  const [open, setOpen] = useState(false);
  const folders = useQuery({
    queryKey: desiredStateQueryKeys.folders, queryFn: () => listFolders(apiClient),
    enabled: open && Boolean(user.can_change_root), retry: false
  });
  const save = useMutation({
    mutationFn: (patch: UserPatch) => editUser(apiClient, user.id, patch),
    onSuccess: async (updated) => {
      client.setQueryData(desiredStateQueryKeys.user(user.id), updated);
      setOpen(false);
      await client.invalidateQueries();
    }
  });
  if (!open) return (
    <div className="form-actions">
      <button className="secondary-button" onClick={() => { save.reset(); setOpen(true); }}>Edit user</button>
      {save.isSuccess && <span role="status">User updated.</span>}
    </div>
  );
  return (
    <form className="form-panel" aria-label="Edit user" onSubmit={(event) => {
      event.preventDefault();
      const data = new FormData(event.currentTarget);
      const patch: UserPatch = profilePatch(data, user);
      if (data.has("root") && data.get("root") !== (user.sftp_root_folder_id ?? "")) {
        patch.sftp_root_folder_id = String(data.get("root")) || null;
      }
      if (Object.keys(patch).length) save.mutate(patch);
      else setOpen(false);
    }}>
      <h3>Edit {user.username}</h3>
      <div className="form-grid">
        {user.can_edit && <ProfileFields user={user} />}
        {user.can_change_root && folders.data && (
          <label>Managed root
            <select name="root" defaultValue={user.sftp_root_folder_id ?? ""}>
              <option value="">Use the registered root</option>
              {user.sftp_root_folder_id && !folders.data.some((f) => f.id === user.sftp_root_folder_id) &&
                <option value={user.sftp_root_folder_id}>{user.sftp_root_path}</option>}
              {folders.data.filter(folder => folder.enabled !== false).map((folder) => <option key={folder.id} value={folder.id}>{folder.path}</option>)}
            </select>
          </label>
        )}
      </div>
      {user.can_change_root && <p>Changing the managed root leaves files and SSH configuration in place.</p>}
      {user.can_change_root && <InlineMutationError error={folders.error} />}
      <InlineMutationError error={save.error} />
      <div className="form-actions">
        <button className="primary-button" disabled={save.isPending} type="submit">Save changes</button>
        <button className="secondary-button" disabled={save.isPending} type="button" onClick={() => setOpen(false)}>Cancel</button>
      </div>
    </form>
  );
}
