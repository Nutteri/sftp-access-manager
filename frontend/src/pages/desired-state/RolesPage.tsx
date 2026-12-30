import {LifecycleStatus} from "../../components/Foundation";
import { Evidence } from "../../components/Foundation";
import { ResourceTable } from "../../components/ResourceTable";
import { useCreation } from "./useCreation";
import { ReviewBadge } from "../ControlCenter";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState, type FormEvent, type ReactElement } from "react";

import { createAccessRole, listAccessRoles } from "../../api/operations";
import type { AccessRole, AccessRoleCreate } from "../../api/types";
import { usePrincipal } from "../../principal/PrincipalContext";
import {
  DesiredStatePageFrame,
  EmptyBlock,
  ErrorBlock,
  InlineMutationError,
  LoadingBlock,
  TableLink,
  memberCount
} from "./DesiredStateShared";
import { desiredStateQueryKeys } from "./queryKeys";

export function RolesPage({creating=false}:{creating?:boolean}): ReactElement {
  const { apiClient } = usePrincipal();
  const {cancel,created,successMessage} = useCreation("/roles");
  const queryClient = useQueryClient();
  const rolesQuery = useQuery({
    enabled: !creating,
    queryKey: desiredStateQueryKeys.roles,
    queryFn: () => listAccessRoles(apiClient),
    retry: false
  });
  const createMutation = useMutation({
    mutationFn: (payload: AccessRoleCreate) => createAccessRole(apiClient, payload),
    onSuccess: async (role: AccessRole) => {
      await queryClient.invalidateQueries({ queryKey: desiredStateQueryKeys.roles });
      created(`Created ${role.name}.`);
    }
  });

  return (
    <DesiredStatePageFrame
      title={creating?"Create role":"Roles"}
      description="Create and inspect SFTP access roles. Access roles are separate from administrative RBAC roles."
    >
      {creating ? (
        <RoleForm
          busy={createMutation.isPending}
          onCancel={cancel}
          onSubmit={(payload) => createMutation.mutateAsync(payload)}
          error={createMutation.error}
        />
      ) : <>
      {successMessage ? <p className="success-message" role="status">{successMessage}</p> : null}
      {rolesQuery.isLoading ? <LoadingBlock label="Loading roles..." /> : null}
      {rolesQuery.error !== null ? <ErrorBlock title="Roles unavailable" error={rolesQuery.error} /> : null}
      {rolesQuery.data !== undefined && rolesQuery.data.length === 0 ? (
        <EmptyBlock title="No roles" detail="No SFTP access roles were returned by the backend." />
      ) : null}
      {rolesQuery.data !== undefined && rolesQuery.data.length > 0 ? <RolesTable roles={rolesQuery.data} /> : null}
      </>}
    </DesiredStatePageFrame>
  );
}

function RoleForm({
  busy,
  onSubmit,
  onCancel,
  error
}: {
  busy: boolean;
  onSubmit: (payload: AccessRoleCreate) => Promise<AccessRole>;
  onCancel: () => void;
  error: Error | null;
}): ReactElement {
  const [name, setName] = useState("");
  const [linuxGroup, setLinuxGroup] = useState("");
  const [description, setDescription] = useState("");

  async function submit(event: FormEvent<HTMLFormElement>): Promise<void> {
    event.preventDefault();
    await onSubmit({
      name,
      linux_group: linuxGroup,
      description: description.length > 0 ? description : null
    }).catch(() => undefined);
  }

  return (
    <form className="form-panel" aria-label="Create access role" onSubmit={(event) => void submit(event)}>
      <div className="form-grid">
        <label>
          <span>Name</span>
          <input required value={name} onChange={(event) => setName(event.target.value)} />
        </label>
        <label>
          <span>Linux group</span>
          <input required value={linuxGroup} onChange={(event) => setLinuxGroup(event.target.value)} />
        </label>
        <label>
          <span>Description</span>
          <input value={description} onChange={(event) => setDescription(event.target.value)} />
        </label>
      </div>
      <InlineMutationError error={error} />
      <div className="form-actions">
        <button className="primary-button" type="submit" disabled={busy}>
          Create role
        </button>
        <button className="secondary-button" type="button" disabled={busy} onClick={onCancel}>
          Cancel
        </button>
      </div>
    </form>
  );
}

function RolesTable({ roles }: { roles: AccessRole[] }): ReactElement {
  const status=(item:typeof roles[number])=>item.delete_job_id?"Deletion requested":item.enabled===false?"Disabled":"Active";
  return <ResourceTable label="roles" rows={roles} columns={[
    {label:"Name",value:r=>r.name,cell:r=><><TableLink to={"/roles/"+r.id}>{r.name}</TableLink><ReviewBadge id={r.id}/></>},
    {label:"Status",value:status,cell:item=><LifecycleStatus label={status(item)}/>},
    {label:"Description",value:r=>r.description??"No description"},
    {label:"Members",value:memberCount},
    {label:"Technical information",value:r=>r.linux_group,cell:r=><Evidence title="Linux group">{r.linux_group}</Evidence>}
  ]}/>;
}
