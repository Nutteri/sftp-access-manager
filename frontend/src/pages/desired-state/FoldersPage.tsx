import {LifecycleStatus} from "../../components/Foundation";
import { ResourceTable } from "../../components/ResourceTable";
import { useCreation } from "./useCreation";
import { ReviewBadge } from "../ControlCenter";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState, type FormEvent, type ReactElement } from "react";

import { createFolder, listFolders } from "../../api/operations";
import type { Folder, FolderCreate } from "../../api/types";
import { usePrincipal } from "../../principal/PrincipalContext";
import {
  DesiredStatePageFrame,
  EmptyBlock,
  ErrorBlock,
  InlineMutationError,
  LoadingBlock,
  TableLink,
} from "./DesiredStateShared";
import { desiredStateQueryKeys } from "./queryKeys";

export function FoldersPage({creating=false}:{creating?:boolean}): ReactElement {
  const { apiClient } = usePrincipal();
  const {cancel,created,successMessage} = useCreation("/folders");
  const queryClient = useQueryClient();
  const foldersQuery = useQuery({
    enabled: !creating,
    queryKey: desiredStateQueryKeys.folders,
    queryFn: () => listFolders(apiClient),
    retry: false
  });
  const createMutation = useMutation({
    mutationFn: (payload: FolderCreate) => createFolder(apiClient, payload),
    onSuccess: async (folder: Folder) => {
      await queryClient.invalidateQueries({ queryKey: desiredStateQueryKeys.folders });
      created(`Created ${folder.path}.`);
    }
  });

  return (
    <DesiredStatePageFrame
      title={creating?"Create folder":"Folders"}
      description="Register folders and manage access through role grants. Use Access requests for guided provisioning."
    >
      {creating ? (
        <FolderForm
          busy={createMutation.isPending}
          onCancel={cancel}
          onSubmit={(payload) => createMutation.mutateAsync(payload)}
          error={createMutation.error}
        />
      ) : <>
      {successMessage ? <p className="success-message" role="status">{successMessage}</p> : null}
      {foldersQuery.isLoading ? <LoadingBlock label="Loading folders..." /> : null}
      {foldersQuery.error !== null ? <ErrorBlock title="Folders unavailable" error={foldersQuery.error} /> : null}
      {foldersQuery.data !== undefined && foldersQuery.data.length === 0 ? (
        <EmptyBlock title="No folders" detail="No managed folders were returned by the backend." />
      ) : null}
      {foldersQuery.data !== undefined && foldersQuery.data.length > 0 ? (
        <FoldersTable folders={foldersQuery.data} />
      ) : null}
      </>}
    </DesiredStatePageFrame>
  );
}

function FolderForm({
  busy,
  onSubmit,
  onCancel,
  error
}: {
  busy: boolean;
  onSubmit: (payload: FolderCreate) => Promise<Folder>;
  onCancel: () => void;
  error: Error | null;
}): ReactElement {
  const [path, setPath] = useState("");
  const [description, setDescription] = useState("");

  async function submit(event: FormEvent<HTMLFormElement>): Promise<void> {
    event.preventDefault();
    await onSubmit({
      path,
      description: description.length > 0 ? description : null
    }).catch(() => undefined);
  }

  return (
    <form className="form-panel" aria-label="Create managed folder" onSubmit={(event) => void submit(event)}>
      <div className="form-grid">
        <label>
          <span>Path</span>
          <input required value={path} onChange={(event) => setPath(event.target.value)} />
        </label>
        <label>
          <span>Description</span>
          <input value={description} onChange={(event) => setDescription(event.target.value)} />
        </label>
      </div>
      <InlineMutationError error={error} />
      <div className="form-actions">
        <button className="primary-button" type="submit" disabled={busy}>
          Create folder
        </button>
        <button className="secondary-button" type="button" disabled={busy} onClick={onCancel}>
          Cancel
        </button>
      </div>
    </form>
  );
}

function FoldersTable({ folders }: { folders: Folder[] }): ReactElement {
  const status=(item:typeof folders[number])=>item.retirement_job_id?"Retirement requested":item.enabled===false?"Disabled":"Active";
  return <ResourceTable label="folders" rows={folders} columns={[
    {label:"Path",value:f=>f.path,cell:f=><><TableLink to={"/folders/"+f.id}>{f.path}</TableLink><ReviewBadge id={f.id}/></>},
    {label:"Status",value:status,cell:item=><LifecycleStatus label={status(item)}/>},
    {label:"Description",value:f=>f.description||"No description"}
  ]}/>;
}
