import { useCanManage } from "../../components/Navigation";
import { ResourcePanel } from "../ResourcePanel";
import { useQuery } from "@tanstack/react-query";
import type { ReactElement } from "react";
import { Link, useParams } from "react-router-dom";

import { getFolder, listUsers, listAccessRoles, listPermissionGrants } from "../../api/operations";
import { usePrincipal } from "../../principal/PrincipalContext";
import {
  DesiredStatePageFrame,
  EmptyBlock,
  ErrorBlock,
  LoadingBlock,
  grantsForFolder,
  roleLabel
} from "./DesiredStateShared";
import { LinuxFolder } from "./LinuxFolder";
import { FolderLifecycle } from "./FolderLifecycle";
import { FilesystemChecks } from "./FilesystemChecks";
import { desiredStateQueryKeys } from "./queryKeys";

export function FolderDetailPage(): ReactElement {
  const { folderId = "" } = useParams();
  const manage = useCanManage();
  const { apiClient,administrativeRole } = usePrincipal();
  const folderQuery = useQuery({
    queryKey: desiredStateQueryKeys.folder(folderId),
    queryFn: () => getFolder(apiClient, folderId),
    enabled: folderId.length > 0,
    retry: false
  });
  const grantsQuery = useQuery({
    queryKey: desiredStateQueryKeys.grants,
    queryFn: () => listPermissionGrants(apiClient),
    retry: false
  });
  const rolesQuery = useQuery({
    queryKey: desiredStateQueryKeys.roles,
    queryFn: () => listAccessRoles(apiClient),
    retry: false
  });

  const accounts = useQuery({queryKey:desiredStateQueryKeys.users, queryFn:() => listUsers(apiClient), retry:false});
  const folder = folderQuery.data;
  const folderGrants = grantsForFolder(folderId, grantsQuery.data ?? []);

  return (
    <DesiredStatePageFrame
      title={folder?.path ?? "Folder Detail"}
      description="Manage access through role grants. Linux permissions update when approved jobs run."
      actions={
        <Link className="secondary-button" to="/folders">
          Back to folders
        </Link>
      }
    >
      <ResourcePanel id={folder?.id??""} kind="folder">
      {folderQuery.isLoading ? <LoadingBlock label="Loading folder..." /> : null}
      {folderQuery.error !== null ? <ErrorBlock title="Folder unavailable" error={folderQuery.error} /> : null}
      {manage && folder && <FolderLifecycle key={"management-" + folder.id} folder={folder} client={apiClient} />}
      <section className="detail-section" aria-labelledby="folder-grants-section">
        <h3 id="folder-grants-section">Permission Grants</h3>
        <p>These grants apply to this folder. In Health, compare folder permissions and inherited defaults.
          A mask can limit effective rights. Existing descendants are outside these checks.</p>
        {grantsQuery.isLoading || rolesQuery.isLoading ? <LoadingBlock label="Loading grants..." /> : null}
        {grantsQuery.error !== null ? <ErrorBlock title="Grants unavailable" error={grantsQuery.error} /> : null}
        {folderGrants.length === 0 && grantsQuery.data !== undefined ? (
          <EmptyBlock title="No grants" detail="No visible permission grants reference this folder." />
        ) : null}
        {folderGrants.length > 0 ? (
          <div className="table-wrap">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Role</th>
                  <th>Permission</th>
                  <th>Assigned accounts</th>
                  <th>Recursive</th>
                </tr>
              </thead>
              <tbody>
                {folderGrants.map((grant) => (
                  <tr key={grant.id}>
                    <td><Link to={"/roles/"+grant.role_id}>{roleLabel(grant.role_id, rolesQuery.data ?? [])}</Link></td>
                    <td>{grant.permission === "read" ? "Read only" : "Read and write"}{grant.enabled === false ? " (disabled)" : grant.access_enabled === false ? " (expired)" : ""}</td>
                    <td>{accounts.data?.filter(account => account.roles?.some(role => role.id === grant.role_id)).length ?? "Unavailable"}</td>
                    <td>{grant.recursive ? "yes" : "no"} · <Link to={"/grants?grant="+grant.id}>View grant</Link></td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : null}
      </section>
      {manage && folder?.enabled !== false && folder && !folder.retirement_job_id &&
        <Link className="primary-button" to={"/create-grant?folder=" + encodeURIComponent(folder.id)}>Grant access</Link>}
      {administrativeRole!=="access_manager" && folder && <details className="form-panel"><summary>Activity history</summary>
        <Link to={"/audit?resource=" + encodeURIComponent(folder.id)}>View audit events for this folder</Link>
      </details>}
      {folder && <LinuxFolder path={folder.path} />}
      {manage && folder && <FilesystemChecks key={folder.id} folderId={folder.id} />}
      </ResourcePanel>
    </DesiredStatePageFrame>
  );
}

