import { useCanManage } from "../../components/Navigation";
import { RoleLifecycle } from "./RoleLifecycle";
import { ResourcePanel } from "../ResourcePanel";
import { useQuery } from "@tanstack/react-query";
import type { ReactElement } from "react";
import { Link, useParams } from "react-router-dom";

import { getAccessRole, listFolders, listPermissionGrants } from "../../api/operations";
import {
  DesiredStatePageFrame,
  EmptyBlock,
  ErrorBlock,
  LoadingBlock,
  folderLabel,
  grantsForRole,
  memberCount
} from "./DesiredStateShared";
import { desiredStateQueryKeys } from "./queryKeys";
import { usePrincipal } from "../../principal/PrincipalContext";

export function RoleDetailPage(): ReactElement {
  const { roleId = "" } = useParams();
  const manage = useCanManage();
  const { apiClient } = usePrincipal();
  const roleQuery = useQuery({
    queryKey: desiredStateQueryKeys.role(roleId),
    queryFn: () => getAccessRole(apiClient, roleId),
    enabled: roleId.length > 0,
    retry: false
  });
  const grantsQuery = useQuery({
    queryKey: desiredStateQueryKeys.grants,
    queryFn: () => listPermissionGrants(apiClient),
    retry: false
  });
  const foldersQuery = useQuery({
    queryKey: desiredStateQueryKeys.folders,
    queryFn: () => listFolders(apiClient),
    retry: false
  });

  const role = roleQuery.data;
  const roleGrants = grantsForRole(roleId, grantsQuery.data ?? []);

  return (
    <DesiredStatePageFrame
      title={role?.name ?? "Role Detail"}
      description="Review this role and its folder permissions."
      actions={
        <Link className="secondary-button" to="/roles">
          Back to roles
        </Link>
      }
    >
      <ResourcePanel id={role?.id??""} kind="role">
      {roleQuery.isLoading ? <LoadingBlock label="Loading role..." /> : null}
      {roleQuery.error !== null ? <ErrorBlock title="Role unavailable" error={roleQuery.error} /> : null}
      {role !== undefined ? (
        <article className="placeholder-card detail-card" aria-label="Role details">
          <div>
            <h3>{role.name}</h3>

          </div>
          <dl className="detail-grid">
            <div>
              <dt>Technical details</dt>
              <dd><details><summary>Group and identifier</summary>{role.linux_group} · {role.id}</details></dd>
            </div>
            <div>
              <dt>Description</dt>
              <dd>{role.description ?? "n/a"}</dd>
            </div>
            <div>
              <dt>Members</dt>
              <dd>{memberCount(role)}</dd>
            </div>
          </dl>
        </article>
      ) : null}
      {manage && role && <RoleLifecycle key={role.id} role={role} client={apiClient} />}
      <section className="detail-section" aria-labelledby="role-grants-section">
        <h3 id="role-grants-section">Permission Grants</h3>
        {grantsQuery.isLoading || foldersQuery.isLoading ? <LoadingBlock label="Loading grants..." /> : null}
        {grantsQuery.error !== null ? <ErrorBlock title="Grants unavailable" error={grantsQuery.error} /> : null}
        {roleGrants.length === 0 && grantsQuery.data !== undefined ? (
          <EmptyBlock title="No grants" detail="No visible permission grants reference this role." />
        ) : null}
        {roleGrants.length > 0 ? (
          <div className="table-wrap">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Folder</th>
                  <th>Permission</th>
                  <th>Recursive</th>
                </tr>
              </thead>
              <tbody>
                {roleGrants.map((grant) => (
                  <tr key={grant.id}>
                    <td><Link to={"/folders/"+grant.folder_id}>{folderLabel(grant.folder_id, foldersQuery.data ?? [])}</Link></td>
                    <td>{grant.permission}{grant.enabled === false ? " (disabled)" : grant.access_enabled === false ? " (expired)" : ""}</td>
                    <td>{grant.recursive ? "yes" : "no"} · <Link to={"/grants?grant="+grant.id}>View grant</Link></td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : null}
      </section>
      </ResourcePanel>
    </DesiredStatePageFrame>
  );
}

