import { useQuery } from "@tanstack/react-query";
import type { ReactElement } from "react";

import { listAdminRoles } from "../../api/admin";
import { usePrincipal } from "../../principal/PrincipalContext";
import { AdminPageFrame, EmptyBlock, ErrorBlock, LoadingBlock, StatusBadge } from "./AdminPageFrame";
import { adminQueryKeys } from "./queryKeys";

export function RolesPage(): ReactElement {
  const { apiClient } = usePrincipal();
  const rolesQuery = useQuery({
    queryKey: adminQueryKeys.roles,
    queryFn: () => listAdminRoles(apiClient),
    retry: false
  });

  return (
    <AdminPageFrame
      title="Administrative Roles"
      description="Read-only bootstrapped administrative roles and their backend permissions."
    >
      {rolesQuery.isLoading ? <LoadingBlock label="Loading administrative roles..." /> : null}
      {rolesQuery.error !== null ? <ErrorBlock error={rolesQuery.error} /> : null}
      {rolesQuery.data !== undefined && rolesQuery.data.length === 0 ? (
        <EmptyBlock title="No roles" detail="No administrative roles were returned by the backend." />
      ) : null}
      {rolesQuery.data !== undefined && rolesQuery.data.length > 0 ? (
        <div className="card-grid">
          {rolesQuery.data.map((role) => (
            <article className="placeholder-card" key={role.id}>
              <div className="card-title-row">
                <div>
                  <h3>{role.name}</h3>
                  <p className="muted">{role.description ?? "No description"}</p>
                </div>
                <div className="badge-stack">
                  <StatusBadge active={role.is_active} />
                  <StatusBadge active={role.is_system_role} activeText="system" inactiveText="custom" />
                </div>
              </div>
              <ul className="permission-list" aria-label={`${role.name} permissions`}>
                {role.permissions.map((permission) => (
                  <li key={permission}>
                    <code>{permission}</code>
                  </li>
                ))}
              </ul>
            </article>
          ))}
        </div>
      ) : null}
    </AdminPageFrame>
  );
}
