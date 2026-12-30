import { useQuery } from "@tanstack/react-query";
import type { ReactElement } from "react";

import { listAdminScopes } from "../../api/admin";
import { usePrincipal } from "../../principal/PrincipalContext";
import { AdminPageFrame, EmptyBlock, ErrorBlock, LoadingBlock, formatDateTime } from "./AdminPageFrame";
import { adminQueryKeys } from "./queryKeys";

export function ScopesPage(): ReactElement {
  const { apiClient } = usePrincipal();
  const scopesQuery = useQuery({
    queryKey: adminQueryKeys.scopes,
    queryFn: () => listAdminScopes(apiClient),
    retry: false
  });

  return (
    <AdminPageFrame title="Administrative Scopes" description="Read-only scopes used for scoped administrative RBAC.">
      {scopesQuery.isLoading ? <LoadingBlock label="Loading administrative scopes..." /> : null}
      {scopesQuery.error !== null ? <ErrorBlock error={scopesQuery.error} /> : null}
      {scopesQuery.data !== undefined && scopesQuery.data.length === 0 ? (
        <EmptyBlock title="No scopes" detail="No administrative scopes were returned by the backend." />
      ) : null}
      {scopesQuery.data !== undefined && scopesQuery.data.length > 0 ? (
        <div className="table-wrap">
          <table className="data-table">
            <thead>
              <tr>
                <th>Scope type</th>
                <th>Scope value</th>
                <th>Description</th>
                <th>Created</th>
              </tr>
            </thead>
            <tbody>
              {scopesQuery.data.map((scope) => (
                <tr key={scope.id}>
                  <td>{scope.scope_type}</td>
                  <td>{scope.scope_value}</td>
                  <td>{scope.description ?? "n/a"}</td>
                  <td>{formatDateTime(scope.created_at)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      ) : null}
    </AdminPageFrame>
  );
}
