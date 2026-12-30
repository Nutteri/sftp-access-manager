import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState, type ReactElement } from "react";
import { Link } from "react-router-dom";

import { createAdminPrincipal, listAdminPrincipals } from "../../api/admin";
import type { AdminPrincipal, AdminPrincipalCreate } from "../../api/types";
import { usePrincipal } from "../../principal/PrincipalContext";
import { AdminPageFrame, EmptyBlock, ErrorBlock, LoadingBlock, StatusBadge, formatDateTime } from "./AdminPageFrame";
import { PrincipalForm } from "./PrincipalForm";
import { adminQueryKeys } from "./queryKeys";

export function PrincipalsPage(): ReactElement {
  const { apiClient } = usePrincipal();
  const queryClient = useQueryClient();
  const [showCreateForm, setShowCreateForm] = useState(false);
  const [successMessage, setSuccessMessage] = useState<string | null>(null);
  const principalsQuery = useQuery({
    queryKey: adminQueryKeys.principals,
    queryFn: () => listAdminPrincipals(apiClient),
    retry: false
  });
  const createMutation = useMutation({
    mutationFn: (payload: AdminPrincipalCreate) => createAdminPrincipal(apiClient, payload),
    onSuccess: async (principal: AdminPrincipal) => {
      setSuccessMessage(`Created ${principal.username}.`);
      setShowCreateForm(false);
      await queryClient.invalidateQueries({ queryKey: adminQueryKeys.principals });
    }
  });

  return (
    <AdminPageFrame
      title="Administrative Principals"
      description="Create and inspect management-plane principals used by backend administrative RBAC."
      actions={
        <button className="primary-button" type="button" onClick={() => setShowCreateForm(true)}>
          Create administrative user
        </button>
      }
    >
      {showCreateForm ? (
        <PrincipalForm onSubmit={(payload) => createMutation.mutateAsync(payload)} onCancel={() => setShowCreateForm(false)} />
      ) : null}
      {successMessage !== null ? <p className="success-message">{successMessage}</p> : null}
      {principalsQuery.isLoading ? <LoadingBlock label="Loading administrative principals..." /> : null}
      {principalsQuery.error !== null ? <ErrorBlock error={principalsQuery.error} /> : null}
      {principalsQuery.data !== undefined && principalsQuery.data.length === 0 ? (
        <EmptyBlock title="No principals" detail="No administrative principals were returned by the backend." />
      ) : null}
      {principalsQuery.data !== undefined && principalsQuery.data.length > 0 ? (
        <PrincipalsTable principals={principalsQuery.data} />
      ) : null}
    </AdminPageFrame>
  );
}

function PrincipalsTable({ principals }: { principals: AdminPrincipal[] }): ReactElement {
  return (
    <div className="table-wrap">
      <table className="data-table">
        <thead>
          <tr>
            <th>Username</th>
            <th>Type</th>
            <th>Display name</th>
            <th>Email</th>
            <th>Status</th>
            <th>Created</th>
          </tr>
        </thead>
        <tbody>
          {principals.map((principal) => (
            <tr key={principal.id}>
              <td>
                <Link to={`/admin/principals/${principal.id}`}>{principal.username}</Link>
              </td>
              <td>{principal.principal_type}</td>
              <td>{principal.display_name ?? "n/a"}</td>
              <td>{principal.email ?? "n/a"}</td>
              <td>
                <StatusBadge active={principal.is_active} />
              </td>
              <td>{formatDateTime(principal.created_at)}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
