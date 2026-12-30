import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState, type ReactElement } from "react";

import {
  createAdminAssignment,
  listAdminAssignments,
  listAdminPrincipals,
  listAdminRoles,
  listAdminScopes,
  revokeAdminAssignment
} from "../../api/admin";
import type { AdminRoleAssignment, AdminRoleAssignmentCreate } from "../../api/types";
import { usePrincipal } from "../../principal/PrincipalContext";
import { AdminPageFrame, EmptyBlock, ErrorBlock, LoadingBlock, StatusBadge, formatDateTime } from "./AdminPageFrame";
import { AssignmentForm } from "./AssignmentForm";
import { adminQueryKeys } from "./queryKeys";

export function AssignmentsPage(): ReactElement {
  const { apiClient } = usePrincipal();
  const queryClient = useQueryClient();
  const [showCreateForm, setShowCreateForm] = useState(false);
  const [successMessage, setSuccessMessage] = useState<string | null>(null);

  const assignmentsQuery = useQuery({
    queryKey: adminQueryKeys.assignments,
    queryFn: () => listAdminAssignments(apiClient),
    retry: false
  });
  const principalsQuery = useQuery({
    queryKey: adminQueryKeys.principals,
    queryFn: () => listAdminPrincipals(apiClient),
    retry: false
  });
  const rolesQuery = useQuery({
    queryKey: adminQueryKeys.roles,
    queryFn: () => listAdminRoles(apiClient),
    retry: false
  });
  const scopesQuery = useQuery({
    queryKey: adminQueryKeys.scopes,
    queryFn: () => listAdminScopes(apiClient),
    retry: false
  });

  const createMutation = useMutation({
    mutationFn: (payload: AdminRoleAssignmentCreate) => createAdminAssignment(apiClient, payload),
    onSuccess: async () => {
      setSuccessMessage("Created role assignment.");
      setShowCreateForm(false);
      await queryClient.invalidateQueries({ queryKey: adminQueryKeys.assignments });
    }
  });
  const revokeMutation = useMutation({
    mutationFn: (assignmentId: string) => revokeAdminAssignment(apiClient, assignmentId),
    onSuccess: async () => {
      setSuccessMessage("Revoked role assignment.");
      await queryClient.invalidateQueries({ queryKey: adminQueryKeys.assignments });
    }
  });

  function handleRevoke(assignment: AdminRoleAssignment): void {
    const confirmed = window.confirm(`Revoke ${assignment.role.name} from ${assignment.principal.username}?`);
    if (confirmed) {
      revokeMutation.mutate(assignment.id);
    }
  }

  return (
    <AdminPageFrame
      title="Administrative Assignments"
      description="Assign or revoke bootstrapped administrative roles in persisted administrative scopes."
      actions={
        <button className="primary-button" type="button" onClick={() => setShowCreateForm(true)}>
          Create assignment
        </button>
      }
    >
      {showCreateForm &&
      principalsQuery.data !== undefined &&
      rolesQuery.data !== undefined &&
      scopesQuery.data !== undefined ? (
        <AssignmentForm
          principals={principalsQuery.data}
          roles={rolesQuery.data}
          scopes={scopesQuery.data}
          onSubmit={(payload) => createMutation.mutateAsync(payload)}
          onCancel={() => setShowCreateForm(false)}
        />
      ) : null}
      {showCreateForm &&
      (principalsQuery.isLoading || rolesQuery.isLoading || scopesQuery.isLoading) ? (
        <LoadingBlock label="Loading assignment form options..." />
      ) : null}
      {successMessage !== null ? <p className="success-message">{successMessage}</p> : null}
      {assignmentsQuery.isLoading ? <LoadingBlock label="Loading administrative assignments..." /> : null}
      {assignmentsQuery.error !== null ? <ErrorBlock error={assignmentsQuery.error} /> : null}
      {assignmentsQuery.data !== undefined && assignmentsQuery.data.length === 0 ? (
        <EmptyBlock title="No assignments" detail="No administrative assignments were returned by the backend." />
      ) : null}
      {assignmentsQuery.data !== undefined && assignmentsQuery.data.length > 0 ? (
        <AssignmentsTable
          assignments={assignmentsQuery.data}
          principals={principalsQuery.data ?? []}
          onRevoke={handleRevoke}
          isRevoking={revokeMutation.isPending}
        />
      ) : null}
    </AdminPageFrame>
  );
}

function AssignmentsTable({
  assignments,
  principals,
  onRevoke,
  isRevoking
}: {
  assignments: AdminRoleAssignment[];
  principals: Array<{ id: string; username: string }>;
  onRevoke: (assignment: AdminRoleAssignment) => void;
  isRevoking: boolean;
}): ReactElement {
  return (
    <div className="table-wrap">
      <table className="data-table">
        <thead>
          <tr>
            <th>Principal</th>
            <th>Type</th>
            <th>Role</th>
            <th>Scope</th>
            <th>Status</th>
            <th>Assigned by</th>
            <th>Created</th>
            <th>Revoked</th>
            <th>Actions</th>
          </tr>
        </thead>
        <tbody>
          {assignments.map((assignment) => (
            <tr key={assignment.id}>
              <td>{assignment.principal.username}</td>
              <td>{assignment.principal.principal_type}</td>
              <td>{assignment.role.name}</td>
              <td>{assignment.scope.scope_value}</td>
              <td>
                <StatusBadge active={assignment.is_active} activeText="active" inactiveText="revoked" />
              </td>
              <td>{assignedByLabel(principals, assignment.assigned_by_principal_id)}</td>
              <td>{formatDateTime(assignment.created_at)}</td>
              <td>{formatDateTime(assignment.revoked_at)}</td>
              <td>
                {assignment.is_active ? (
                  <button
                    className="danger-button compact"
                    type="button"
                    onClick={() => onRevoke(assignment)}
                    disabled={isRevoking}
                  >
                    Revoke
                  </button>
                ) : (
                  <span className="muted">n/a</span>
                )}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

function assignedByLabel(principals: Array<{ id: string; username: string }>, principalId: string | null): string {
  if (principalId === null) {
    return "n/a";
  }
  return principals.find((principal) => principal.id === principalId)?.username ?? principalId;
}
