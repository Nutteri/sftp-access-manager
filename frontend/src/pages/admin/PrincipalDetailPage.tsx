import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState, type FormEvent, type ReactElement } from "react";
import { Link, useParams } from "react-router-dom";

import {
  createAdminAssignment,
  getAdminPrincipal,
  listAdminAssignments,
  listAdminPrincipals,
  listAdminRoles,
  listAdminScopes,
  updateAdminPrincipal
} from "../../api/admin";
import type { AdminPrincipalUpdate, AdminRoleAssignmentCreate } from "../../api/types";
import { usePrincipal } from "../../principal/PrincipalContext";
import { AdminPageFrame, ErrorBlock, LoadingBlock, StatusBadge, formatDateTime } from "./AdminPageFrame";
import { AssignmentForm } from "./AssignmentForm";
import { adminQueryKeys } from "./queryKeys";

export function PrincipalDetailPage(): ReactElement {
  const { principalId = "" } = useParams();
  const { apiClient } = usePrincipal();
  const queryClient = useQueryClient();
  const [showAssignmentForm, setShowAssignmentForm] = useState(false);
  const [successMessage, setSuccessMessage] = useState<string | null>(null);

  const principalQuery = useQuery({
    queryKey: adminQueryKeys.principal(principalId),
    queryFn: () => getAdminPrincipal(apiClient, principalId),
    enabled: principalId.length > 0,
    retry: false
  });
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

  const updateMutation = useMutation({
    mutationFn: (payload: AdminPrincipalUpdate) => updateAdminPrincipal(apiClient, principalId, payload),
    onSuccess: async (principal) => {
      setSuccessMessage(`Updated ${principal.username}.`);
      await Promise.all([
        queryClient.invalidateQueries({ queryKey: adminQueryKeys.principals }),
        queryClient.invalidateQueries({ queryKey: adminQueryKeys.principal(principalId) })
      ]);
    }
  });
  const assignmentMutation = useMutation({
    mutationFn: (payload: AdminRoleAssignmentCreate) => createAdminAssignment(apiClient, payload),
    onSuccess: async () => {
      setSuccessMessage("Created role assignment.");
      setShowAssignmentForm(false);
      await queryClient.invalidateQueries({ queryKey: adminQueryKeys.assignments });
    }
  });

  const principal = principalQuery.data;
  const principalAssignments = assignmentsQuery.data?.filter((assignment) => assignment.principal.id === principalId) ?? [];

  return (
    <AdminPageFrame
      title="Principal Detail"
      description="Review the administrator, edit details and manage role assignments."
      actions={
        <Link className="secondary-button" to="/admin/principals">
          Back to principals
        </Link>
      }
    >
      {principalQuery.isLoading ? <LoadingBlock label="Loading principal..." /> : null}
      {principalQuery.error !== null ? <ErrorBlock error={principalQuery.error} /> : null}
      {principal !== undefined ? (
        <>
          <article className="placeholder-card detail-card">
            <div>
              <h3>{principal.username}</h3>
              <p className="muted">{principal.principal_type}</p>
            </div>
            <dl className="detail-grid">
              <div>
                <dt>Status</dt>
                <dd>
                  <StatusBadge active={principal.is_active} />
                </dd>
              </div>
              <div>
                <dt>Display name</dt>
                <dd>{principal.display_name ?? "n/a"}</dd>
              </div>
              <div>
                <dt>Email</dt>
                <dd>{principal.email ?? "n/a"}</dd>
              </div>
              <div>
                <dt>Created</dt>
                <dd>{formatDateTime(principal.created_at)}</dd>
              </div>
              <div>
                <dt>Updated</dt>
                <dd>{formatDateTime(principal.updated_at)}</dd>
              </div>
              <div>
                <dt>Disabled</dt>
                <dd>{formatDateTime(principal.disabled_at)}</dd>
              </div>
            </dl>
          </article>
          <PrincipalUpdateForm
            displayName={principal.display_name ?? ""}
            email={principal.email ?? ""}
            isActive={principal.is_active}
            onSubmit={(payload) => updateMutation.mutateAsync(payload)}
            isSubmitting={updateMutation.isPending}
          />
          <div className="action-row">
            <button
              className={principal.is_active ? "danger-button" : "primary-button"}
              type="button"
              onClick={() => updateMutation.mutate({ is_active: !principal.is_active })}
              disabled={updateMutation.isPending}
            >
              {principal.is_active ? "Deactivate principal" : "Activate principal"}
            </button>
            <button className="secondary-button" type="button" onClick={() => setShowAssignmentForm(true)}>
              Create assignment for this principal
            </button>
          </div>
          {successMessage !== null ? <p className="success-message">{successMessage}</p> : null}
          {showAssignmentForm &&
          principalsQuery.data !== undefined &&
          rolesQuery.data !== undefined &&
          scopesQuery.data !== undefined ? (
            <AssignmentForm
              principals={principalsQuery.data}
              roles={rolesQuery.data}
              scopes={scopesQuery.data}
              fixedPrincipalId={principal.id}
              onSubmit={(payload) => assignmentMutation.mutateAsync(payload)}
              onCancel={() => setShowAssignmentForm(false)}
            />
          ) : null}
          <article className="placeholder-card">
            <h3>Assignments</h3>
            {assignmentsQuery.isLoading ? <p className="muted">Loading assignments...</p> : null}
            {assignmentsQuery.error !== null ? (
              <p className="inline-error">Unable to load assignments: {assignmentsQuery.error.message}</p>
            ) : null}
            {principalAssignments.length === 0 && !assignmentsQuery.isLoading ? (
              <p className="muted">No role assignments were returned for this principal.</p>
            ) : null}
            {principalAssignments.length > 0 ? <AssignmentsMiniTable assignments={principalAssignments} /> : null}
          </article>
        </>
      ) : null}
    </AdminPageFrame>
  );
}

function PrincipalUpdateForm({
  displayName,
  email,
  isActive,
  onSubmit,
  isSubmitting
}: {
  displayName: string;
  email: string;
  isActive: boolean;
  onSubmit: (payload: AdminPrincipalUpdate) => Promise<unknown>;
  isSubmitting: boolean;
}): ReactElement {
  const [nextDisplayName, setNextDisplayName] = useState(displayName);
  const [nextEmail, setNextEmail] = useState(email);

  async function handleSubmit(event: FormEvent<HTMLFormElement>): Promise<void> {
    event.preventDefault();
    await onSubmit({
      display_name: optionalText(nextDisplayName),
      email: optionalText(nextEmail),
      is_active: isActive
    });
  }

  return (
    <form className="form-panel" onSubmit={handleSubmit} aria-label="Update administrative principal">
      <div className="form-grid">
        <label>
          <span>Display name</span>
          <input value={nextDisplayName} onChange={(event) => setNextDisplayName(event.target.value)} />
        </label>
        <label>
          <span>Email</span>
          <input type="email" value={nextEmail} onChange={(event) => setNextEmail(event.target.value)} />
        </label>
      </div>
      <div className="form-actions">
        <button className="primary-button" type="submit" disabled={isSubmitting}>
          {isSubmitting ? "Saving..." : "Save details"}
        </button>
      </div>
    </form>
  );
}

function AssignmentsMiniTable({
  assignments
}: {
  assignments: Array<{ id: string; role: { name: string }; scope: { scope_value: string }; is_active: boolean }>;
}): ReactElement {
  return (
    <div className="table-wrap">
      <table className="data-table">
        <thead>
          <tr>
            <th>Role</th>
            <th>Scope</th>
            <th>Status</th>
          </tr>
        </thead>
        <tbody>
          {assignments.map((assignment) => (
            <tr key={assignment.id}>
              <td>{assignment.role.name}</td>
              <td>{assignment.scope.scope_value}</td>
              <td>
                <StatusBadge active={assignment.is_active} activeText="active" inactiveText="revoked" />
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

function optionalText(value: string): string | null {
  const trimmed = value.trim();
  return trimmed.length > 0 ? trimmed : null;
}
