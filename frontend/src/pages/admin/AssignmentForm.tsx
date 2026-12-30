import { useMemo, useState, type FormEvent, type ReactElement } from "react";

import type {
  AdminPrincipal,
  AdminRole,
  AdminRoleAssignment,
  AdminRoleAssignmentCreate,
  AdminScope
} from "../../api/types";

type AssignmentFormProps = {
  principals: AdminPrincipal[];
  roles: AdminRole[];
  scopes: AdminScope[];
  fixedPrincipalId?: string;
  onSubmit: (payload: AdminRoleAssignmentCreate) => Promise<AdminRoleAssignment>;
  onCancel: () => void;
};

export function AssignmentForm({
  principals,
  roles,
  scopes,
  fixedPrincipalId,
  onSubmit,
  onCancel
}: AssignmentFormProps): ReactElement {
  const selectablePrincipals = useMemo(() => {
    return principals
      .filter((principal) => principal.principal_type !== "end_user")
      .sort((left, right) => {
        if (left.principal_type !== right.principal_type) {
          return left.principal_type === "administrative_user" ? -1 : 1;
        }
        return left.username.localeCompare(right.username);
      });
  }, [principals]);
  const [principalId, setPrincipalId] = useState(fixedPrincipalId ?? selectablePrincipals.find((p) => p.is_active)?.id ?? "");
  const [roleId, setRoleId] = useState(roles.find((role) => role.is_active)?.id ?? "");
  const [scopeId, setScopeId] = useState(scopes[0]?.id ?? "");
  const [error, setError] = useState<string | null>(null);
  const [isSubmitting, setIsSubmitting] = useState(false);

  async function handleSubmit(event: FormEvent<HTMLFormElement>): Promise<void> {
    event.preventDefault();
    setError(null);
    if (principalId.length === 0 || roleId.length === 0 || scopeId.length === 0) {
      setError("Principal, role, and scope are required.");
      return;
    }

    setIsSubmitting(true);
    try {
      await onSubmit({ principal_id: principalId, role_id: roleId, scope_id: scopeId });
    } catch (submitError) {
      setError(submitError instanceof Error ? submitError.message : "Create assignment failed.");
    } finally {
      setIsSubmitting(false);
    }
  }

  return (
    <form className="form-panel" onSubmit={handleSubmit} aria-label="Create administrative role assignment">
      <div className="form-grid">
        <label>
          <span>Principal</span>
          <select
            value={principalId}
            onChange={(event) => setPrincipalId(event.target.value)}
            disabled={fixedPrincipalId !== undefined}
          >
            <option value="">Select principal</option>
            {selectablePrincipals.map((principal) => (
              <option key={principal.id} value={principal.id} disabled={!principal.is_active}>
                {principal.username} ({principal.principal_type}
                {!principal.is_active ? ", inactive" : ""})
              </option>
            ))}
          </select>
        </label>
        <label>
          <span>System role</span>
          <select value={roleId} onChange={(event) => setRoleId(event.target.value)}>
            <option value="">Select role</option>
            {roles.map((role) => (
              <option key={role.id} value={role.id} disabled={!role.is_active}>
                {role.name}
                {!role.is_system_role ? " (custom)" : ""}
                {!role.is_active ? " (inactive)" : ""}
              </option>
            ))}
          </select>
        </label>
        <label>
          <span>Scope</span>
          <select value={scopeId} onChange={(event) => setScopeId(event.target.value)}>
            <option value="">Select scope</option>
            {scopes.map((scope) => (
              <option key={scope.id} value={scope.id}>
                {scope.scope_value}
              </option>
            ))}
          </select>
        </label>
      </div>
      {error !== null ? <p className="inline-error">{error}</p> : null}
      <div className="form-actions">
        <button className="primary-button" type="submit" disabled={isSubmitting}>
          {isSubmitting ? "Assigning..." : "Assign role"}
        </button>
        <button className="secondary-button" type="button" onClick={onCancel}>
          Cancel
        </button>
      </div>
    </form>
  );
}
