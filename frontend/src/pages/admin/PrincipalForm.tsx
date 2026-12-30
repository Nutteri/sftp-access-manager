import { useState, type FormEvent, type ReactElement } from "react";

import type { AdminPrincipal, AdminPrincipalCreate, PrincipalType } from "../../api/types";

type PrincipalFormProps = {
  onSubmit: (payload: AdminPrincipalCreate) => Promise<AdminPrincipal>;
  onCancel: () => void;
};

export function PrincipalForm({ onSubmit, onCancel }: PrincipalFormProps): ReactElement {
  const [username, setUsername] = useState("");
  const [principalType, setPrincipalType] = useState<Exclude<PrincipalType, "end_user">>("administrative_user");
  const [displayName, setDisplayName] = useState("");
  const [email, setEmail] = useState("");
  const [isActive, setIsActive] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [isSubmitting, setIsSubmitting] = useState(false);

  async function handleSubmit(event: FormEvent<HTMLFormElement>): Promise<void> {
    event.preventDefault();
    setError(null);
    if (username.trim().length === 0) {
      setError("Username is required.");
      return;
    }

    setIsSubmitting(true);
    try {
      await onSubmit({
        username: username.trim(),
        principal_type: principalType,
        display_name: optionalText(displayName),
        email: optionalText(email),
        is_active: isActive
      });
      setUsername("");
      setDisplayName("");
      setEmail("");
      setIsActive(true);
    } catch (submitError) {
      setError(submitError instanceof Error ? submitError.message : "Create principal failed.");
    } finally {
      setIsSubmitting(false);
    }
  }

  return (
    <form className="form-panel" onSubmit={handleSubmit} aria-label="Create administrative principal">
      <div className="form-grid">
        <label>
          <span>Username</span>
          <input value={username} onChange={(event) => setUsername(event.target.value)} required />
        </label>
        <label>
          <span>Principal type</span>
          <select
            value={principalType}
            onChange={(event) => setPrincipalType(event.target.value as Exclude<PrincipalType, "end_user">)}
          >
            <option value="administrative_user">Administrative user</option>
            <option value="superuser">Superuser (backend must allow)</option>
          </select>
        </label>
        <label>
          <span>Display name</span>
          <input value={displayName} onChange={(event) => setDisplayName(event.target.value)} />
        </label>
        <label>
          <span>Email</span>
          <input type="email" value={email} onChange={(event) => setEmail(event.target.value)} />
        </label>
        <label className="checkbox-field">
          <input type="checkbox" checked={isActive} onChange={(event) => setIsActive(event.target.checked)} />
          <span>Active</span>
        </label>
      </div>
      <p className="muted">No passwords, invitations, login credentials, OAuth, OIDC, JWT, or sessions are created.</p>
      {error !== null ? <p className="inline-error">{error}</p> : null}
      <div className="form-actions">
        <button className="primary-button" type="submit" disabled={isSubmitting}>
          {isSubmitting ? "Creating..." : "Create administrative user"}
        </button>
        <button className="secondary-button" type="button" onClick={onCancel}>
          Cancel
        </button>
      </div>
    </form>
  );
}

function optionalText(value: string): string | null {
  const trimmed = value.trim();
  return trimmed.length > 0 ? trimmed : null;
}
