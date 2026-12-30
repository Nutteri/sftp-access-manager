import type { ReactElement, ReactNode } from "react";

import { ApiError } from "../../api/client";

type AdminPageFrameProps = {
  eyebrow?: string;
  title: string;
  description: string;
  actions?: ReactNode;
  children: ReactNode;
};

export function AdminPageFrame({
  eyebrow = "Superuser admin",
  title,
  description,
  actions,
  children
}: AdminPageFrameProps): ReactElement {
  return (
    <section className="page-stack admin-page">
      <div className="page-heading page-heading-with-actions">
        <div>
          <p className="eyebrow">{eyebrow}</p>
          <h2>{title}</h2>
          <p>{description}</p>
        </div>
        {actions !== undefined ? <div className="page-actions">{actions}</div> : null}
      </div>
      {children}
    </section>
  );
}

export function LoadingBlock({ label = "Loading..." }: { label?: string }): ReactElement {
  return (
    <article className="placeholder-card">
      <p className="muted">{label}</p>
    </article>
  );
}

export function EmptyBlock({ title, detail }: { title: string; detail: string }): ReactElement {
  return (
    <article className="placeholder-card">
      <h3>{title}</h3>
      <p className="muted">{detail}</p>
    </article>
  );
}

export function ErrorBlock({ error }: { error: Error }): ReactElement {
  const message =
    error instanceof ApiError && (error.status === 401 || error.status === 403)
      ? "You are not authorized to view this admin management data for this root."
      : error.message;

  return (
    <article className="placeholder-card error-card" role="alert">
      <h3>{error instanceof ApiError ? `Request failed (${error.status})` : "Request failed"}</h3>
      <p>{message}</p>
    </article>
  );
}

export function StatusBadge({ active, activeText = "active", inactiveText = "inactive" }: {
  active: boolean;
  activeText?: string;
  inactiveText?: string;
}): ReactElement {
  return <span className={active ? "status-badge active" : "status-badge inactive"}>{active ? activeText : inactiveText}</span>;
}

export function formatDateTime(value: string | null): string {
  if (value === null) {
    return "n/a";
  }
  return new Intl.DateTimeFormat(undefined, {
    dateStyle: "medium",
    timeStyle: "short"
  }).format(new Date(value));
}
