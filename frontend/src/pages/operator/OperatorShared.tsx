import type { ReactElement, ReactNode } from "react";
import { Link } from "react-router-dom";

import { ApiError } from "../../api/client";

export function OperatorPageFrame({
  title,
  description,
  actions,
  children
}: {
  title: string;
  description: string;
  actions?: ReactNode;
  children: ReactNode;
}): ReactElement {
  return (
    <section className="page-stack operator-page">
      <div className="page-heading page-heading-with-actions">
        <div>
          <p className="eyebrow">Operator visibility</p>
          <h2>{title}</h2>
          <p>{description}</p>
        </div>
        {actions !== undefined ? <div className="page-actions">{actions}</div> : null}
      </div>
      {children}
    </section>
  );
}

export function LoadingPanel({ label }: { label: string }): ReactElement {
  return (
    <article className="placeholder-card">
      <p className="muted">{label}</p>
    </article>
  );
}

export function EmptyPanel({ title, detail }: { title: string; detail: string }): ReactElement {
  return (
    <article className="placeholder-card">
      <h3>{title}</h3>
      <p className="muted">{detail}</p>
    </article>
  );
}

export function ErrorPanel({ title, error }: { title: string; error: Error }): ReactElement {
  return (
    <article className="placeholder-card error-card" role="alert">
      <h3>{title}</h3>
      <p>{friendlyError(error)}</p>
    </article>
  );
}

export function ReadinessBadge({ status }: { status: string }): ReactElement {
  return <span className={`readiness-badge ${statusClass(status)}`}>{status}</span>;
}

export function SeverityBadge({ severity }: { severity: string }): ReactElement {
  return <span className={`readiness-badge ${statusClass(severity)}`}>{severity}</span>;
}

export function DetailLink({ to, children }: { to: string; children: ReactNode }): ReactElement {
  return (
    <Link className="table-link" to={to}>
      {children}
    </Link>
  );
}

export function issueCount(blockingIssueCount: number, warningCount: number): number {
  return blockingIssueCount + warningCount;
}

export function statusClass(status: string): string {
  if (["healthy", "success", "succeeded", "ok", "enabled", "active", "low"].includes(status)) {
    return "healthy";
  }
  if (["warning", "disabled", "medium"].includes(status)) {
    return "warning";
  }
  if (status === "failed" || status === "error" || status === "high" || status === "critical") {
    return "failed";
  }
  return "unknown";
}

export function friendlyError(error: Error): string {
  if (error instanceof ApiError) {
    if (error.status === 401) {
      return "Authentication is required.";
    }
    if (error.status === 403 && error.detail === "Reconciliation ownership required") {
      return "You are not authorized to reconcile all selected accounts and connected resources. Review your selection or contact a root administrator.";
    }
    if (error.status === 403) {
      return "You are not authorized to view this data for this root.";
    }
    if (error.status === 404) {
      return "The requested resource was not found.";
    }
    if (error.status === 409) {
      return "The backend rejected this review action because the resource state changed. Refresh and review the latest state.";
    }
    if (error.status === 422) {
      return error.message;
    }
    if (error.status === 503) {
      return "This data is currently unavailable. Inventory or workflow visibility may be unavailable.";
    }
  }
  return error.message;
}
