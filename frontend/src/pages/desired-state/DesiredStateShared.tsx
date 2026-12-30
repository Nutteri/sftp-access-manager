import {desiredState} from "../monitoring";
import { Message } from "../../components/Foundation";
import type { ReactElement, ReactNode } from "react";
import { Link, NavLink } from "react-router-dom";

import { ApiError } from "../../api/client";
import type { AccessRole, Folder, InboundAuthorizedKey, PermissionGrant, ServiceAccountIdentityKey, User } from "../../api/types";
import { StatusBadge } from "../admin/AdminPageFrame";

export function DesiredStatePageFrame({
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
    <section className="page-stack admin-page">
      <div className="page-heading page-heading-with-actions">
        <div>
          <p className="eyebrow">{desiredState}</p>
          <h2>{title}</h2>
          <p>{description}</p>
        </div>
        {actions !== undefined ? <div className="page-actions">{actions}</div> : null}
      </div>
      {children}
    </section>
  );
}

export function LoadingBlock({ label }: { label: string }): ReactElement {
  return <Message kind="loading" title={label}/>;
}

export function EmptyBlock({ title, detail }: { title: string; detail: string }): ReactElement {
  return <Message kind="empty" title={title}>{detail}</Message>;
}

export function ErrorBlock({ title, error }: { title: string; error: Error }): ReactElement {
  return <Message kind="error" title={title}>{friendlyError(error)}</Message>;
}

export function InlineMutationError({ error }: { error: Error | null }): ReactElement | null {
  if (error === null) {
    return null;
  }
  return (
    <p className="inline-error" role="alert">
      {friendlyError(error)}
    </p>
  );
}

export function TableLink({ to, children }: { to: string; children: ReactNode }): ReactElement {
  return (
    <Link className="table-link" to={to}>
      {children}
    </Link>
  );
}

export function UserDetailTabs({ userId }: { userId: string }): ReactElement {
  const tabs = [
    { to: `/users/${userId}`, label: "Overview", end: true },
    { to: `/users/${userId}#readiness`, label: "Readiness", end: true },
    { to: `/users/${userId}#next-steps`, label: "Next Steps", end: true },
    { to: `/users/${userId}#workflow-history`, label: "Workflow History", end: true },
    { to: `/users/${userId}/keys`, label: "SSH Keys", end: false },
    { to: `/users/${userId}/service-identity-keys`, label: "Service Identity Keys", end: true }
  ];
  return (
    <nav className="tab-nav" aria-label="User detail navigation">
      {tabs.map((tab) => (
        <NavLink key={tab.to} to={tab.to} end={tab.end}>
          {tab.label}
        </NavLink>
      ))}
    </nav>
  );
}

export function EnabledBadge({ enabled }: { enabled: boolean }): ReactElement {
  return <StatusBadge active={enabled} activeText="enabled" inactiveText="disabled" />;
}

export function KeyStatusBadge({ enabled }: { enabled: boolean }): ReactElement {
  return <StatusBadge active={enabled} activeText="enabled" inactiveText="disabled" />;
}

export function keyLabel(key: InboundAuthorizedKey | ServiceAccountIdentityKey): string {
  return key.label ?? "unlabeled key";
}

export function timestampDisplay(value: string | null | undefined): string {
  if (value === null || value === undefined) {
    return "not exposed";
  }
  return new Intl.DateTimeFormat(undefined, {
    dateStyle: "medium",
    timeStyle: "short"
  }).format(new Date(value));
}

export function roleNamesForUser(user: User): string {
  if (user.roles === undefined) {
    return "Memberships unavailable";
  }
  if (user.roles.length === 0) {
    return "No visible roles";
  }
  return user.roles.map((role) => role.name).join(", ");
}

export function memberCount(role: AccessRole): string {
  return role.member_count === undefined ? "not exposed" : String(role.member_count);
}

export function modeDisplay(mode: number): string {
  return `0${mode.toString(8)}`;
}

export function roleLabel(roleId: string, roles: AccessRole[]): string {
  return roles.find((role) => role.id === roleId)?.name ?? roleId;
}

export function folderLabel(folderId: string, folders: Folder[]): string {
  return folders.find((folder) => folder.id === folderId)?.path ?? folderId;
}

export function grantsForRole(roleId: string, grants: PermissionGrant[]): PermissionGrant[] {
  return grants.filter((grant) => grant.role_id === roleId);
}

export function grantsForFolder(folderId: string, grants: PermissionGrant[]): PermissionGrant[] {
  return grants.filter((grant) => grant.folder_id === folderId);
}

export function friendlyError(error: Error): string {
  if (error instanceof ApiError) {
    if (error.status === 401) {
      return "Authentication is required.";
    }
    if (error.status === 403) {
      return "You are not authorized to manage this desired-state data for this root.";
    }
    if (error.status === 404) {
      return "The requested resource was not found.";
    }
    if (error.status === 409) {
      return "The backend rejected this change because the desired-state record conflicts with existing data.";
    }
    if (error.status === 422) {
      return error.message;
    }
  }
  return error.message;
}
