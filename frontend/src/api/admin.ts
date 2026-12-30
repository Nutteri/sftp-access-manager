import type { ApiClient } from "./client";
import type {
  AdminPrincipal,
  AdminPrincipalCreate,
  AdminPrincipalUpdate,
  AdminRole,
  AdminRoleAssignment,
  AdminRoleAssignmentCreate,
  AdminScope
} from "./types";

export function listAdminPrincipals(client: ApiClient): Promise<AdminPrincipal[]> {
  return client.request<AdminPrincipal[]>("/admin/principals");
}

export function getAdminPrincipal(client: ApiClient, principalId: string): Promise<AdminPrincipal> {
  return client.request<AdminPrincipal>(`/admin/principals/${encodeURIComponent(principalId)}`);
}

export function createAdminPrincipal(client: ApiClient, payload: AdminPrincipalCreate): Promise<AdminPrincipal> {
  return client.request<AdminPrincipal>("/admin/principals", {
    method: "POST",
    body: payload
  });
}

export function updateAdminPrincipal(
  client: ApiClient,
  principalId: string,
  payload: AdminPrincipalUpdate
): Promise<AdminPrincipal> {
  return client.request<AdminPrincipal>(`/admin/principals/${encodeURIComponent(principalId)}`, {
    method: "PATCH",
    body: payload
  });
}

export function listAdminRoles(client: ApiClient): Promise<AdminRole[]> {
  return client.request<AdminRole[]>("/admin/roles");
}

export function listAdminScopes(client: ApiClient): Promise<AdminScope[]> {
  return client.request<AdminScope[]>("/admin/scopes");
}

export function listAdminAssignments(client: ApiClient): Promise<AdminRoleAssignment[]> {
  return client.request<AdminRoleAssignment[]>("/admin/assignments");
}

export function createAdminAssignment(
  client: ApiClient,
  payload: AdminRoleAssignmentCreate
): Promise<AdminRoleAssignment> {
  return client.request<AdminRoleAssignment>("/admin/assignments", {
    method: "POST",
    body: payload
  });
}

export function revokeAdminAssignment(client: ApiClient, assignmentId: string): Promise<AdminRoleAssignment> {
  return client.request<AdminRoleAssignment>(`/admin/assignments/${encodeURIComponent(assignmentId)}/revoke`, {
    method: "PATCH"
  });
}
