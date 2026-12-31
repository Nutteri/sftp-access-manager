import type { ApiClient } from "./client";
import type {
  RoleRemovalPreview,
  AccessRole,
  AccessRoleCreate,
  AdminNextSteps,
  AuditEvent,
  BulkWorkflowReconcileJobRequest,
  BulkWorkflowReconcileJobResult,
  DriftReport,
  FleetWorkflowSummary,
  Folder,
  FolderCreate,
  InboundAuthorizedKey,
  InboundAuthorizedKeyCreate,
  Job,
  JobActionApprovalRequest,
  JobActionApprovalResponse,
  JobActionList,
  PermissionGrant,
  PermissionGrantCreate,
  ServiceAccountIdentityKey,
  SftpAccountReadiness,
  SftpFleetReadiness,
  SshKeyStatusUpdate,
  User,
  UserCreate,
  UserPatch,
  AccountAction,
  UserWorkflowEvents,
  WorkflowReconcileJobResult
} from "./types";

export function listUsers(client: ApiClient): Promise<User[]> {
  return client.request<User[]>("/users");
}

export function getUser(client: ApiClient, userId: string): Promise<User> {
  return client.request<User>(`/users/${encodeURIComponent(userId)}`);
}

export function editUser(client: ApiClient, userId: string, patch: UserPatch): Promise<User> {
  return client.request<User>(`/users/${encodeURIComponent(userId)}`, { method: "PATCH", body: patch });
}

export function changeUserAccess(
  client: ApiClient, user: User, action: AccountAction, reason: string, expiry: string
): Promise<Job | User> {
  return client.request<Job | User>(`/users/${encodeURIComponent(user.id)}/${action}`, {
    method: "POST",
    body: {
      confirm_username: user.username, reason,
      ...(action === "expiry" || action === "enable" ? { expires_on: expiry || null } : {}),
      ...(action === "cancel" ? { job_id: user.pending_job_id } : {})
    }
  });
}

export function createUser(client: ApiClient, payload: UserCreate): Promise<User> {
  return client.request<User>("/users", {
    method: "POST",
    body: payload
  });
}

export function listAccessRoles(client: ApiClient): Promise<AccessRole[]> {
  return client.request<AccessRole[]>("/roles");
}

export function getAccessRole(client: ApiClient, roleId: string): Promise<AccessRole> {
  return client.request<AccessRole>(`/roles/${encodeURIComponent(roleId)}`);
}

export function createAccessRole(client: ApiClient, payload: AccessRoleCreate): Promise<AccessRole> {
  return client.request<AccessRole>("/roles", {
    method: "POST",
    body: payload
  });
}

export function listFolders(client: ApiClient): Promise<Folder[]> {
  return client.request<Folder[]>("/folders");
}

export function getFolder(client: ApiClient, folderId: string): Promise<Folder> {
  return client.request<Folder>(`/folders/${encodeURIComponent(folderId)}`);
}

export function createFolder(client: ApiClient, payload: FolderCreate): Promise<Folder> {
  return client.request<Folder>("/folders", {
    method: "POST",
    body: payload
  });
}

export function listPermissionGrants(client: ApiClient): Promise<PermissionGrant[]> {
  return client.request<PermissionGrant[]>("/permission-grants");
}

export function createPermissionGrant(
  client: ApiClient,
  payload: PermissionGrantCreate
): Promise<PermissionGrant> {
  return client.request<PermissionGrant>("/permission-grants", {
    method: "POST",
    body: payload
  });
}

export function previewRoleRemoval(client: ApiClient, userId: string, roleId: string): Promise<RoleRemovalPreview> {
  return client.request<RoleRemovalPreview>(
    `/users/${encodeURIComponent(userId)}/roles/${encodeURIComponent(roleId)}/removal-preview`
  );
}

export function removeUserRole(
  client: ApiClient, userId: string, roleId: string, reason: string, previewToken: string
): Promise<Job> {
  return client.request<Job>(`/users/${encodeURIComponent(userId)}/roles/${encodeURIComponent(roleId)}`, {
    method: "DELETE", body: { reason, preview_token: previewToken }
  });
}

export function assignUserRole(client: ApiClient, userId: string, roleId: string): Promise<User> {
  return client.request<User>(`/users/${encodeURIComponent(userId)}/roles/${encodeURIComponent(roleId)}`, {
    method: "POST"
  });
}

export function listInboundAuthorizedKeys(client: ApiClient, userId: string): Promise<InboundAuthorizedKey[]> {
  return client.request<InboundAuthorizedKey[]>(`/users/${encodeURIComponent(userId)}/authorized-keys`);
}

export function createInboundAuthorizedKey(
  client: ApiClient,
  userId: string,
  payload: InboundAuthorizedKeyCreate
): Promise<InboundAuthorizedKey> {
  return client.request<InboundAuthorizedKey>(`/users/${encodeURIComponent(userId)}/authorized-keys`, {
    method: "POST",
    body: payload
  });
}

export function updateInboundAuthorizedKeyStatus(
  client: ApiClient,
  userId: string,
  keyId: string,
  payload: SshKeyStatusUpdate
): Promise<InboundAuthorizedKey> {
  return client.request<InboundAuthorizedKey>(
    `/users/${encodeURIComponent(userId)}/authorized-keys/${encodeURIComponent(keyId)}`,
    { method: "PATCH", body: payload }
  );
}

export function listServiceAccountIdentityKeys(
  client: ApiClient,
  userId: string
): Promise<ServiceAccountIdentityKey[]> {
  return client.request<ServiceAccountIdentityKey[]>(
    `/users/${encodeURIComponent(userId)}/service-identity-keys`
  );
}

export function updateServiceAccountIdentityKeyStatus(
  client: ApiClient,
  userId: string,
  keyId: string,
  payload: SshKeyStatusUpdate
): Promise<ServiceAccountIdentityKey> {
  return client.request<ServiceAccountIdentityKey>(
    `/users/${encodeURIComponent(userId)}/service-identity-keys/${encodeURIComponent(keyId)}`,
    { method: "PATCH", body: payload }
  );
}

export function getFleetReadiness(client: ApiClient): Promise<SftpFleetReadiness> {
  return client.request<SftpFleetReadiness>("/users/readiness");
}

export function getFleetWorkflows(client: ApiClient): Promise<FleetWorkflowSummary> {
  return client.request<FleetWorkflowSummary>("/users/workflows");
}

export function getDriftReport(client: ApiClient): Promise<DriftReport> {
  return client.request<DriftReport>("/drift-report");
}

export function listAuditEvents(client: ApiClient): Promise<AuditEvent[]> {
  return client.request<AuditEvent[]>("/audit-events");
}

export function getUserReadiness(client: ApiClient, userId: string): Promise<SftpAccountReadiness> {
  return client.request<SftpAccountReadiness>(`/users/${encodeURIComponent(userId)}/readiness`);
}

export function getUserNextSteps(client: ApiClient, userId: string): Promise<AdminNextSteps> {
  return client.request<AdminNextSteps>(`/users/${encodeURIComponent(userId)}/next-steps`);
}

export function getUserWorkflowEvents(
  client: ApiClient,
  userId: string,
  eventType?: string
): Promise<UserWorkflowEvents> {
  const query = eventType !== undefined && eventType.length > 0 ? `?event_type=${encodeURIComponent(eventType)}` : "";
  return client.request<UserWorkflowEvents>(`/users/${encodeURIComponent(userId)}/workflow-events${query}`);
}

export function createUserWorkflowReconcileJob(
  client: ApiClient,
  userId: string
): Promise<WorkflowReconcileJobResult> {
  return client.request<WorkflowReconcileJobResult>(`/users/${encodeURIComponent(userId)}/workflow/reconcile-job`, {
    method: "POST"
  });
}

export function createBulkWorkflowReconcileJob(
  client: ApiClient,
  payload: BulkWorkflowReconcileJobRequest
): Promise<BulkWorkflowReconcileJobResult> {
  return client.request<BulkWorkflowReconcileJobResult>("/users/workflows/reconcile-job", {
    method: "POST",
    body: payload
  });
}

export function listJobs(client: ApiClient): Promise<Job[]> {
  return client.request<Job[]>("/jobs");
}

export function getJob(client: ApiClient, jobId: string): Promise<Job> {
  return client.request<Job>(`/jobs/${encodeURIComponent(jobId)}`);
}

export function listJobActions(client: ApiClient, jobId: string): Promise<JobActionList> {
  return client.request<JobActionList>(`/jobs/${encodeURIComponent(jobId)}/actions`);
}

export function approveJobAction(
  client: ApiClient,
  jobId: string,
  actionId: string,
  reason: string,
  cutoffDigest?: string
): Promise<JobActionApprovalResponse> {
  return client.request<JobActionApprovalResponse>(
    `/jobs/${encodeURIComponent(jobId)}/actions/${encodeURIComponent(actionId)}/approve`,
    { method: "POST", body: { reason, ...(cutoffDigest ? {cutoff_digest: cutoffDigest} : {}) } satisfies JobActionApprovalRequest }
  );
}

export function reapproveJobAction(
  client: ApiClient,
  jobId: string,
  actionId: string,
  reason: string
): Promise<JobActionApprovalResponse> {
  return client.request<JobActionApprovalResponse>(
    `/jobs/${encodeURIComponent(jobId)}/actions/${encodeURIComponent(actionId)}/reapprove`,
    { method: "POST", body: { reason } satisfies JobActionApprovalRequest }
  );
}
