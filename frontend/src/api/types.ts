export type PrincipalType = "superuser" | "administrative_user" | "end_user";

export type HealthResponse = {
  status: string;
};

export type UserProfile = {
  description?: string | null;
  owner?: string | null;
  contact_email?: string | null;
};

export type UserPatch = UserProfile & { sftp_root_folder_id?: string | null };
export type AccountAction = "disable" | "delete" | "enable" | "suspend" | "expiry" | "cancel";

export type User = UserProfile & {
  expires_on?: string | null;
  expired?: boolean;
  suspended?: boolean;
  pending_operation?: string | null;
  pending_job_id?: string | null;
  can_edit?: boolean;
  can_change_root?: boolean;
  can_suspend?: boolean;
  can_enable?: boolean;
  can_set_expiry?: boolean;
  can_cancel?: boolean;
  disable_job_id?: string | null;
  disable_applied?: boolean;
  delete_job_id?: string | null;
  can_disable?: boolean;
  can_delete?: boolean;
  id: string;
  username: string;
  enabled: boolean;
  sftp_root_folder_id: string | null;
  sftp_root_path: string | null;
  roles?: AccessRoleSummary[];
};

export type UserCreate = UserProfile & {
  username: string;
  enabled: boolean;
  sftp_root_folder_id?: string | null;
};

export type RoleRemovalPreview = {
  preview_token: string;
  changes: { path: string; before: string; after: string | null; remaining_roles: string[] }[];
};

export type AccessRoleSummary = {
  can_remove?: boolean;
  id: string;
  name: string;
  linux_group?: string;
};

export type AccessRole = {
  id: string;
  name: string;
  linux_group: string;
  description: string | null;
  member_count?: number;
  enabled?: boolean;
  managed_gid?: number | null;
  delete_job_id?: string | null;
};

export type AccessRoleCreate = {
  name: string;
  linux_group: string;
  description?: string | null;
};

export type Folder = {
  enabled?: boolean;
  retirement_job_id?: string | null;
  id: string;
  path: string;
  owner: string;
  group: string;
  mode: number;
  description: string | null;
};

export type FolderCreate = {
  path: string;
  description?: string | null;
};

export type PermissionGrant = {
  access_enabled?: boolean;
  expires_at?: string | null;
  scheduled_by?: string | null;
  schedule_reason?: string | null;
  enabled?: boolean;
  disabled_by?: string | null;
  disabled_at?: string | null;
  disable_reason?: string | null;
  id: string;
  role_id: string;
  folder_id: string;
  permission: "read" | "write" | "manage";
  recursive: boolean;
};

export type PermissionGrantCreate = {
  expires_at?: string;
  schedule_reason?: string;
  role_id: string;
  folder_id: string;
  permission: "read" | "write";
  recursive: boolean;
};

export type InboundAuthorizedKey = {
  entitlement_id?: string | null;
  id: string;
  purpose: "inbound_authorized_key";
  user_id: string;
  public_key: string;
  fingerprint: string;
  label: string | null;
  enabled: boolean;
  created_at: string | null;
  updated_at?: string | null;
};

export type InboundAuthorizedKeyCreate = {
  public_key: string;
  fingerprint: string;
  label?: string | null;
  enabled: boolean;
};

export type ServiceAccountIdentityKey = {
  id: string;
  purpose: "service_account_identity_key";
  user_id: string;
  public_key: string;
  private_key_reference?: string;
  fingerprint: string;
  label: string | null;
  algorithm: string | null;
  enabled: boolean;
  created_at: string | null;
  updated_at?: string | null;
};

export type SshKeyStatusUpdate = {
  enabled: boolean;
};

export type RemediationHint = {
  issue_type: string;
  title: string;
  description: string;
  recommended_action: string;
};

export type SftpAccountReadinessCheck = {
  name: string;
  status: string;
  severity: string;
  details: string;
  issue_type: string | null;
  remediation_hint: RemediationHint | null;
};

export type SftpAccountReadiness = {
  user_id: string;
  username: string;
  overall_status: string;
  checks: SftpAccountReadinessCheck[];
};

export type SftpFleetReadinessCounts = {
  healthy: number;
  warning: number;
  failed: number;
  unknown: number;
  issue_counts: Record<string, number>;
};

export type SftpAccountReadinessSummary = {
  user_id: string;
  username: string;
  overall_status: string;
  blocking_issue_count: number;
  warning_count: number;
  pending_action_count: number;
  pending_approval_count: number;
  managed_root: string | null;
};

export type SftpFleetReadiness = {
  summary: SftpFleetReadinessCounts;
  users: SftpAccountReadinessSummary[];
};

export type FleetWorkflowTotals = {
  users_needing_attention: number;
  users_with_pending_approvals: number;
  users_with_reconciliation_needed: number;
  healthy_users: number;
};

export type UserWorkflowSummary = {
  user_id: string;
  username: string;
  overall_status: string;
  issue_count: number;
  next_step_count: number;
  top_issue_type: string | null;
  top_action_type: string | null;
  priority: string;
};

export type FleetWorkflowSummary = {
  totals: FleetWorkflowTotals;
  issue_counts: Record<string, number>;
  action_counts: Record<string, number>;
  users: UserWorkflowSummary[];
};

export type AdminActionDescriptor = {
  action_type: string;
  label: string;
  method: string;
  route: string;
  query_params: Record<string, string>;
  body_template: Record<string, unknown> | null;
  creates_state: boolean;
  executes_linux: boolean;
  requires_confirmation: boolean;
  required_permission: string;
};

export type AdminNextStep = {
  step_type: string;
  issue_type: string;
  title: string;
  description: string;
  recommended_action: string;
  related_user_id: string;
  related_username: string;
  related_scope: string | null;
  severity: string;
  status: string;
  suggested_route: string | null;
  action_descriptor: AdminActionDescriptor;
  creates_state: boolean;
  executes_linux: boolean;
};

export type AdminNextSteps = {
  user_id: string;
  username: string;
  next_steps: AdminNextStep[];
};

export type WorkflowEvent = {
  timestamp: string;
  event_type: string;
  actor: string;
  user_id: string;
  username: string;
  job_id: string | null;
  action_id: string | null;
  status: string | null;
  details: Record<string, unknown>;
  source: string;
};

export type UserWorkflowEvents = {
  user_id: string;
  username: string;
  event_count: number;
  latest_event: string | null;
  events: WorkflowEvent[];
};

export type WorkflowReconcileJobResult = {
  job_id: string;
  job_status: string;
  action_count: number;
  action_types: string[];
  approval_required: boolean;
  job_route: string;
};

export type BulkWorkflowReconcileJobRequest = {
  user_ids: string[];
  reason?: string | null;
};

export type BulkWorkflowReconcileJobResult = WorkflowReconcileJobResult & {
  user_count: number;
};

export type Job = {
  id: string;
  kind: string;
  status: string;
  dry_run: boolean;
  payload: Record<string, unknown>;
  result: Record<string, unknown>;
  logs: string[];
  error: string | null;
  created_at: string;
  updated_at: string;
};

export type JobAction = {
  id: string;
  job_id: string;
  action_index: number;
  action_kind: string;
  canonical_action_kind: string;
  description: string;
  parameters: Record<string, unknown>;
  planned_action_hash: string;
  resource_type: string | null;
  resource_scope: string | null;
  resource_id: string | null;
  managed_root: string | null;
  approval_required: boolean;
  approved: boolean;
  approved_by: string | null;
  approved_at: string | null;
  approval_reason: string | null;
  apply_status: string;
  applied_by: string | null;
  applied_at: string | null;
  apply_error: string | null;
  execution_attempts: number;
  created_at: string;
  updated_at: string;
};

export type JobActionList = {
  actions: JobAction[];
};

export type JobActionApprovalRequest = {
  reason: string;
};

export type JobActionApprovalResponse = {
  action: JobAction;
};

export type PlannedAction = {
  kind: string;
  description: string;
  parameters: Record<string, unknown>;
  destructive: boolean;
  requires_approval: boolean;
};

export type DriftItem = {
  severity: string;
  resource_type: string;
  resource_id: string;
  message: string;
  desired_state: Record<string, unknown>;
  actual_state: Record<string, unknown>;
  suggested_planned_action: PlannedAction | null;
};

export type DriftReport = {
  has_drift: boolean;
  items: DriftItem[];
};

export type AuditEvent = {
  id: string;
  actor: string;
  action: string;
  target_type: string;
  target_id: string | null;
  result: string | null;
  message: string | null;
  metadata: Record<string, unknown>;
  details: Record<string, unknown>;
  timestamp: string;
};

export type AdminPrincipal = {
  id: string;
  username: string;
  principal_type: PrincipalType;
  display_name: string | null;
  email: string | null;
  is_active: boolean;
  created_at: string;
  updated_at: string;
  disabled_at: string | null;
};

export type AdminPrincipalCreate = {
  username: string;
  principal_type: Exclude<PrincipalType, "end_user">;
  display_name?: string | null;
  email?: string | null;
  is_active: boolean;
};

export type AdminPrincipalUpdate = {
  display_name?: string | null;
  email?: string | null;
  is_active?: boolean;
};

export type AdminRole = {
  id: string;
  name: string;
  description: string | null;
  is_system_role: boolean;
  is_active: boolean;
  permissions: string[];
};

export type AdminScope = {
  id: string;
  scope_type: string;
  scope_value: string;
  description: string | null;
  created_at: string;
  updated_at: string;
};

export type AdminRoleAssignment = {
  id: string;
  principal: AdminPrincipal;
  role: AdminRole;
  scope: AdminScope;
  assigned_by_principal_id: string | null;
  is_active: boolean;
  created_at: string;
  revoked_at: string | null;
};

export type AdminRoleAssignmentCreate = {
  principal_id: string;
  role_id: string;
  scope_id: string;
};

export type ApiErrorBody = {
  detail?: unknown;
  message?: string;
};
