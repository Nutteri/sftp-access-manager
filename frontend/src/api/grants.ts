import type { ApiClient } from "./client";
import type { Job, JobAction, PermissionGrant, PermissionGrantCreate, PlannedAction } from "./types";

export type Operation = "disable" | "enable" | "delete" | "update";
export type Change = { operation: Operation; permission?: PermissionGrantCreate["permission"] };
export type Impact = {
  before: string | null;
  after: string | null;
  members: Array<{
    username: string;
    before: string | null;
    after: string | null;
    impact: string;
    remaining_roles: string[];
  }>;
  actions: PlannedAction[] | null;
  preview_token: string;
};

export type Selection = { grant_ids: string[]; expires_at: string | null };
export type BatchPreview = {
  preview_token: string;
  pairs: Array<Impact & { role: string; path: string; grant_ids: string[] }>;
};
export type BatchResult = { batch_id: string; expires_at: string | null; jobs: Job[] };

export function previewBatch(client: ApiClient, selection: Selection): Promise<BatchPreview> {
  return client.request("/grant-revocations/preview", { method: "POST", body: selection });
}

export function revokeBatch(client: ApiClient, selection: Selection, reason: string, token: string): Promise<BatchResult> {
  return client.request("/grant-revocations", {
    method: "POST", body: { ...selection, reason, preview_token: token }
  });
}

export function cancelExpiry(client: ApiClient, grant: PermissionGrant, reason: string): Promise<PermissionGrant> {
  return client.request(base(grant.id) + "/cancel-expiry", {
    method: "POST", body: { expires_at: grant.expires_at, reason }
  });
}

export type Enforcement = {
  status: string;
  job: Job | null;
  actions: JobAction[];
  outstanding: PlannedAction[] | null;
};

const base = (id: string) => "/permission-grants/" + encodeURIComponent(id);

export function enforcement(client: ApiClient, id: string): Promise<Enforcement> {
  return client.request(base(id) + "/enforcement");
}

export function preview(client: ApiClient, id: string, change: Change): Promise<Impact> {
  return client.request(base(id) + "/preview", { method: "POST", body: change });
}

export function confirmGrant(client: ApiClient, id: string, change: Change, reason: string, token: string): Promise<Job> {
  const operation = change.operation;
  const suffix = operation === "disable" || operation === "enable" ? "/" + operation : "";
  return client.request(base(id) + suffix, {
    method: operation === "delete" ? "DELETE" : operation === "update" ? "PATCH" : "POST",
    body: { reason, permission: change.permission, preview_token: token }
  });
}

export function reconcileGrant(client: ApiClient, grant: PermissionGrant, reason: string): Promise<Job> {
  const pair = "/roles/" + encodeURIComponent(grant.role_id) + "/folders/" + encodeURIComponent(grant.folder_id);
  return client.request(pair + "/reconcile", { method: "POST", body: { reason } });
}
