export type Policy = "automatic" | "manual";
type Permission = "read" | "write";
type Account = { id: string; username: string };
export type Options = {
  root: string;
  defaults: { parent: string; enrollment_policy: Policy; owner: string | null; group: string | null; mode: string };
  people: Account[];
  targets: Account[];
  folders: { id: string; path: string }[];
  roles: { id: string; name: string }[];
  version: number;
};
export type Grant = {
  folder_id?: string | null;
  new_path?: string | null;
  role_id?: string | null;
  permission: Permission;
  expires_at?: string | null;
};
export type Intent = {
  person_id?: string | null;
  new_person?: string | null;
  provisioning_policy?: import("../../components/KeyProvisioning").Method | null;
  enrollment_policy?: Policy | null;
  target_id?: string | null;
  new_target?: string | null;
  entitlement_expires_at?: string | null;
  access: Grant[];
  justification?: string | null;
};
export type Draft = { provisioning_job_id?: string | null; id: string; status: string; version: number; intent: Intent };
export type Plan = {
  digest: string;
  root: string; person: string; target: string; create_target: boolean; create_person: boolean;
  provisioning_policy?: import("../../components/KeyProvisioning").Method;
  enrollment_policy: Policy; existing_end_users: number; inherited: Record<string, Permission>;
  warnings: string[]; blockers: string[]; defaults_version: number;
  access: (Grant & { path: string; role?: string; linux_group?: string;
    operation: "inherited" | "assign_role" | "create_role_and_grant";
    new_folder?: { owner: string | null; group: string | null; mode: string } })[];
};
export const base = "/access-requests";
export const rights = {read: "Read only", write: "Read and write"};
export function localTime(iso?: string | null): string {
  if (!iso) return "";
  const time = new Date(iso);
  return new Date(time.getTime() - time.getTimezoneOffset() * 60000).toISOString().slice(0, 16);
}
export function expiry(input: string): string | null {
  return input ? new Date(input).toISOString() : null;
}
export function issues(intent: Intent, options: Options): string | undefined {
  const end = intent.entitlement_expires_at;
  const paths = new Set<string>();
  if (end && Date.parse(end) <= Date.now()) return "Choose a future account expiry.";
  for (const grant of intent.access) {
    if (grant.role_id && !options.roles.some(role => role.id === grant.role_id)) return "Choose an available role.";
    const path = grant.new_path || options.folders.find(f => f.id === grant.folder_id)?.path;
    if (!path) return "Choose an available folder.";
    if (paths.has(path)) return "Choose each folder only once.";
    paths.add(path);
    if (grant.expires_at) {
      if (intent.target_id) return "Choose a dedicated account for individual folder expiry.";
      if (Date.parse(grant.expires_at) <= Date.now() || (end && Date.parse(grant.expires_at) > Date.parse(end)))
        return "Folder expiry must be in the future and within the account access period.";
    }
  }
}
