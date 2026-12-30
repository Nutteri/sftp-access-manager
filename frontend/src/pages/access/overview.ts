export type Progress = {id:string; status:string; applied:number; total:number; waiting:number};
type Source = {grant_id?:string; role_id:string; role:string; permission:string; expires_at:string | null};
export type Folder = {id:string; path:string; permission:string; effective:boolean; sources:Source[]};
type Credential = {
  origin?:string|null;
  status:string; fingerprint:string | null; expires_at:string | null; downloaded_at:string | null;
  issued_at:string | null; installation:Progress | null;
};
export type Account = {
  target_id:string | null; username:string; access:string; target_status:string; target_expires_on:string | null;
  expires_at:string | null; other_assignments:number; folders:Folder[]; credential:Credential;
  provisioning:Progress | null; removals:Progress[];
};
type Person = {id:string; username:string; active:boolean; provisioning_policy?:import("../../components/KeyProvisioning").Method; enrollment_policy:string; accounts:Account[]};
export type Overview = {root:string; total:number; people:Person[]};

export function jobState(job: Progress): string {
  if (job.status === "succeeded") return "Completed";
  if (job.status !== "pending") return job.status[0].toUpperCase()+job.status.slice(1);
  if (job.waiting) return "Awaiting approval";
  return job.applied ? "In progress" : "Queued";
}
export const accessLabels:Record<string,string> = {
  active:"Active", disabled:"Disabled", expired:"Expired", user_disabled:"End user disabled",
  target_unavailable:"Target unavailable", provisioning:"Provisioning", blocked:"Blocked"
};
export const keyLabels:Record<string,string> = {
  none:"No key issued", ready:"Ready for pickup", imported:"Key imported", downloaded:"Downloaded", expired:"Expired",
  revoked:"Revoked", unavailable:"Unavailable", rotation_required:"Rotation required",
  approval:"Awaiting approval", pending:"Queued for installation", failed:"Installation failed"
};
