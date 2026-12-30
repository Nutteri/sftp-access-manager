import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { createMemoryRouter, RouterProvider } from "react-router-dom";

import { PrincipalProvider } from "../../test/PrincipalProvider";
import { appRoutes } from "../../routes";

const adminPrincipal = {
  id: "principal-ops",
  username: "ops-admin",
  principal_type: "administrative_user",
  display_name: "Ops Admin",
  email: "ops@example.test",
  is_active: true,
  created_at: "2026-01-01T00:00:00Z",
  updated_at: "2026-01-01T00:00:00Z",
  disabled_at: null
};

const folderRoot = {
  id: "folder-root",
  path: "/sftp/customer-a",
  owner: "alice",
  group: "sftp_customer_a",
  mode: 488,
  description: "Customer A root"
};

const folderInbound = {
  id: "folder-inbound",
  path: "/sftp/customer-a/inbound",
  owner: "alice",
  group: "sftp_customer_a_upload",
  mode: 504,
  description: null
};

const alice = {
  id: "user-alice",
  username: "alice",
  enabled: true,
  sftp_root_folder_id: "folder-root",
  sftp_root_path: "/sftp/customer-a"
};

const uploadRole = {
  id: "role-upload",
  name: "customer_a_upload",
  linux_group: "sftp_customer_a_upload",
  description: "Upload access"
};

const readRole = {
  id: "role-read",
  name: "customer_a_read",
  linux_group: "sftp_customer_a_read",
  description: null
};

const grant = {
  id: "grant-read",
  role_id: "role-read",
  folder_id: "folder-root",
  permission: "read",
  recursive: false
};

const inboundKey = {
  id: "inbound-key-1",
  purpose: "inbound_authorized_key",
  user_id: "user-alice",
  public_key: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEapikeymaterial1234567890 Alice laptop",
  fingerprint: "SHA256:inbound",
  label: "Alice laptop",
  enabled: true,
  created_at: "2026-01-01T00:00:00Z"
};

const disabledInboundKey = {
  ...inboundKey,
  id: "inbound-key-disabled",
  fingerprint: "SHA256:disabled",
  label: "Disabled laptop",
  enabled: false
};

const serviceIdentityKey = {
  id: "service-key-1",
  purpose: "service_account_identity_key",
  user_id: "user-alice",
  public_key: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEserviceidentity1234567890",
  private_key_reference: "/run/secrets/service-key",
  fingerprint: "SHA256:service",
  label: "Service identity",
  algorithm: "ssh-ed25519",
  enabled: true,
  created_at: "2026-01-02T00:00:00Z"
};

const disabledServiceIdentityKey = {
  ...serviceIdentityKey,
  id: "service-key-disabled",
  fingerprint: "SHA256:service-disabled",
  label: "Disabled service identity",
  enabled: false
};

const userReadiness = {
  user_id: "user-alice",
  username: "alice",
  overall_status: "warning",
  checks: [
    {
      name: "Inbound key metadata",
      status: "warning",
      severity: "warning",
      details: "No enabled inbound SSH key metadata is configured",
      issue_type: "missing_key_metadata",
      remediation_hint: {
        issue_type: "missing_key_metadata",
        title: "Inbound key metadata missing",
        description: "No enabled inbound SSH key metadata is configured for the managed account.",
        recommended_action: "Add approved inbound public-key metadata if this account should accept inbound access."
      }
    }
  ]
};

const nextSteps = {
  user_id: "user-alice",
  username: "alice",
  next_steps: [
    {
      step_type: "reconciliation_review",
      issue_type: "missing_sftp_root",
      title: "Review reconciliation",
      description: "A reconcile plan is recommended for this managed user.",
      recommended_action: "Create a reviewable reconcile job.",
      related_user_id: "user-alice",
      related_username: "alice",
      related_scope: "/sftp/customer-a",
      severity: "warning",
      status: "open",
      suggested_route: "/reconcile/plan",
      action_descriptor: {
        action_type: "view_reconcile_plan",
        label: "View reconcile plan",
        method: "GET",
        route: "/reconcile/plan",
        query_params: {},
        body_template: null,
        creates_state: false,
        executes_linux: false,
        requires_confirmation: false,
        required_permission: "reconcile_plan.read"
      },
      creates_state: false,
      executes_linux: false
    },
    {
      step_type: "metadata_entry",
      issue_type: "missing_key_metadata",
      title: "Add inbound key metadata",
      description: "A key metadata entry is recommended.",
      recommended_action: "Open key management and add approved metadata.",
      related_user_id: "user-alice",
      related_username: "alice",
      related_scope: "/sftp/customer-a",
      severity: "warning",
      status: "open",
      suggested_route: "/users/user-alice/authorized-keys",
      action_descriptor: {
        action_type: "open_key_metadata",
        label: "Open authorized keys",
        method: "GET",
        route: "/users/user-alice/authorized-keys",
        query_params: {},
        body_template: null,
        creates_state: false,
        executes_linux: false,
        requires_confirmation: false,
        required_permission: "authorized_key.read"
      },
      creates_state: false,
      executes_linux: false
    },
    {
      step_type: "metadata_review",
      issue_type: "service_identity_key_disabled",
      title: "Review service identity keys",
      description: "A service identity key status check requires review.",
      recommended_action: "Open service identity keys and verify the enabled state.",
      related_user_id: "user-alice",
      related_username: "alice",
      related_scope: "/sftp/customer-a",
      severity: "warning",
      status: "open",
      suggested_route: "/users/user-alice/service-identity-keys",
      action_descriptor: {
        action_type: "open_service_identity_key_metadata",
        label: "Open service identity keys",
        method: "GET",
        route: "/users/user-alice/service-identity-keys",
        query_params: {},
        body_template: null,
        creates_state: false,
        executes_linux: false,
        requires_confirmation: false,
        required_permission: "service_identity_key.read"
      },
      creates_state: false,
      executes_linux: false
    }
  ]
};

const workflowEvents = {
  user_id: "user-alice",
  username: "alice",
  event_count: 0,
  latest_event: null,
  events: []
};

const workflowJobResult = {
  job_id: "job-workflow-1",
  job_status: "pending",
  action_count: 2,
  action_types: ["create_directory", "set_acl"],
  approval_required: true,
  job_route: "/jobs/job-workflow-1"
};

describe("desired-state management pages", () => {
  it.each([false, true])("confirms only the available retirement stage (disabled=%s)", async (disabled) => {
    const calls: RequestCall[] = [];
    mockDesiredStateFetch(calls, { retirement: disabled ? "delete" : "disable" });
    renderRoute("/users/user-alice");
    const stage = disabled ? "delete" : "disable";
    fireEvent.click(await screen.findByRole("button", { name: disabled ? "Delete user" : "Disable user" }));
    expect(screen.queryByRole("button", { name: disabled ? "Disable user" : "Delete user" })).toBeNull();
    const submit = screen.getByRole("button", { name: disabled ? "Request deletion" : "Request disable" });
    fireEvent.change(screen.getByLabelText(/Reason for/), { target: { value: "Leave" } });
    expect(submit).toBeDisabled();
    fireEvent.change(screen.getByLabelText("Type alice to confirm"), { target: { value: "alice" } });
    fireEvent.click(submit);
    expect(await screen.findByRole("link", { name: "review job" })).toHaveAttribute("href", "/jobs/offboard");
    expect(calls.filter((call) => call.method === "POST")).toEqual([{
      path: `/users/user-alice/${stage}`, method: "POST", body: { confirm_username: "alice", reason: "Leave" }
    }]);
  });

  it("shows a pending job without exposing deletion", async () => {
    mockDesiredStateFetch([], { retirement: "pending" });
    renderRoute("/users/user-alice");
    expect(await screen.findByRole("link", { name: "review job" })).toHaveAttribute("href", "/jobs/pending");
    expect(screen.queryByRole("button", { name: "Delete user" })).toBeNull();
  });

  beforeEach(() => {
    vi.restoreAllMocks();
    localStorage.setItem("sftpAccessManager.devPrincipal", "ops-admin");
    localStorage.setItem("sftpAccessManager.devPrincipalMode", "administrative_user");
  });

  it("edits contact details and clears a managed root without sending the username", async () => {
    const calls: RequestCall[] = [];
    mockDesiredStateFetch(calls, { edit: true });
    renderRoute("/users/user-alice");
    fireEvent.click(await screen.findByRole("button", { name: "Edit user" }));
    const form = within(screen.getByRole("form", { name: "Edit user" }));
    expect(form.queryByLabelText("Username")).toBeNull();
    fireEvent.change(await form.findByLabelText("Managed root"), { target: { value: "" } });
    fireEvent.change(form.getByLabelText("Account owner"), { target: { value: "Finance" } });
    fireEvent.change(form.getByLabelText("Contact email"), { target: { value: "a@example.org" } });
    fireEvent.click(form.getByRole("button", { name: "Save changes" }));
    expect(await screen.findByText("User updated.")).toBeInTheDocument();
    expect(calls.find((call) => call.method === "PATCH")?.body).toEqual({
      owner: "Finance", contact_email: "a@example.org", sftp_root_folder_id: null
    });
  });

  it.each([
    ["suspend", "Suspend user", "Request suspension"],
    ["enable", "Re-enable user", "Request reactivation"],
    ["expiry", "Change expiration", "Request expiration change"],
    ["cancel", "Cancel pending request", "Confirm cancellation"]
  ])("submits a confirmed %s action", async (action, label, submit) => {
    const calls: RequestCall[] = [];
    mockDesiredStateFetch(calls, { action });
    renderRoute("/users/user-alice");
    fireEvent.click(await screen.findByRole("button", { name: label }));
    const form = within(screen.getByRole("form", { name: label }));
    const button = form.getByRole("button", { name: submit });
    expect(button).toBeDisabled();
    fireEvent.change(form.getByLabelText("Type alice to confirm"), { target: { value: "alice" } });
    fireEvent.change(form.getByLabelText(/Reason for/), { target: { value: "Ticket 123" } });
    if (action === "expiry") {
      fireEvent.change(form.getByLabelText("Expiration date (UTC)"), { target: { value: "2099-01-02" } });
    }
    fireEvent.click(button);
    await waitFor(() => expect(calls.filter((call) => call.method === "POST")).toEqual([{
      method: "POST", path: "/users/user-alice/" + action, body: {
        confirm_username: "alice", reason: "Ticket 123",
        ...(action === "expiry" ? { expires_on: "2099-01-02" } : {}),
        ...(action === "enable" ? { expires_on: null } : {}),
        ...(action === "cancel" ? { job_id: "job-1" } : {})
      }
    }]));
  });

  it("renders user list desired-state fields", async () => {
    mockDesiredStateFetch();
    renderRoute("/users");

    expect(await screen.findByRole("heading", { name: "Target accounts" })).toBeInTheDocument();
    expect(await screen.findByRole("link", { name: "alice" })).toBeInTheDocument();
    expect(screen.getByText("enabled")).toBeInTheDocument();
    expect(screen.getByText("/sftp/customer-a")).toBeInTheDocument();
    expect(screen.getByText("customer_a_upload")).toBeInTheDocument();
  });

  it("creates a managed user and shows success feedback", async () => {
    const calls: RequestCall[] = [];
    mockDesiredStateFetch(calls);
    renderRoute("/users");

    fireEvent.click(await screen.findByRole("link", { name: "Create target account" }));
    const form = await screen.findByRole("form", { name: "Create target account form" });
    fireEvent.change(within(form).getByLabelText("Username"), { target: { value: "bob" } });
    fireEvent.change(within(form).getByLabelText("Managed root"), { target: { value: "folder-root" } });
    fireEvent.click(within(form).getByRole("button", { name: "Create target account" }));

    await waitFor(() =>
      expect(calls).toContainEqual({
        path: "/users",
        method: "POST",
        body: { username: "bob", enabled: true, sftp_root_folder_id: "folder-root" }
      })
    );
    expect(await screen.findByText("Created bob.")).toBeInTheDocument();
  });

  it("shows backend validation errors from create forms", async () => {
    mockDesiredStateFetch([], { folderCreateStatus: 422 });
    cleanup();
    renderRoute("/folders");

    fireEvent.click(await screen.findByRole("link", { name: "Create folder" }));
    const form = await screen.findByRole("form", { name: "Create managed folder" });
    fireEvent.change(within(form).getByLabelText("Path"), { target: { value: "../escape" } });
    fireEvent.click(within(form).getByRole("button", { name: "Create folder" }));

    expect(await screen.findByText("path must stay below the managed root")).toBeInTheDocument();
  });

  it("creates access roles, folders, and grants with expected payloads", async () => {
    const calls: RequestCall[] = [];
    mockDesiredStateFetch(calls);

    renderRoute("/roles");
    fireEvent.click(await screen.findByRole("link", { name: "Create role" }));
    const roleForm = await screen.findByRole("form", { name: "Create access role" });
    fireEvent.change(within(roleForm).getByLabelText("Name"), { target: { value: "customer_b_upload" } });
    fireEvent.change(within(roleForm).getByLabelText("Linux group"), { target: { value: "sftp_customer_b_upload" } });
    fireEvent.click(within(roleForm).getByRole("button", { name: "Create role" }));
    await waitFor(() =>
      expect(calls).toContainEqual({
        path: "/roles",
        method: "POST",
        body: { name: "customer_b_upload", linux_group: "sftp_customer_b_upload", description: null }
      })
    );

    cleanup();
    renderRoute("/folders");
    fireEvent.click(await screen.findByRole("link", { name: "Create folder" }));
    const folderForm = await screen.findByRole("form", { name: "Create managed folder" });
    fireEvent.change(within(folderForm).getByLabelText("Path"), { target: { value: "/sftp/customer-b" } });
    fireEvent.click(within(folderForm).getByRole("button", { name: "Create folder" }));
    await waitFor(() =>
      expect(calls).toContainEqual({
        path: "/folders",
        method: "POST",
        body: {
          path: "/sftp/customer-b",
          description: null
        }
      })
    );

    cleanup();
    renderRoute("/grants");
    fireEvent.click(await screen.findByRole("link", { name: "Create grant" }));
    const grantForm = await screen.findByRole("form", { name: "Create permission grant" });
    await waitFor(() => expect(within(grantForm).getByLabelText("Role")).toHaveValue("role-upload"));
    expect(within(grantForm).queryByRole("option", { name: "manage" })).toBeNull();
    fireEvent.change(within(grantForm).getByLabelText("Permission"), { target: { value: "write" } });
    fireEvent.click(within(grantForm).getByRole("button", { name: "Create grant" }));
    await waitFor(() =>
      expect(calls).toContainEqual({
        path: "/permission-grants",
        method: "POST",
        body: { role_id: "role-upload", folder_id: "folder-root", permission: "write", recursive: false }
      })
    );
  });

  it("assigns an access role to a user from the detail page", async () => {
    const calls: RequestCall[] = [];
    mockDesiredStateFetch(calls);
    renderRoute("/users/user-alice");

    expect(await screen.findByRole("heading", { name: "alice", level: 2 })).toBeInTheDocument();
    const form = await screen.findByRole("form", { name: "Assign access role" });
    fireEvent.change(within(form).getByLabelText("Access role"), { target: { value: "role-read" } });
    fireEvent.click(within(form).getByRole("button", { name: "Assign role" }));

    await waitFor(() =>
      expect(calls).toContainEqual({
        path: "/users/user-alice/roles/role-read",
        method: "POST",
        body: undefined
      })
    );
    expect(await screen.findByText("Assigned role to alice.")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Remove role customer_a_upload" })).toBeEnabled();
  });

  it("previews overlapping grants and requires confirmation before requesting Linux removal", async () => {
    const calls: RequestCall[] = [];
    mockDesiredStateFetch(calls);
    renderRoute("/users/user-alice");
    const button = await screen.findByRole("button", { name: "Remove role customer_a_upload" });
    fireEvent.click(button);
    const form = await screen.findByRole("form", { name: "Review role removal" });
    expect(within(form).getByText("No access")).toBeInTheDocument();
    expect(within(form).getByText("backup_read")).toBeInTheDocument();
    expect(within(form).getByRole("button", { name: "Confirm removal" })).toBeDisabled();
    fireEvent.click(within(form).getByRole("button", { name: "Cancel" }));
    expect(calls.some((call) => call.method === "DELETE")).toBe(false);
    fireEvent.click(button);
    fireEvent.change(await screen.findByLabelText("Reason for removing role"), { target: { value: "Team change" } });
    fireEvent.click(screen.getByRole("button", { name: "Confirm removal" }));
    expect(await screen.findByRole("link", { name: "Review removal job" })).toHaveAttribute("href", "/jobs/remove-1");
    expect(calls.filter((call) => call.method === "DELETE")).toEqual([{
      path: "/users/user-alice/roles/role-upload", method: "DELETE",
      body: { reason: "Team change", preview_token: "snapshot" }
    }]);
    await waitFor(() => expect(screen.queryByRole("button", { name: /Remove role/ })).toBeNull());
  });

  it("creates a single-user reconcile job from next steps", async () => {
    const calls: RequestCall[] = [];
    mockDesiredStateFetch(calls);
    const router = renderRoute("/users/user-alice");

    expect(await screen.findByRole("heading", { name: "alice", level: 2 })).toBeInTheDocument();
    fireEvent.click(await screen.findByRole("button", { name: "Plan synchronization" }));
    expect(screen.getByRole("dialog")).toHaveTextContent("No Linux changes are executed.");
    fireEvent.click(screen.getByRole("button", { name: "Create Job" }));

    await waitFor(() =>
      expect(calls).toContainEqual({
        path: "/users/user-alice/workflow/reconcile-job",
        method: "POST",
        body: undefined
      })
    );
    expect(await screen.findByLabelText("Workflow job creation result")).toHaveTextContent("job-workflow-1");
    fireEvent.click(screen.getByRole("link", { name: "View Job" }));
    await waitFor(() => expect(router.state.location.pathname).toBe("/jobs/job-workflow-1"));
  });

  it.each(["disable", "enable", "delete", "update"])("previews and confirms grant %s", async operation => {
    const calls: RequestCall[] = [];
    mockDesiredStateFetch(calls, { disabledGrant: ["enable", "delete"].includes(operation) });
    renderRoute("/grants");
    fireEvent.click(await screen.findByRole("button", { name: "Manage" }));
    expect(await screen.findByText(/Enforcement · enforced/)).toBeInTheDocument();
    fireEvent.change(screen.getByLabelText("Operation"), { target: { value: operation } });
    expect(screen.queryByRole("button", { name: /Confirm/ })).not.toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Preview impact" }));
    const confirm = await screen.findByRole("button", { name: "Confirm " + operation });
    expect(confirm).toBeDisabled();
    expect(screen.getByText("backup_read")).toBeInTheDocument();
    fireEvent.change(screen.getByLabelText("Reason"), { target: { value: "Review access" } });
    fireEvent.click(confirm);
    expect(await screen.findByRole("link", { name: "Review job" })).toHaveAttribute("href", "/jobs/grant-job");
    expect(calls).toContainEqual({
      path: "/permission-grants/grant-read" + (["disable", "enable"].includes(operation) ? "/" + operation : ""),
      method: operation === "delete" ? "DELETE" : operation === "update" ? "PATCH" : "POST",
      body: { preview_token: "snapshot", reason: "Review access", ...(operation === "update" ? { permission: "write" } : {}) }
    });
  });

  it("offers a fresh role-folder job after failed enforcement", async () => {
    const calls: RequestCall[] = [];
    mockDesiredStateFetch(calls, { failedGrant: true, disabledGrant: true });
    renderRoute("/grants");
    fireEvent.click(await screen.findByRole("button", { name: "Manage" }));
    const retry = await screen.findByRole("button", { name: "Synchronize again" });
    expect(screen.getByRole("option", { name: "Delete permanently" })).toBeDisabled();
    expect(retry).toBeDisabled();
    fireEvent.change(screen.getByLabelText("Reason"), { target: { value: "Inventory restored" } });
    fireEvent.click(retry);
    await waitFor(() => expect(calls).toContainEqual({
      path: "/roles/role-read/folders/folder-root/reconcile", method: "POST", body: { reason: "Inventory restored" }
    }));
  });

  it("creates a temporary grant with a UTC expiration and reason", async () => {
    const calls: RequestCall[] = [];
    mockDesiredStateFetch(calls);
    renderRoute("/grants");
    fireEvent.click(await screen.findByRole("link", { name: "Create grant" }));
    const form = within(await screen.findByRole("form", { name: "Create permission grant" }));
    await waitFor(() => expect(form.getByLabelText("Role")).toHaveValue("role-upload"));
    fireEvent.change(form.getByLabelText(/Expiration \(optional/), { target: { value: "2099-12-01T10:00" } });
    expect(form.getByRole("button", { name: "Create grant" })).toBeDisabled();
    fireEvent.change(form.getByLabelText(/Expiration reason/), { target: { value: "Temporary" } });
    fireEvent.click(form.getByRole("button", { name: "Create grant" }));
    await waitFor(() => expect(calls).toContainEqual({
      path: "/permission-grants", method: "POST",
      body: { role_id: "role-upload", folder_id: "folder-root", permission: "read", recursive: false,
        schedule_reason: "Temporary", expires_at: new Date("2099-12-01T10:00").toISOString() }
    }));
  });

  it.each([false, true])("confirms a combined grant selection, scheduled=%s", async scheduled => {
    const calls: RequestCall[] = [];
    mockDesiredStateFetch(calls, { batch: true });
    renderRoute("/grants");
    const boxes = await screen.findAllByRole("checkbox", { name: /Select customer_a_read/ });
    fireEvent.click(boxes[0]);
    fireEvent.click(boxes[1]);
    expect(screen.getByText("2 selected")).toBeInTheDocument();
    if (scheduled) {
      fireEvent.change(screen.getByLabelText("Revoke access"), { target: { value: "later" } });
      expect(screen.getByRole("button", { name: "Preview selected" })).toBeDisabled();
      fireEvent.change(screen.getByLabelText("Expiration (local time)"), { target: { value: "2099-12-01T10:00" } });
    }
    fireEvent.click(screen.getByRole("button", { name: "Preview selected" }));
    const confirm = await screen.findByRole("button", { name: scheduled ? "Confirm expiration" : "Confirm selected revocation" });
    expect(confirm).toBeDisabled();
    fireEvent.change(screen.getByLabelText("Reason"), { target: { value: "End contract" } });
    fireEvent.click(confirm);
    await waitFor(() => expect(calls).toContainEqual({
      path: "/grant-revocations", method: "POST",
      body: { grant_ids: ["grant-read", "grant-write"], expires_at: scheduled ? new Date("2099-12-01T10:00").toISOString() : null,
        preview_token: "combined", reason: "End contract" }
    }));
    expect(await screen.findByText(scheduled ? /Expiration scheduled for/ : /Grants disabled/)).toBeInTheDocument();
  });

  it("requires a reason to cancel the displayed expiration", async () => {
    const calls: RequestCall[] = [];
    mockDesiredStateFetch(calls, { expiring: true });
    renderRoute("/grants");
    fireEvent.click(await screen.findByRole("button", { name: "Cancel expiration" }));
    const confirm = screen.getByRole("button", { name: "Confirm cancellation" });
    expect(confirm).toBeDisabled();
    fireEvent.change(screen.getByLabelText("Cancellation reason"), { target: { value: "Extension" } });
    fireEvent.click(confirm);
    await waitFor(() => expect(calls).toContainEqual({
      path: "/permission-grants/grant-read/cancel-expiry", method: "POST",
      body: { reason: "Extension", expires_at: "2099-12-01T10:00:00Z" }
    }));
  });

  it("shows recorded filesystem findings and runs an on-demand user check", async () => {
    const calls: RequestCall[] = [];
    mockDesiredStateFetch(calls);
    renderRoute("/folders/folder-root");
    const toggle = await screen.findByText("Linux filesystem details");
    expect(screen.queryByText("live-owner")).toBeNull();
    expect(screen.queryByLabelText("Desired owner")).toBeNull();
    fireEvent.click(toggle);
    await screen.findByText("live-owner");
    expect(screen.getByText("0770")).toBeVisible();
    expect(screen.getByText("group:team:rwx")).toBeVisible();
    fireEvent.click(await screen.findByRole("button", { name: "View checks" }));
    expect(await screen.findByRole("link", { name: "Review job" })).toHaveAttribute("href", "/jobs/acl-job");
    expect(screen.getByText("named group partners (supplementary, unmanaged) r-x")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Verify access" })).toBeDisabled();
    await screen.findByRole("option", { name: "alice" });
    fireEvent.change(screen.getByLabelText("Managed user"), { target: { value: "user-alice" } });
    fireEvent.click(screen.getByRole("button", { name: "Verify access" }));
    expect(await screen.findByText("On demand")).toBeInTheDocument();
    expect(screen.getByRole("cell", { name: "Unknown" })).toBeInTheDocument();
    expect(calls).toContainEqual({ method: "POST", path: "/folders/folder-root/filesystem-access/user-alice", body: undefined });
  });

  it("renders role, folder, and grant lists with joined labels", async () => {
    mockDesiredStateFetch();
    renderRoute("/grants");

    expect(await screen.findByRole("heading", { name: "Grants" })).toBeInTheDocument();
    expect(await screen.findByText("customer_a_read")).toBeInTheDocument();
    expect(screen.getByText("/sftp/customer-a")).toBeInTheDocument();
    expect(screen.getByRole("link",{name:"Read only"})).toBeInTheDocument();
  });

  it("inbound keys page renders loading and empty states", async () => {
    const deferred = createDeferred<Response>();
    vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
      const request = parseRequest(input, init);
      if (request.path === "/health") {
        return jsonResponse({ status: "ok" });
      }
      if (request.path === "/admin/principals") {
        return jsonResponse([adminPrincipal]);
      }
      if (request.path === "/users/user-alice") {
        return jsonResponse(alice);
      }
      if (request.path === "/users/user-alice/authorized-keys") {
        return deferred.promise;
      }
      return jsonResponse({ detail: "not found" }, 404);
    });

    renderRoute("/users/user-alice/keys");
    expect(await screen.findByText("Loading inbound keys...")).toBeInTheDocument();
    deferred.resolve(jsonResponse([]));
    expect(await screen.findByText("No authorized public keys was returned for this user.")).toBeInTheDocument();
  });

  it("inbound keys page renders key rows and details", async () => {
    mockDesiredStateFetch();
    renderRoute("/users/user-alice/keys");

    expect(await screen.findByRole("heading", { name: "alice SSH Keys" })).toBeInTheDocument();
    expect(screen.getByText("Alice laptop")).toBeInTheDocument();
    expect(screen.getByText("SHA256:inbound")).toBeInTheDocument();
    fireEvent.click(screen.getAllByRole("button", { name: "View" })[0]);
    expect(screen.getByLabelText("Inbound key detail")).toHaveTextContent("ssh-ed25519");
  });

  it("inbound create form validates public key before submitting", async () => {
    const calls: RequestCall[] = [];
    mockDesiredStateFetch(calls);
    renderRoute("/users/user-alice/keys");

    fireEvent.click(await screen.findByRole("button", { name: "Create inbound key" }));
    const form = await screen.findByRole("form", { name: "Create inbound authorized key" });
    fireEvent.change(within(form).getByLabelText("Label"), { target: { value: "Empty key" } });
    fireEvent.click(within(form).getByRole("button", { name: "Create inbound key" }));

    expect(await screen.findByText("Public key is required.")).toBeInTheDocument();
    expect(calls.some((call) => call.path === "/users/user-alice/authorized-keys" && call.method === "POST")).toBe(false);
  });

  it("creates an inbound key and refreshes the list", async () => {
    const calls: RequestCall[] = [];
    mockDesiredStateFetch(calls);
    renderRoute("/users/user-alice/keys");

    fireEvent.click(await screen.findByRole("button", { name: "Create inbound key" }));
    const form = await screen.findByRole("form", { name: "Create inbound authorized key" });
    fireEvent.change(within(form).getByLabelText("Label"), { target: { value: "New laptop" } });
    fireEvent.change(within(form).getByLabelText("Fingerprint"), { target: { value: "SHA256:new" } });
    fireEvent.change(within(form).getByLabelText("Public key"), {
      target: { value: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEnewkeymaterial1234567890" }
    });
    fireEvent.click(within(form).getByRole("button", { name: "Create inbound key" }));

    await waitFor(() =>
      expect(calls).toContainEqual({
        path: "/users/user-alice/authorized-keys",
        method: "POST",
        body: {
          label: "New laptop",
          fingerprint: "SHA256:new",
          public_key: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEnewkeymaterial1234567890",
          enabled: true
        }
      })
    );
    expect(await screen.findByText("Created New laptop.")).toBeInTheDocument();
  });

  it("disables and enables inbound keys with confirmation", async () => {
    const calls: RequestCall[] = [];
    mockDesiredStateFetch(calls);
    vi.spyOn(window, "confirm").mockReturnValue(true);
    renderRoute("/users/user-alice/keys");

    fireEvent.click(await screen.findByRole("button", { name: "Disable" }));
    await waitFor(() =>
      expect(calls).toContainEqual({
        path: "/users/user-alice/authorized-keys/inbound-key-1",
        method: "PATCH",
        body: { enabled: false }
      })
    );

    fireEvent.click(await screen.findByRole("button", { name: "Enable" }));
    await waitFor(() =>
      expect(calls).toContainEqual({
        path: "/users/user-alice/authorized-keys/inbound-key-disabled",
        method: "PATCH",
        body: { enabled: true }
      })
    );
  });

  it("service identity page renders metadata without private key references", async () => {
    mockDesiredStateFetch();
    renderRoute("/users/user-alice/service-identity-keys");

    expect(await screen.findByRole("heading", { name: "alice Service Identity Keys" })).toBeInTheDocument();
    expect(screen.getByText("Service identity")).toBeInTheDocument();
    expect(screen.getByText("SHA256:service")).toBeInTheDocument();
    expect(screen.queryByText("/run/secrets/service-key")).not.toBeInTheDocument();
    fireEvent.click(screen.getAllByRole("button", { name: "View" })[0]);
    expect(screen.getByLabelText("Service identity key detail")).toHaveTextContent("Private key material");
    expect(screen.queryByText("/run/secrets/service-key")).not.toBeInTheDocument();
  });

  it("disables and enables service identity keys with confirmation", async () => {
    const calls: RequestCall[] = [];
    mockDesiredStateFetch(calls);
    vi.spyOn(window, "confirm").mockReturnValue(true);
    renderRoute("/users/user-alice/service-identity-keys");

    fireEvent.click(await screen.findByRole("button", { name: "Disable" }));
    await waitFor(() =>
      expect(calls).toContainEqual({
        path: "/users/user-alice/service-identity-keys/service-key-1",
        method: "PATCH",
        body: { enabled: false }
      })
    );

    fireEvent.click(await screen.findByRole("button", { name: "Enable" }));
    await waitFor(() =>
      expect(calls).toContainEqual({
        path: "/users/user-alice/service-identity-keys/service-key-disabled",
        method: "PATCH",
        body: { enabled: true }
      })
    );
  });

  it("user detail renders key navigation and readiness key links", async () => {
    mockDesiredStateFetch();
    renderRoute("/users/user-alice");

    expect(await screen.findByRole("heading", { name: "alice", level: 2 })).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "SSH Keys" })).toHaveAttribute("href", "/users/user-alice/keys");
    expect(screen.getByRole("link", { name: "Service Identity Keys" })).toHaveAttribute(
      "href",
      "/users/user-alice/service-identity-keys"
    );
    expect(await screen.findByText("Inbound key metadata missing")).toBeInTheDocument();
    const keyLinks = screen
      .getAllByRole("link", { name: "Open key management" })
      .map((link) => link.getAttribute("href"));
    expect(keyLinks).toEqual(expect.arrayContaining(["/users/user-alice/keys", "/users/user-alice/service-identity-keys"]));
  });

  it("renders user-friendly unauthorized and validation errors", async () => {
    mockDesiredStateFetch([], { inboundKeysStatus: 403 });
    renderRoute("/users/user-alice/keys");
    expect(await screen.findByText(/not authorized/i)).toBeInTheDocument();

    cleanup();
    mockDesiredStateFetch([], { inboundCreateStatus: 422 });
    renderRoute("/users/user-alice/keys");
    fireEvent.click(await screen.findByRole("button", { name: "Create inbound key" }));
    const form = await screen.findByRole("form", { name: "Create inbound authorized key" });
    fireEvent.change(within(form).getByLabelText("Label"), { target: { value: "Bad key" } });
    fireEvent.change(within(form).getByLabelText("Fingerprint"), { target: { value: "SHA256:bad" } });
    fireEvent.change(within(form).getByLabelText("Public key"), { target: { value: "ssh-ed25519 invalid" } });
    fireEvent.click(within(form).getByRole("button", { name: "Create inbound key" }));
    expect(await screen.findByText("public key must be an SSH public key")).toBeInTheDocument();
  });
});

type RequestCall = {
  path: string;
  method: string;
  body: Record<string, unknown> | undefined;
};

function renderRoute(path: string): ReturnType<typeof createMemoryRouter> {
  const router = createMemoryRouter(appRoutes, { initialEntries: [path] });
  render(
    <QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}>
      <PrincipalProvider>
        <RouterProvider router={router} />
      </PrincipalProvider>
    </QueryClientProvider>
  );
  return router;
}

function mockDesiredStateFetch(
  calls: RequestCall[] = [],
  options: { expiring?: boolean; batch?: boolean; failedGrant?: boolean; disabledGrant?: boolean; edit?: boolean; action?: string; retirement?: "disable" | "delete" | "pending"; folderCreateStatus?: number; inboundKeysStatus?: number; inboundCreateStatus?: number } = {}
): void {
  let roles = [{ ...uploadRole, can_remove: true }];
  vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
    const request = parseRequest(input, init);
    calls.push(request);
    if (request.path === "/users/user-alice/roles/role-upload/removal-preview") {
      return jsonResponse({ preview_token: "snapshot", changes: [
        { path: "/first", before: "write", after: null, remaining_roles: [] },
        { path: "/second", before: "write", after: "read", remaining_roles: ["backup_read"] }
      ] });
    }
    if (request.path === "/users/user-alice/roles/role-upload" && request.method === "DELETE") {
      roles = [];
      return jsonResponse({ id: "remove-1" }, 202);
    }

    if (request.path === "/health") {
      return jsonResponse({ status: "ok" });
    }
    if (request.path === "/admin/principals") {
      return jsonResponse([adminPrincipal]);
    }
    if (request.path === "/users" && request.method === "GET") {
      return jsonResponse([{ ...alice, roles }]);
    }
    if (request.path === "/users" && request.method === "POST") {
      return jsonResponse({ ...alice, id: "user-bob", username: request.body?.username ?? "bob" }, 201);
    }
    if (request.path === "/users/user-alice" && request.method === "PATCH") {
      return jsonResponse({ ...alice, ...request.body, can_edit: true });
    }
    if (options.action && request.path === "/users/user-alice/" + options.action && request.method === "POST") {
      return jsonResponse({ id: "job-1" });
    }
    if (request.path === "/users/user-alice" && request.method === "GET") {
      return jsonResponse({
        can_edit: options.edit, can_change_root: options.edit,
        can_suspend: options.action === "suspend", can_enable: options.action === "enable",
        can_set_expiry: options.action === "expiry", can_cancel: options.action === "cancel",
        pending_job_id: options.action === "cancel" ? "job-1" : null,
        ...alice, roles, enabled: options.retirement !== "delete", can_disable: options.retirement === "disable",
        disable_applied: options.retirement === "delete", can_delete: options.retirement === "delete",
        disable_job_id: options.retirement === "pending" ? "pending" : null
      });
    }
    if (request.path === "/users/user-alice/" + options.retirement && request.method === "POST") {
      return jsonResponse({ id: "offboard" }, 202);
    }
    if (request.path === "/users/user-alice/readiness") {
      return jsonResponse(userReadiness);
    }
    if (request.path === "/users/user-alice/next-steps") {
      return jsonResponse(nextSteps);
    }
    if (request.path === "/users/user-alice/workflow-events") {
      return jsonResponse(workflowEvents);
    }
    if (request.path === "/users/user-alice/workflow/reconcile-job" && request.method === "POST") {
      return jsonResponse(workflowJobResult, 201);
    }
    if (request.path === "/users/user-alice/roles/role-read" && request.method === "POST") {
      return jsonResponse(alice);
    }
    if (request.path === "/users/user-alice/authorized-keys" && request.method === "GET") {
      if (options.inboundKeysStatus === 403) {
        return jsonResponse({ detail: "permission denied" }, 403);
      }
      return jsonResponse([inboundKey, disabledInboundKey]);
    }
    if (request.path === "/users/user-alice/authorized-keys" && request.method === "POST") {
      if (options.inboundCreateStatus === 422) {
        return jsonResponse({ detail: "public key must be an SSH public key" }, 422);
      }
      return jsonResponse({ ...inboundKey, id: "inbound-key-new", ...request.body }, 201);
    }
    if (request.path === "/users/user-alice/authorized-keys/inbound-key-1" && request.method === "PATCH") {
      return jsonResponse({ ...inboundKey, enabled: request.body?.enabled ?? false });
    }
    if (request.path === "/users/user-alice/authorized-keys/inbound-key-disabled" && request.method === "PATCH") {
      return jsonResponse({ ...disabledInboundKey, enabled: request.body?.enabled ?? true });
    }
    if (request.path === "/users/user-alice/service-identity-keys" && request.method === "GET") {
      return jsonResponse([serviceIdentityKey, disabledServiceIdentityKey]);
    }
    if (request.path === "/users/user-alice/service-identity-keys/service-key-1" && request.method === "PATCH") {
      return jsonResponse({ ...serviceIdentityKey, enabled: request.body?.enabled ?? false });
    }
    if (
      request.path === "/users/user-alice/service-identity-keys/service-key-disabled" &&
      request.method === "PATCH"
    ) {
      return jsonResponse({ ...disabledServiceIdentityKey, enabled: request.body?.enabled ?? true });
    }
    if (request.path === "/roles" && request.method === "GET") {
      return jsonResponse([uploadRole, readRole]);
    }
    if (request.path === "/roles" && request.method === "POST") {
      return jsonResponse(
        { ...uploadRole, id: "role-new", name: request.body?.name, linux_group: request.body?.linux_group },
        201
      );
    }
    if (request.path === "/roles/role-read") {
      return jsonResponse(readRole);
    }
    if (request.path === "/folders" && request.method === "GET") {
      return jsonResponse([folderRoot, folderInbound]);
    }
    if (request.path === "/folders" && request.method === "POST") {
      if (options.folderCreateStatus === 422) {
        return jsonResponse({ detail: "path must stay below the managed root" }, 422);
      }
      return jsonResponse({ ...folderRoot, id: "folder-new", path: request.body?.path }, 201);
    }
    if (request.path === "/folders/folder-root/filesystem-access") {
      return jsonResponse([{ username: "alice", user_id: "user-alice", job_id: "acl-job",
        checked_at: "2026-01-01T10:00:00Z", permission: null, status: "unexpected_access",
        operations: [{ operation: "list", expected: false, observed: true, status: "unexpected_access",
          explanation: "named group partners (supplementary, unmanaged) r-x" }] }]);
    }
    if (request.path === "/folders/folder-root/filesystem-access/user-alice") {
      return jsonResponse({ username: "alice", user_id: "user-alice", job_id: null,
        checked_at: "2026-01-01T10:02:00Z", permission: null, status: "indeterminate",
        operations: [{ operation: "list", expected: false, observed: null, status: "indeterminate",
          explanation: "Inventory unavailable" }] });
    }
    if (request.path.startsWith("/inventory/filesystem")) {
      return jsonResponse({...folderRoot, file_type:"directory", owner:"live-owner", mode:504});
    }
    if (request.path.startsWith("/inventory/acls")) {
      return jsonResponse([{entry_type:"group", qualifier:"team", permissions:"rwx", default:false}]);
    }
    if (request.path === "/folders/folder-root") {
      return jsonResponse(folderRoot);
    }
    if (request.path === "/permission-grants" && request.method === "GET") {
      if (options.batch) return jsonResponse([grant, { ...grant, id: "grant-write", permission: "write" }]);
      return jsonResponse([{ ...grant, enabled: !options.disabledGrant, expires_at: options.expiring ? "2099-12-01T10:00:00Z" : null }]);
    }
    if (request.path === "/grant-revocations/preview") {
      return jsonResponse({ preview_token: "combined", pairs: [
        { role: "customer_a_read", path: "/sftp/customer-a", grant_ids: ["grant-read", "grant-write"],
          before: "write", after: null, members: [], actions: [] }
      ] });
    }
    if (request.path === "/grant-revocations") {
      return jsonResponse({ expires_at: request.body?.expires_at, jobs: [] });
    }
    if (request.path === "/permission-grants/grant-read/enforcement") {
      return jsonResponse({ status: options.failedGrant ? "failed" : "enforced", actions: [], outstanding: [], job: null });
    }
    if (request.path === "/permission-grants/grant-read/preview") {
      return jsonResponse({ before: "write", after: "read", preview_token: "snapshot", actions: [], members: [
        { username: "alice", before: "write", after: "read", remaining_roles: ["backup_read"], impact: "downgraded" }
      ] });
    }
    if (request.path.startsWith("/permission-grants/grant-read") || request.path.endsWith("/folder-root/reconcile")) {
      return jsonResponse({ id: "grant-job" });
    }
    if (request.path === "/permission-grants" && request.method === "POST") {
      return jsonResponse({ ...grant, id: "grant-new", ...request.body }, 201);
    }
    return jsonResponse({ detail: "not found" }, 404);
  });
}

function parseRequest(input: RequestInfo | URL, init?: RequestInit): RequestCall {
  const url = new URL(String(input), "http://localhost");
  return {
    path: url.pathname,
    method: init?.method ?? "GET",
    body: typeof init?.body === "string" ? JSON.parse(init.body) : undefined
  };
}

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      "Content-Type": "application/json"
    }
  });
}

function createDeferred<T>(): { promise: Promise<T>; resolve: (value: T) => void } {
  let resolveDeferred: (value: T) => void = () => undefined;
  const promise = new Promise<T>((resolve) => {
    resolveDeferred = resolve;
  });
  return { promise, resolve: resolveDeferred };
}
