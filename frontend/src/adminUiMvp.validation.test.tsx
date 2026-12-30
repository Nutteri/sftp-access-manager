import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { act, cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { createMemoryRouter, RouterProvider } from "react-router-dom";

import { PrincipalProvider } from "./test/PrincipalProvider";
import { appRoutes } from "./test/legacyRoutes";

const rootPrincipal = {
  id: "principal-root",
  username: "root-admin",
  principal_type: "superuser",
  display_name: "Root Admin",
  email: "root@example.test",
  is_active: true,
  created_at: "2026-06-05T08:00:00Z",
  updated_at: "2026-06-05T08:00:00Z",
  disabled_at: null
};

const adminRole = {
  id: "admin-role-manager",
  name: "Scoped administrator",
  description: "Can manage scoped SFTP resources",
  is_system_role: true,
  is_active: true,
  permissions: [
    "user.write",
    "role.write",
    "folder.write",
    "permission_grant.write",
    "authorized_key.write",
    "job_action.approve",
    "audit_event.read"
  ]
};

const rootScope = {
  id: "scope-root",
  scope_type: "managed_root_path",
  scope_value: "/srv/sftp",
  description: "Default managed root",
  created_at: "2026-06-05T08:00:00Z",
  updated_at: "2026-06-05T08:00:00Z"
};

const seededUser = {
  id: "user-seeded",
  username: "mvp-seeded",
  enabled: true,
  sftp_root_folder_id: null,
  sftp_root_path: null,
  roles: []
};

const workflowJobResult = {
  job_id: "job-single",
  job_status: "pending",
  action_count: 2,
  action_types: ["create_user", "create_directory"],
  approval_required: true,
  job_route: "/jobs/job-single"
};

const bulkWorkflowJobResult = {
  job_id: "job-bulk",
  job_status: "pending",
  user_count: 2,
  action_count: 4,
  action_types: ["create_user", "create_directory"],
  approval_required: true,
  job_route: "/jobs/job-bulk"
};

describe("M3.10 Admin UI MVP validation suite", () => {
  beforeEach(() => {
    vi.restoreAllMocks();
  });

  it("validates superuser bootstrap handoff through administrative principal, role, and scope assignment UI", async () => {
    const state = createValidationState();
    mockValidationFetch(state);
    localStorage.setItem("sftpAccessManager.devPrincipal", "root-admin");
    localStorage.setItem("sftpAccessManager.devPrincipalMode", "superuser");
    const router = renderValidationRoute("/admin/principals");

    expect(await screen.findByRole("link", { name: "Principals" })).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Admin roles" })).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Scopes" })).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Assignments" })).toBeInTheDocument();
    expect(screen.queryByRole("link", { name: "Admin overview" })).not.toBeInTheDocument();

    fireEvent.click(await screen.findByRole("button", { name: "Create administrative user" }));
    const principalForm = await screen.findByRole("form", { name: "Create administrative principal" });
    fireEvent.change(within(principalForm).getByLabelText("Username"), { target: { value: "mvp-admin" } });
    fireEvent.change(within(principalForm).getByLabelText("Display name"), { target: { value: "MVP Admin" } });
    fireEvent.change(within(principalForm).getByLabelText("Email"), { target: { value: "mvp-admin@example.test" } });
    fireEvent.click(within(principalForm).getByRole("button", { name: "Create administrative user" }));

    expect(await screen.findByText("Created mvp-admin.")).toBeInTheDocument();
    expect(state.principals.some((principal) => principal.username === "mvp-admin")).toBe(true);

    await navigate(router, "/admin/assignments");
    fireEvent.click(await screen.findByRole("button", { name: "Create assignment" }));
    const assignmentForm = await screen.findByRole("form", { name: "Create administrative role assignment" });
    fireEvent.change(within(assignmentForm).getByLabelText("Principal"), { target: { value: "principal-mvp-admin" } });
    fireEvent.change(within(assignmentForm).getByLabelText("System role"), { target: { value: adminRole.id } });
    fireEvent.change(within(assignmentForm).getByLabelText("Scope"), { target: { value: rootScope.id } });
    fireEvent.click(within(assignmentForm).getByRole("button", { name: "Assign role" }));

    await waitFor(() => expect(state.assignments).toHaveLength(1));
    expect(await screen.findByText("Created role assignment.")).toBeInTheDocument();
    expect(screen.getAllByText("/srv/sftp").length).toBeGreaterThan(0);
  });

  it("validates the administrative operator MVP journey through desired state, keys, workflows, jobs, approvals, and audit", async () => {
    const state = createValidationState();
    state.principals.push(createAdminPrincipal());
    state.assignments.push(createAssignment());
    mockValidationFetch(state);
    localStorage.setItem("sftpAccessManager.devPrincipal", "mvp-admin");
    localStorage.setItem("sftpAccessManager.devPrincipalMode", "administrative_user");
    const router = renderValidationRoute("/dashboard");

    expect(await screen.findByRole("link", { name: "Target accounts" })).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Roles" })).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Folders" })).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Grants" })).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Jobs & workflows" })).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "System health" })).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Control center" })).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Approvals" })).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Configuration" })).toBeInTheDocument();

    await navigate(router, "/folders");
    fireEvent.click(await screen.findByRole("link", { name: "Create folder" }));
    const folderForm = await screen.findByRole("form", { name: "Create managed folder" });
    fireEvent.change(within(folderForm).getByLabelText("Path"), { target: { value: "/srv/sftp/mvp-alpha" } });
    expect(within(folderForm).queryByLabelText("Owner")).toBeNull();
    expect(within(folderForm).queryByLabelText("Group")).toBeNull();
    fireEvent.click(within(folderForm).getByRole("button", { name: "Create folder" }));
    expect(await screen.findByText("Created /srv/sftp/mvp-alpha.")).toBeInTheDocument();

    await navigate(router, "/roles");
    fireEvent.click(await screen.findByRole("link", { name: "Create role" }));
    const roleForm = await screen.findByRole("form", { name: "Create access role" });
    fireEvent.change(within(roleForm).getByLabelText("Name"), { target: { value: "mvp_alpha_upload" } });
    fireEvent.change(within(roleForm).getByLabelText("Linux group"), { target: { value: "sftp_mvp_alpha" } });
    fireEvent.change(within(roleForm).getByLabelText("Description"), { target: { value: "MVP upload access" } });
    fireEvent.click(within(roleForm).getByRole("button", { name: "Create role" }));
    expect(await screen.findByText("Created mvp_alpha_upload.")).toBeInTheDocument();

    await navigate(router, "/users");
    fireEvent.click(await screen.findByRole("link", { name: "Create target account" }));
    const userForm = await screen.findByRole("form", { name: "Create target account form" });
    fireEvent.change(within(userForm).getByLabelText("Username"), { target: { value: "mvp-alpha" } });
    fireEvent.change(within(userForm).getByLabelText("Managed root"), { target: { value: "folder-mvp-alpha" } });
    fireEvent.click(within(userForm).getByRole("button", { name: "Create target account" }));
    expect(await screen.findByText("Created mvp-alpha.")).toBeInTheDocument();

    await navigate(router, "/grants");
    fireEvent.click(await screen.findByRole("link", { name: "Create grant" }));
    const grantForm = await screen.findByRole("form", { name: "Create permission grant" });
    fireEvent.change(within(grantForm).getByLabelText("Role"), { target: { value: "role-mvp-alpha" } });
    fireEvent.change(within(grantForm).getByLabelText("Folder"), { target: { value: "folder-mvp-alpha" } });
    fireEvent.change(within(grantForm).getByLabelText("Permission"), { target: { value: "write" } });
    fireEvent.click(within(grantForm).getByRole("button", { name: "Create grant" }));
    expect(await screen.findByText("Created permission grant.")).toBeInTheDocument();

    await navigate(router, "/users/user-mvp-alpha");
    const assignForm = await screen.findByRole("form", { name: "Assign access role" });
    fireEvent.change(within(assignForm).getByLabelText("Access role"), { target: { value: "role-mvp-alpha" } });
    fireEvent.click(within(assignForm).getByRole("button", { name: "Assign role" }));
    expect(await screen.findByText("Assigned role to mvp-alpha.")).toBeInTheDocument();
    expect((await screen.findAllByText("Create managed Linux state")).length).toBeGreaterThan(0);

    await navigate(router, "/users/user-mvp-alpha/keys");
    fireEvent.click(await screen.findByRole("button", { name: "Create inbound key" }));
    const keyForm = await screen.findByRole("form", { name: "Create inbound authorized key" });
    fireEvent.change(within(keyForm).getByLabelText("Label"), { target: { value: "MVP laptop" } });
    fireEvent.change(within(keyForm).getByLabelText("Fingerprint"), { target: { value: "SHA256:mvp" } });
    fireEvent.change(within(keyForm).getByLabelText("Public key"), {
      target: { value: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMvpValidationPublicKey0001" }
    });
    fireEvent.click(within(keyForm).getByRole("button", { name: "Create inbound key" }));
    expect(await screen.findByText("Created MVP laptop.")).toBeInTheDocument();

    await navigate(router, "/readiness");
    expect(await screen.findByRole("link", { name: "mvp-alpha" })).toBeInTheDocument();
    expect(screen.getAllByText("warning").length).toBeGreaterThan(0);

    await navigate(router, "/workflows");
    expect(await screen.findByText("Workflow totals")).toBeInTheDocument();
    fireEvent.click(screen.getAllByRole("button", { name: "Plan synchronization" })[0]);
    expect(screen.getByRole("dialog")).toHaveTextContent("No Linux changes are executed.");
    fireEvent.click(within(screen.getByRole("dialog")).getByRole("button", { name: "Create Job" }));
    expect(await screen.findByLabelText("Workflow job creation result")).toHaveTextContent("job-single");

    fireEvent.click(await screen.findByLabelText("Select mvp-alpha"));
    fireEvent.click(screen.getByLabelText("Select mvp-seeded"));
    fireEvent.click(screen.getByRole("button", { name: "Plan bulk synchronization" }));
    expect(screen.getByRole("dialog")).toHaveTextContent("This creates reviewable JobActions.");
    fireEvent.click(within(screen.getByRole("dialog")).getByRole("button", { name: "Create Job" }));
    expect(await screen.findByLabelText("Workflow job creation result")).toHaveTextContent("job-bulk");

    await navigate(router, "/jobs/job-single");
    expect(await screen.findByRole("heading", { level: 2, name: "reconcile" })).toBeInTheDocument();
    fireEvent.click(await screen.findByRole("button", { name: "Approve" }));
    expect(screen.getByRole("dialog")).toHaveTextContent("Approved changes can run automatically.");
    fireEvent.change(within(screen.getByRole("dialog")).getByLabelText("Approval reason *"), {
      target: { value: "MVP approval" }
    });
    fireEvent.click(within(screen.getByRole("dialog")).getByRole("button", { name: "Approve" }));
    expect(await screen.findByText(/Approval recorded/i)).toBeInTheDocument();

    fireEvent.click((await screen.findAllByRole("button", { name: "Review" }))[1]);
    fireEvent.click(await screen.findByRole("button", { name: "Reapprove" }));
    fireEvent.change(within(screen.getByRole("dialog")).getByLabelText("Approval reason *"), {
      target: { value: "MVP reapproval" }
    });
    fireEvent.click(within(screen.getByRole("dialog")).getByRole("button", { name: "Reapprove" }));
    expect(await screen.findByText(/Reapproval recorded/i)).toBeInTheDocument();

    await navigate(router, "/approvals");
    expect(await screen.findByText("create directory")).toBeInTheDocument();

    await navigate(router, "/audit");
    expect(await screen.findByRole("heading", { name: "Audit" })).toBeInTheDocument();
    expect((await screen.findAllByText("workflow_reconcile_job_created")).length).toBeGreaterThan(0);
    fireEvent.click(screen.getAllByRole("button", { name: "View" })[2]);
    expect(screen.getByLabelText("Audit event detail")).toHaveTextContent("job-single");

    expect(state.calls.some((call) => call.path === "/users/user-mvp-alpha/workflow/reconcile-job")).toBe(true);
    expect(state.calls.some((call) => call.path === "/users/workflows/reconcile-job")).toBe(true);
    expect(state.calls.some((call) => call.path.endsWith("/approve"))).toBe(true);
    expect(state.calls.some((call) => call.path.endsWith("/reapprove"))).toBe(true);
  });
});

type ValidationState = {
  principals: Array<Record<string, unknown>>;
  assignments: Array<Record<string, unknown>>;
  users: Array<Record<string, unknown>>;
  roles: Array<Record<string, unknown>>;
  folders: Array<Record<string, unknown>>;
  grants: Array<Record<string, unknown>>;
  keys: Array<Record<string, unknown>>;
  jobs: Array<Record<string, unknown>>;
  actions: Record<string, Array<Record<string, unknown>>>;
  auditEvents: Array<Record<string, unknown>>;
  calls: Array<{ path: string; method: string; body: Record<string, unknown> | undefined }>;
};

function renderValidationRoute(path: string): ReturnType<typeof createMemoryRouter> {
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

async function navigate(router: ReturnType<typeof createMemoryRouter>, path: string): Promise<void> {
  await act(async () => {
    await router.navigate(path);
  });
}

function createValidationState(): ValidationState {
  const state: ValidationState = {
    principals: [rootPrincipal],
    assignments: [],
    users: [seededUser],
    roles: [],
    folders: [],
    grants: [],
    keys: [],
    jobs: [],
    actions: {},
    auditEvents: [
      auditEvent("audit-bootstrap", "root-admin", "rbac.bootstrap", "scope", rootScope.id, { correlation_id: "m3-10" })
    ],
    calls: []
  };
  return state;
}

function mockValidationFetch(state: ValidationState): void {
  vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
    const request = parseRequest(input, init);
    state.calls.push(request);

    if (request.path === "/health") {
      return jsonResponse({ status: "ok" });
    }
    if (request.path === "/admin/principals" && request.method === "GET") {
      return jsonResponse(state.principals);
    }
    if (request.path === "/admin/principals" && request.method === "POST") {
      const principal = createAdminPrincipal(request.body?.username as string | undefined);
      state.principals.push(principal);
      state.auditEvents.unshift(
        auditEvent("audit-principal", "root-admin", "principal.create", "principal", String(principal.id))
      );
      return jsonResponse(principal, 201);
    }
    if (request.path === "/admin/roles") {
      return jsonResponse([adminRole]);
    }
    if (request.path === "/admin/scopes") {
      return jsonResponse([rootScope]);
    }
    if (request.path === "/admin/assignments" && request.method === "GET") {
      return jsonResponse(state.assignments);
    }
    if (request.path === "/admin/assignments" && request.method === "POST") {
      const assignment = createAssignment();
      state.assignments.push(assignment);
      state.auditEvents.unshift(auditEvent("audit-assignment", "root-admin", "assignment.create", "principal", "principal-mvp-admin"));
      return jsonResponse(assignment, 201);
    }
    if (request.path === "/folders" && request.method === "GET") {
      return jsonResponse(state.folders);
    }
    if (request.path === "/folders" && request.method === "POST") {
      const folder = {
        id: "folder-mvp-alpha",
        path: request.body?.path ?? "/srv/sftp/mvp-alpha",
        owner: request.body?.owner ?? "mvp-alpha",
        group: request.body?.group ?? "sftp_mvp_alpha",
        mode: request.body?.mode ?? 488,
        description: request.body?.description ?? null
      };
      state.folders = [folder];
      return jsonResponse(folder, 201);
    }
    if (request.path === "/roles" && request.method === "GET") {
      return jsonResponse(state.roles);
    }
    if (request.path === "/roles" && request.method === "POST") {
      const role = {
        id: "role-mvp-alpha",
        name: request.body?.name ?? "mvp_alpha_upload",
        linux_group: request.body?.linux_group ?? "sftp_mvp_alpha",
        description: request.body?.description ?? null,
        member_count: 0
      };
      state.roles = [role];
      return jsonResponse(role, 201);
    }
    if (request.path === "/users" && request.method === "GET") {
      return jsonResponse(state.users);
    }
    if (request.path === "/users" && request.method === "POST") {
      const user = {
        id: "user-mvp-alpha",
        username: request.body?.username ?? "mvp-alpha",
        enabled: request.body?.enabled ?? true,
        sftp_root_folder_id: request.body?.sftp_root_folder_id ?? "folder-mvp-alpha",
        sftp_root_path: "/srv/sftp/mvp-alpha",
        roles: []
      };
      state.users = [user, seededUser];
      return jsonResponse(user, 201);
    }
    if (request.path === "/permission-grants" && request.method === "GET") {
      return jsonResponse(state.grants);
    }
    if (request.path === "/permission-grants" && request.method === "POST") {
      const grant = {
        id: "grant-mvp-alpha",
        role_id: request.body?.role_id ?? "role-mvp-alpha",
        folder_id: request.body?.folder_id ?? "folder-mvp-alpha",
        permission: request.body?.permission ?? "manage",
        recursive: request.body?.recursive ?? false
      };
      state.grants = [grant];
      return jsonResponse(grant, 201);
    }
    if (request.path === "/users/user-mvp-alpha" && request.method === "GET") {
      return jsonResponse(findUser(state, "user-mvp-alpha"));
    }
    if (request.path === "/users/user-mvp-alpha/roles/role-mvp-alpha" && request.method === "POST") {
      const user = findUser(state, "user-mvp-alpha");
      user.roles = [state.roles[0]];
      return jsonResponse(user);
    }
    if (request.path === "/users/user-mvp-alpha/readiness") {
      return jsonResponse(userReadiness());
    }
    if (request.path === "/users/user-mvp-alpha/next-steps") {
      return jsonResponse(userNextSteps());
    }
    if (request.path === "/users/user-mvp-alpha/workflow-events") {
      return jsonResponse({ user_id: "user-mvp-alpha", username: "mvp-alpha", event_count: 0, latest_event: null, events: [] });
    }
    if (request.path === "/users/user-mvp-alpha/authorized-keys" && request.method === "GET") {
      return jsonResponse(state.keys);
    }
    if (request.path === "/users/user-mvp-alpha/authorized-keys" && request.method === "POST") {
      const key = {
        id: "key-mvp",
        purpose: "inbound_authorized_key",
        user_id: "user-mvp-alpha",
        public_key: request.body?.public_key,
        fingerprint: request.body?.fingerprint ?? "SHA256:mvp",
        label: request.body?.label ?? "MVP laptop",
        enabled: true,
        created_at: "2026-06-05T08:20:00Z",
        updated_at: "2026-06-05T08:20:00Z"
      };
      state.keys = [key];
      return jsonResponse(key, 201);
    }
    if (request.path === "/users/readiness") {
      return jsonResponse(fleetReadiness(state));
    }
    if (request.path === "/users/workflows" && request.method === "GET") {
      return jsonResponse(fleetWorkflows(state));
    }
    if (request.path === "/users/user-mvp-alpha/workflow/reconcile-job" && request.method === "POST") {
      createJob(state, "job-single");
      state.auditEvents.unshift(
        auditEvent("audit-job-single", "mvp-admin", "workflow_reconcile_job_created", "user", "user-mvp-alpha", {
          user_id: "user-mvp-alpha",
          job_id: "job-single",
          correlation_id: "m3-10-single"
        })
      );
      return jsonResponse(workflowJobResult, 201);
    }
    if (request.path === "/users/workflows/reconcile-job" && request.method === "POST") {
      createJob(state, "job-bulk");
      state.auditEvents.unshift(
        auditEvent("audit-job-bulk", "mvp-admin", "workflow_reconcile_job_created", "job", "job-bulk", {
          user_id: "user-mvp-alpha",
          job_id: "job-bulk",
          correlation_id: "m3-10-bulk"
        })
      );
      return jsonResponse(bulkWorkflowJobResult, 201);
    }
    if (request.path === "/jobs" && request.method === "GET") {
      return jsonResponse(state.jobs.map(j=>({...j,workflow:j.kind,actions:(state.actions[String(j.id)]??[]).map(a=>({
        id:a.id,kind:a.action_kind,status:a.apply_status,required:a.approval_required,approved:a.approved
      }))})));
    }
    if (request.path === "/jobs/job-single" && request.method === "GET") {
      return jsonResponse(state.jobs.find((job) => job.id === "job-single"));
    }
    if (request.path === "/jobs/job-single/actions" && request.method === "GET") {
      return jsonResponse({ actions: state.actions["job-single"] ?? [] });
    }
    if (request.path === "/jobs/job-single/actions/action-pending/approve" && request.method === "POST") {
      const action = state.actions["job-single"][0];
      action.approved = true;
      action.approved_by = "mvp-admin";
      action.approved_at = "2026-06-05T08:40:00Z";
      action.approval_reason = request.body?.reason ?? "MVP approval";
      action.apply_status = "approved";
      state.auditEvents.unshift(auditEvent("audit-approve", "mvp-admin", "job_action.approve", "job_action", "action-pending"));
      return jsonResponse({ action });
    }
    if (request.path === "/jobs/job-single/actions/action-approved/reapprove" && request.method === "POST") {
      const action = state.actions["job-single"][1];
      action.approval_reason = request.body?.reason ?? "MVP reapproval";
      state.auditEvents.unshift(
        auditEvent("audit-reapprove", "mvp-admin", "job_action.reapprove", "job_action", "action-approved")
      );
      return jsonResponse({ action });
    }
    if (request.path === "/jobs/job-bulk/actions" && request.method === "GET") {
      return jsonResponse({ actions: state.actions["job-bulk"] ?? [] });
    }
    if (request.path === "/audit-events") {
      if(String(input).includes("view="))return jsonResponse({items:state.auditEvents,root:"/srv/a",
        counts:{"All events":state.auditEvents.length},actors:[],event_types:[]});
      return jsonResponse(state.auditEvents);
    }
    if (request.path === "/drift-report") {
      return jsonResponse({ has_drift: false, items: [] });
    }
    return jsonResponse({ detail: `Unhandled validation mock route ${request.path}` }, 404);
  });
}

function createAdminPrincipal(username = "mvp-admin"): Record<string, unknown> {
  return {
    id: "principal-mvp-admin",
    username,
    principal_type: "administrative_user",
    display_name: "MVP Admin",
    email: "mvp-admin@example.test",
    is_active: true,
    created_at: "2026-06-05T08:10:00Z",
    updated_at: "2026-06-05T08:10:00Z",
    disabled_at: null
  };
}

function createAssignment(): Record<string, unknown> {
  return {
    id: "assignment-mvp-admin",
    principal: createAdminPrincipal(),
    role: adminRole,
    scope: rootScope,
    assigned_by_principal_id: rootPrincipal.id,
    is_active: true,
    created_at: "2026-06-05T08:12:00Z",
    revoked_at: null
  };
}

function findUser(state: ValidationState, userId: string): Record<string, unknown> {
  return state.users.find((user) => user.id === userId) ?? seededUser;
}

function userReadiness(): Record<string, unknown> {
  return {
    user_id: "user-mvp-alpha",
    username: "mvp-alpha",
    overall_status: "warning",
    checks: [
      {
        name: "Linux user",
        status: "warning",
        severity: "warning",
        details: "Linux user is missing.",
        issue_type: "missing_linux_user",
        remediation_hint: {
          issue_type: "missing_linux_user",
          title: "Create managed Linux state",
          description: "The managed account has desired state that is not present on Linux.",
          recommended_action: "Create a reviewable reconcile job."
        }
      }
    ]
  };
}

function userNextSteps(): Record<string, unknown> {
  return {
    user_id: "user-mvp-alpha",
    username: "mvp-alpha",
    next_steps: [
      {
        step_type: "reconciliation_review",
        issue_type: "missing_linux_user",
        title: "Create managed Linux state",
        description: "Review and create a reconcile job for this user.",
        recommended_action: "Create a reviewable reconcile job.",
        related_user_id: "user-mvp-alpha",
        related_username: "mvp-alpha",
        related_scope: "/srv/sftp/mvp-alpha",
        severity: "warning",
        status: "open",
        suggested_route: "/reconcile/plan",
        action_descriptor: {
          action_type: "open_reconcile_plan",
          label: "Open reconcile plan",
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
      }
    ]
  };
}

function fleetReadiness(state: ValidationState): Record<string, unknown> {
  const hasMvpUser = state.users.some((user) => user.id === "user-mvp-alpha");
  return {
    summary: { healthy: 1, warning: hasMvpUser ? 1 : 0, failed: 0, unknown: 0, issue_counts: { missing_linux_user: 1 } },
    users: [
      ...(hasMvpUser
        ? [
            {
              user_id: "user-mvp-alpha",
              username: "mvp-alpha",
              overall_status: "warning",
              blocking_issue_count: 0,
              warning_count: 1,
              pending_action_count: 0,
              pending_approval_count: 0,
              managed_root: "/srv/sftp/mvp-alpha"
            }
          ]
        : []),
      {
        user_id: "user-seeded",
        username: "mvp-seeded",
        overall_status: "healthy",
        blocking_issue_count: 0,
        warning_count: 0,
        pending_action_count: 0,
        pending_approval_count: 0,
        managed_root: null
      }
    ]
  };
}

function fleetWorkflows(state: ValidationState): Record<string, unknown> {
  return {
    totals: {
      users_needing_attention: 2,
      users_with_pending_approvals: state.jobs.length,
      users_with_reconciliation_needed: 2,
      healthy_users: 0
    },
    issue_counts: { missing_linux_user: 2 },
    action_counts: { open_reconcile_plan: 2 },
    users: [
      {
        user_id: "user-mvp-alpha",
        username: "mvp-alpha",
        overall_status: "warning",
        issue_count: 1,
        next_step_count: 1,
        top_issue_type: "missing_linux_user",
        top_action_type: "open_reconcile_plan",
        priority: "high"
      },
      {
        user_id: "user-seeded",
        username: "mvp-seeded",
        overall_status: "warning",
        issue_count: 1,
        next_step_count: 1,
        top_issue_type: "missing_linux_user",
        top_action_type: "open_reconcile_plan",
        priority: "normal"
      }
    ]
  };
}

function createJob(state: ValidationState, jobId: "job-single" | "job-bulk"): void {
  if (!state.jobs.some((job) => job.id === jobId)) {
    state.jobs.push({
      id: jobId,
      kind: "reconcile",
      status: "pending",
      dry_run: false,
      payload: { user_ids: ["user-mvp-alpha"] },
      result: {},
      logs: [],
      error: null,
      created_at: "2026-06-05T08:30:00Z",
      updated_at: "2026-06-05T08:30:00Z"
    });
  }
  state.actions[jobId] = [
    action(jobId, "action-pending", 0, "create_directory", false, "pending"),
    action(jobId, "action-approved", 1, "create_user", true, "approved")
  ];
}

function action(
  jobId: string,
  id: string,
  index: number,
  kind: string,
  approved: boolean,
  applyStatus: string
): Record<string, unknown> {
  return {
    id,
    job_id: jobId,
    action_index: index,
    action_kind: kind,
    canonical_action_kind: kind,
    description: kind === "create_directory" ? "Create managed root" : "Create Linux account",
    parameters: { path: "/srv/sftp/mvp-alpha", username: "mvp-alpha" },
    planned_action_hash: `${jobId}-${id}`,
    resource_type: kind === "create_directory" ? "folder" : "user",
    resource_scope: "/srv/sftp/mvp-alpha",
    resource_id: "user-mvp-alpha",
    managed_root: "/srv/sftp",
    approval_required: true,
    approved,
    approved_by: approved ? "mvp-admin" : null,
    approved_at: approved ? "2026-06-05T08:31:00Z" : null,
    approval_reason: approved ? "Initial approval" : null,
    apply_status: applyStatus,
    applied_by: null,
    applied_at: null,
    apply_error: null,
    execution_attempts: 0,
    created_at: "2026-06-05T08:30:00Z",
    updated_at: "2026-06-05T08:30:00Z"
  };
}

function auditEvent(
  id: string,
  actor: string,
  actionName: string,
  targetType: string,
  targetId: string,
  metadata: Record<string, unknown> = {}
): Record<string, unknown> {
  return {
    id,
    actor,
    action: actionName,
    target_type: targetType,
    target_id: targetId,
    result: "success",
    message: actionName,
    metadata,
    details: {},
    timestamp: "2026-06-05T08:45:00Z"
  };
}

function parseRequest(
  input: RequestInfo | URL,
  init?: RequestInit
): { path: string; method: string; body: Record<string, unknown> | undefined } {
  const url = new URL(String(input), "http://localhost");
  return {
    path: url.pathname,
    method: init?.method ?? "GET",
    body: typeof init?.body === "string" ? (JSON.parse(init.body) as Record<string, unknown>) : undefined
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

afterEach(() => {
  cleanup();
});
