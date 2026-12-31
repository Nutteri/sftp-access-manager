import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { createMemoryRouter, RouterProvider } from "react-router-dom";

import { PrincipalProvider } from "../../test/PrincipalProvider";
import { appRoutes } from "../../routes";

const userAlice = {
  id: "user-alice",
  username: "alice",
  enabled: true,
  sftp_root_folder_id: "folder-alice",
  sftp_root_path: "/srv/sftp/alice"
};

const userBob = {
  id: "user-bob",
  username: "bob",
  enabled: true,
  sftp_root_folder_id: null,
  sftp_root_path: null
};

const fleetReadiness = {
  summary: {
    healthy: 1,
    warning: 1,
    failed: 0,
    unknown: 0,
    issue_counts: { missing_linux_user: 1 }
  },
  users: [
    {
      user_id: "user-alice",
      username: "alice",
      overall_status: "warning",
      blocking_issue_count: 0,
      warning_count: 2,
      pending_action_count: 1,
      pending_approval_count: 0,
      managed_root: "/srv/sftp/alice"
    },
    {
      user_id: "user-bob",
      username: "bob",
      overall_status: "healthy",
      blocking_issue_count: 0,
      warning_count: 0,
      pending_action_count: 0,
      pending_approval_count: 0,
      managed_root: null
    }
  ]
};

const fleetWorkflows = {
  totals: {
    users_needing_attention: 1,
    users_with_pending_approvals: 0,
    users_with_reconciliation_needed: 1,
    healthy_users: 1
  },
  issue_counts: { missing_linux_user: 1 },
  action_counts: { reconcile: 1 },
  users: [
    {
      user_id: "user-alice",
      username: "alice",
      overall_status: "warning",
      issue_count: 2,
      next_step_count: 1,
      top_issue_type: "missing_linux_user",
      top_action_type: "reconcile",
      priority: "high"
    },
    {
      user_id: "user-bob",
      username: "bob",
      overall_status: "healthy",
      issue_count: 0,
      next_step_count: 0,
      top_issue_type: null,
      top_action_type: null,
      priority: "low"
    }
  ]
};

const userReadiness = {
  user_id: "user-alice",
  username: "alice",
  overall_status: "warning",
  checks: [
    {
      name: "Linux user",
      status: "healthy",
      severity: "info",
      details: "Linux user exists.",
      issue_type: null,
      remediation_hint: null
    },
    {
      name: "Authorized keys",
      status: "warning",
      severity: "warning",
      details: "No inbound keys are configured.",
      issue_type: "missing_authorized_key_metadata",
      remediation_hint: {
        issue_type: "missing_authorized_key_metadata",
        title: "Add inbound SSH key metadata",
        description: "The user has no key metadata.",
        recommended_action: "Add an inbound public key through the key metadata workflow."
      }
    },
    {
      name: "SFTP root",
      status: "failed",
      severity: "error",
      details: "Managed root is missing.",
      issue_type: "missing_sftp_root",
      remediation_hint: {
        issue_type: "missing_sftp_root",
        title: "Create managed root",
        description: "The configured SFTP root was not found.",
        recommended_action: "Review readiness and plan reconciliation."
      }
    }
  ]
};

const nextSteps = {
  user_id: "user-alice",
  username: "alice",
  next_steps: [
    {
      step_type: "reconcile",
      issue_type: "missing_sftp_root",
      title: "Plan reconciliation",
      description: "A reconcile plan is recommended.",
      recommended_action: "Review the suggested reconciliation action.",
      related_user_id: "user-alice",
      related_username: "alice",
      related_scope: "/srv/sftp/alice",
      severity: "warning",
      status: "open",
      suggested_route: "/users/user-alice/readiness",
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
    }
  ]
};

const workflowEvents = {
  user_id: "user-alice",
  username: "alice",
  event_count: 2,
  latest_event: "2026-01-02T10:00:00Z",
  events: [
    {
      timestamp: "2026-01-02T10:00:00Z",
      event_type: "workflow.next_step",
      actor: "root-admin",
      user_id: "user-alice",
      username: "alice",
      job_id: "job-1",
      action_id: "action-1",
      status: "pending",
      details: {},
      source: "audit"
    },
    {
      timestamp: "2026-01-01T10:00:00Z",
      event_type: "readiness.checked",
      actor: "system",
      user_id: "user-alice",
      username: "alice",
      job_id: null,
      action_id: null,
      status: "warning",
      details: {},
      source: "readiness"
    }
  ]
};

const workflowJobResult = {
  job_id: "job-single-1",
  job_status: "pending",
  action_count: 1,
  action_types: ["create_user"],
  approval_required: true,
  job_route: "/jobs/job-single-1"
};

const bulkWorkflowJobResult = {
  job_id: "job-bulk-1",
  job_status: "pending",
  user_count: 2,
  action_count: 3,
  action_types: ["create_user", "set_acl"],
  approval_required: true,
  job_route: "/jobs/job-bulk-1"
};

describe("operator user/readiness/workflow pages", () => {
  beforeEach(() => {
    vi.restoreAllMocks();
    localStorage.setItem("sftpAccessManager.devPrincipal", "ops-admin");
    localStorage.setItem("sftpAccessManager.devPrincipalMode", "administrative_user");
  });

  it("readiness route renders filterable fleet readiness table", async () => {
    mockOperatorFetch();
    renderRoute("/readiness");

    expect(await screen.findByRole("link", { name: "alice" })).toBeInTheDocument();
    fireEvent.change(screen.getByLabelText("Status"), { target: { value: "healthy" } });
    expect(screen.queryByRole("link", { name: "alice" })).not.toBeInTheDocument();
    expect(screen.getByRole("link", { name: "bob" })).toBeInTheDocument();
  });

  it("workflows route renders workflow rows and priority filter", async () => {
    mockOperatorFetch();
    renderRoute("/workflows");

    expect(await screen.findByText("Workflow totals")).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "alice" })).toBeInTheDocument();
    fireEvent.change(screen.getByLabelText("Priority"), { target: { value: "low" } });
    expect(screen.queryByRole("link", { name: "alice" })).not.toBeInTheDocument();
    expect(screen.getByRole("link", { name: "bob" })).toBeInTheDocument();
  });

  it("creates a single-user reconcile job from a workflow row", async () => {
    const calls: RequestCall[] = [];
    mockOperatorFetch({ calls });
    const router = renderRoute("/workflows");

    expect(await screen.findByText("Workflow totals")).toBeInTheDocument();
    fireEvent.click(screen.getAllByRole("button", { name: "Plan synchronization" })[0]);
    const dialog = screen.getByRole("dialog");
    expect(dialog).toHaveTextContent("No Linux changes are executed.");
    fireEvent.click(within(dialog).getByRole("button", { name: "Create Job" }));

    await waitFor(() =>
      expect(calls).toContainEqual({
        path: "/users/user-alice/workflow/reconcile-job",
        method: "POST",
        body: undefined,
        eventType: null
      })
    );
    expect(await screen.findByLabelText("Workflow job creation result")).toHaveTextContent("job-single-1");
    fireEvent.click(screen.getByRole("link", { name: "View Job" }));
    await waitFor(() => expect(router.state.location.pathname).toBe("/jobs/job-single-1"));
  });

  it("creates a bulk reconcile job from selected visible workflow rows", async () => {
    const calls: RequestCall[] = [];
    mockOperatorFetch({ calls });
    renderRoute("/workflows");

    expect(await screen.findByText("Workflow totals")).toBeInTheDocument();
    fireEvent.click(screen.getByLabelText("Select alice"));
    fireEvent.click(screen.getByLabelText("Select bob"));
    fireEvent.click(screen.getByRole("button", { name: "Plan bulk synchronization" }));

    const dialog = screen.getByRole("dialog");
    expect(dialog).toHaveTextContent("This creates reviewable JobActions.");
    fireEvent.change(within(dialog).getByLabelText("Reason"), { target: { value: "nightly workflow review" } });
    fireEvent.click(within(dialog).getByRole("button", { name: "Create Job" }));

    await waitFor(() =>
      expect(calls).toContainEqual({
        path: "/users/workflows/reconcile-job",
        method: "POST",
        body: { user_ids: ["user-alice", "user-bob"], reason: "nightly workflow review" },
        eventType: null
      })
    );
    expect(await screen.findByLabelText("Workflow job creation result")).toHaveTextContent("job-bulk-1");
    expect(screen.getByLabelText("Workflow job creation result")).toHaveTextContent("Affected users");
  });

  it("shows authorization and validation failures from workflow job creation", async () => {
    mockOperatorFetch({ createSingleStatus: 403 });
    renderRoute("/workflows");

    expect(await screen.findByText("Workflow totals")).toBeInTheDocument();
    fireEvent.click(screen.getAllByRole("button", { name: "Plan synchronization" })[0]);
    fireEvent.click(within(screen.getByRole("dialog")).getByRole("button", { name: "Create Job" }));
    expect(await screen.findAllByText(/connected resources.*root administrator/i)).not.toHaveLength(0);

    vi.restoreAllMocks();
    cleanup();
    mockOperatorFetch({ createBulkStatus: 422 });
    renderRoute("/workflows");
    expect(await screen.findByText("Workflow totals")).toBeInTheDocument();
    fireEvent.click(screen.getByLabelText("Select alice"));
    fireEvent.click(screen.getByRole("button", { name: "Plan bulk synchronization" }));
    fireEvent.click(within(screen.getByRole("dialog")).getByRole("button", { name: "Create Job" }));
    expect((await screen.findAllByText("duplicate user_ids are not allowed")).length).toBeGreaterThan(0);
  });

  it("dashboard readiness link navigates to readiness", async () => {
    mockOperatorFetch();
    const router = renderRoute("/dashboard");

    fireEvent.click(await screen.findByRole("link", { name: "Healthy users 1" }));

    await waitFor(() => expect(router.state.location.pathname).toBe("/readiness"));
  });
});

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

function mockOperatorFetch(
  overrides: {
    users?: unknown;
    errorPath?: string;
    calls?: RequestCall[];
    createSingleStatus?: number;
    createBulkStatus?: number;
  } = {}
): void {
  vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
    const request = parseRequest(input, init);
    overrides.calls?.push(request);
    if (request.path === overrides.errorPath) {
      return jsonResponse({ detail: "permission denied" }, 403);
    }
    if (request.path === "/health" || request.path === "/admin/principals") {
      return jsonResponse([]);
    }
    if (request.path === "/users") {
      return jsonResponse(overrides.users ?? [userAlice, userBob]);
    }
    if (request.path === "/users/readiness") {
      return jsonResponse(fleetReadiness);
    }
    if (request.path === "/users/workflows") {
      return jsonResponse(fleetWorkflows);
    }
    if (request.path === "/users/user-alice") {
      return jsonResponse(userAlice);
    }
    if (request.path === "/users/user-alice/readiness") {
      return jsonResponse(userReadiness);
    }
    if (request.path === "/users/user-alice/next-steps") {
      return jsonResponse(nextSteps);
    }
    if (request.path === "/users/user-alice/workflow-events") {
      if (request.eventType === "workflow.next_step") {
        return jsonResponse({ ...workflowEvents, event_count: 1, events: [workflowEvents.events[0]] });
      }
      return jsonResponse(workflowEvents);
    }
    if (request.path === "/users/user-alice/workflow/reconcile-job" && request.method === "POST") {
      if (overrides.createSingleStatus === 403) {
        return jsonResponse({ detail: "Reconciliation ownership required" }, 403);
      }
      return jsonResponse(workflowJobResult, 201);
    }
    if (request.path === "/users/workflows/reconcile-job" && request.method === "POST") {
      if (overrides.createBulkStatus === 422) {
        return jsonResponse({ detail: "duplicate user_ids are not allowed" }, 422);
      }
      return jsonResponse(bulkWorkflowJobResult, 201);
    }
    if (request.path === "/drift-report") {
      return jsonResponse({ has_drift: false, items: [] });
    }
    if (request.path === "/audit-events") {
      return jsonResponse([]);
    }
    return jsonResponse({ detail: "not found" }, 404);
  });
}

type RequestCall = {
  path: string;
  method: string;
  body: Record<string, unknown> | undefined;
  eventType: string | null;
};

function parseRequest(input: RequestInfo | URL, init?: RequestInit): RequestCall {
  const url = new URL(String(input), "http://localhost");
  return {
    path: url.pathname,
    method: init?.method ?? "GET",
    body: typeof init?.body === "string" ? JSON.parse(init.body) : undefined,
    eventType: url.searchParams.get("event_type")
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
