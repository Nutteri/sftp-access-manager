import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen, waitFor } from "@testing-library/react";
import { createMemoryRouter, RouterProvider } from "react-router-dom";

import { PrincipalProvider } from "../../test/PrincipalProvider";
import { appRoutes } from "../../routes";

const readinessResponse = {
  summary: {
    healthy: 2,
    warning: 1,
    failed: 1,
    unknown: 0,
    issue_counts: {
      missing_linux_user: 1
    }
  },
  users: [
    {
      user_id: "user-1",
      username: "alice",
      overall_status: "failed",
      blocking_issue_count: 2,
      warning_count: 1,
      pending_action_count: 1,
      pending_approval_count: 0,
      managed_root: "/srv/sftp/alice"
    },
    {
      user_id: "user-2",
      username: "bob",
      overall_status: "healthy",
      blocking_issue_count: 0,
      warning_count: 0,
      pending_action_count: 0,
      pending_approval_count: 0,
      managed_root: "/srv/sftp/bob"
    }
  ]
};

const workflowsResponse = {
  totals: {
    users_needing_attention: 1,
    users_with_pending_approvals: 1,
    users_with_reconciliation_needed: 1,
    healthy_users: 2
  },
  issue_counts: {
    missing_linux_user: 1
  },
  action_counts: {
    reconcile: 2
  },
  users: [
    {
      user_id: "user-1",
      username: "alice",
      overall_status: "failed",
      issue_count: 3,
      next_step_count: 2,
      top_issue_type: "missing_linux_user",
      top_action_type: "reconcile",
      priority: "high"
    }
  ]
};

const driftResponse = {
  has_drift: true,
  items: [
    {
      severity: "error",
      resource_type: "user",
      resource_id: "alice",
      message: "Missing Linux user",
      desired_state: {},
      actual_state: {},
      suggested_planned_action: null
    },
    {
      severity: "warning",
      resource_type: "acl",
      resource_id: "grant-1",
      message: "ACL mismatch",
      desired_state: {},
      actual_state: {},
      suggested_planned_action: null
    }
  ]
};

const auditEvents = [
  {
    id: "audit-1",
    actor: "root-admin",
    action: "principal.create",
    target_type: "principal",
    target_id: "ops-admin",
    result: "success",
    message: "Created administrative principal",
    metadata: {},
    details: {},
    timestamp: "2026-01-05T10:00:00Z"
  }
];

describe("dashboard page", () => {
  beforeEach(() => {
    vi.restoreAllMocks();
    localStorage.setItem("sftpAccessManager.devPrincipal", "ops-admin");
    localStorage.setItem("sftpAccessManager.devPrincipalMode", "administrative_user");
  });

  it("renders loading state", async () => {
    const deferred = createDeferred<Response>();
    vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
      const request = parseRequest(input, init);
      if (request.path === "/health" || request.path === "/admin/principals") {
        return jsonResponse([]);
      }
      return deferred.promise;
    });

    renderDashboard();

    expect(await screen.findByText("Loading dashboard data...")).toBeInTheDocument();
    deferred.resolve(jsonResponse(readinessResponse));
  });

  it("renders readiness summary", async () => {
    mockDashboardFetch();
    renderDashboard();

    expect(await screen.findByText("Healthy users")).toBeInTheDocument();
    await waitFor(() => expect(screen.queryByText("Loading dashboard data...")).not.toBeInTheDocument());
    expect(screen.getByText("Warning users")).toBeInTheDocument();
    expect(screen.getByText("Failed users")).toBeInTheDocument();
    expect(screen.getByText("Needs attention")).toBeInTheDocument();
    expect(screen.getAllByText("2").length).toBeGreaterThan(0);
  });

  it("renders workflow summary", async () => {
    mockDashboardFetch();
    renderDashboard();

    expect(await screen.findByText("Users requiring action")).toBeInTheDocument();
    expect(screen.getByText(/reconcile:/)).toBeInTheDocument();
  });

  it("renders drift summary", async () => {
    mockDashboardFetch();
    renderDashboard();

    expect(await screen.findByText("2 findings")).toBeInTheDocument();
    expect(screen.getByText("2 findings")).toBeInTheDocument();
    expect(screen.getByText(/user:/)).toBeInTheDocument();
  });

  it("renders activity list", async () => {
    mockDashboardFetch();
    renderDashboard();

    expect(await screen.findByText("principal.create")).toBeInTheDocument();
    expect(screen.getByText(/root-admin/)).toBeInTheDocument();
  });

  it("handles API errors", async () => {
    vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
      const request = parseRequest(input, init);
      if (request.path === "/health" || request.path === "/admin/principals") {
        return jsonResponse([]);
      }
      return jsonResponse({ detail: "permission denied" }, 403);
    });
    renderDashboard();

    expect((await screen.findAllByText(/not authorized/i)).length).toBeGreaterThanOrEqual(4);
  });

  it("renders navigation links", async () => {
    mockDashboardFetch();
    renderDashboard();

    expect(await screen.findByRole("link", { name: "View Readiness" })).toHaveAttribute("href", "/readiness");
    expect(screen.getAllByRole("link", { name: "View Workflows" })[0]).toHaveAttribute("href", "/workflows");
    expect(screen.getByRole("link", { name: "View All Audit Events" })).toHaveAttribute("href", "/audit");
    expect(screen.queryByRole("link", { name: "Future drift view" })).not.toBeInTheDocument();
  });

  it("handles empty responses gracefully", async () => {
    mockDashboardFetch({
      readiness: {
        summary: { healthy: 0, warning: 0, failed: 0, unknown: 0, issue_counts: {} },
        users: []
      },
      workflows: {
        totals: {
          users_needing_attention: 0,
          users_with_pending_approvals: 0,
          users_with_reconciliation_needed: 0,
          healthy_users: 0
        },
        issue_counts: {},
        action_counts: {},
        users: []
      },
      drift: { has_drift: false, items: [] },
      audit: []
    });
    renderDashboard();

    expect(await screen.findByText("No users currently need attention.")).toBeInTheDocument();
    expect(screen.getByText("No pending workflow activity was returned.")).toBeInTheDocument();
    expect(screen.getByText("No recent audit events were returned.")).toBeInTheDocument();
    expect(screen.getByText("No configuration mismatches.")).toBeInTheDocument();
  });
});

function renderDashboard(): void {
  render(
    <QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}>
      <PrincipalProvider>
        <RouterProvider router={createMemoryRouter(appRoutes, { initialEntries: ["/dashboard"] })} />
      </PrincipalProvider>
    </QueryClientProvider>
  );
}

function mockDashboardFetch(
  overrides: {
    readiness?: unknown;
    workflows?: unknown;
    drift?: unknown;
    audit?: unknown;
    jobs?: unknown;
  } = {}
): void {
  vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
    const request = parseRequest(input, init);
    if (request.path === "/health") {
      return jsonResponse({ status: "ok" });
    }
    if (request.path === "/admin/principals") {
      return jsonResponse([]);
    }
    if (request.path === "/users/readiness") {
      return jsonResponse(overrides.readiness ?? readinessResponse);
    }
    if (request.path === "/users/workflows") {
      return jsonResponse(overrides.workflows ?? workflowsResponse);
    }
    if (request.path === "/jobs") return jsonResponse(overrides.jobs ?? []);
    if (request.path === "/drift-report") {
      return jsonResponse(overrides.drift ?? driftResponse);
    }
    if (request.path === "/audit-events") {
      return jsonResponse(overrides.audit ?? auditEvents);
    }
    return jsonResponse({ detail: "not found" }, 404);
  });
}

function parseRequest(input: RequestInfo | URL, init?: RequestInit): { path: string; method: string } {
  const url = new URL(String(input), "http://localhost");
  return {
    path: url.pathname,
    method: init?.method ?? "GET"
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


it("links failed personal removals to the scoped job", async () => {
  localStorage.setItem("sftpAccessManager.devPrincipalMode","administrative_user");
  mockDashboardFetch({jobs:[{id:"removal", status:"failed",payload:{personal_removal:"revocation",username:"shared"}}]});
  renderDashboard();
  expect(await screen.findByRole("link",{name:/shared.*revocation/})).toHaveAttribute("href","/jobs/removal");
  expect(screen.getByText(/Review required/)).toBeVisible();
});
