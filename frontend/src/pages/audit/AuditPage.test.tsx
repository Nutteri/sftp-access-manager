import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { fireEvent, render, screen, within } from "@testing-library/react";
import { createMemoryRouter, RouterProvider } from "react-router-dom";

import { PrincipalProvider } from "../../test/PrincipalProvider";
import { appRoutes } from "../../routes";

const auditEvents = [
  {
    id: "audit-1",
    actor: "root-admin",
    action: "workflow_reconcile_job_created",
    target_type: "user",
    target_id: "user-alice",
    result: "success",
    message: "Created workflow reconcile job",
    metadata: {
      user_id: "user-alice",
      username: "alice",
      job_id: "job-1",
      action_id: "action-1",
      correlation_id: "corr-1"
    },
    details: {
      scope: "/srv/sftp/customer-a"
    },
    timestamp: "2026-01-05T10:00:00Z"
  },
  {
    id: "audit-2",
    actor: "ops-admin",
    action: "ssh_key_status_changed",
    target_type: "authorized_key",
    target_id: "key-1",
    result: "failed",
    message: "Disabled key metadata",
    metadata: {
      user_id: "user-bob",
      fingerprint: "SHA256:key"
    },
    details: {},
    timestamp: "2026-01-06T10:00:00Z"
  }
];

describe("audit explorer page", () => {
  beforeEach(() => {
    vi.restoreAllMocks();
    localStorage.setItem("sftpAccessManager.devPrincipal", "ops-admin");
    localStorage.setItem("sftpAccessManager.devPrincipalMode", "administrative_user");
  });

  it("renders loading state", async () => {
    const deferred = createDeferred<Response>();
    mockAuditFetch({ auditResponse: deferred.promise });
    renderRoute("/audit");

    expect(await screen.findByText("Loading audit events...")).toBeInTheDocument();
    deferred.resolve(jsonResponse(auditEvents));
  });

  it("renders audit events with detail metadata", async () => {
    mockAuditFetch();
    renderRoute("/audit");

    expect(await screen.findByRole("heading", { name: "Audit" })).toBeInTheDocument();
    expect((await screen.findAllByText("workflow_reconcile_job_created")).length).toBeGreaterThan(0);
    expect(screen.getAllByText("root-admin").length).toBeGreaterThan(0);
    expect(screen.getByText("alice")).toBeInTheDocument();
    expect(screen.getAllByText("corr-1").length).toBeGreaterThan(0);
    fireEvent.click(screen.getByRole("button", { name: "View" }));
    expect(screen.getByLabelText("Audit event detail")).toHaveTextContent("Created workflow reconcile job");
    expect(screen.getByLabelText("Event information")).toHaveTextContent("job_id");
    expect(screen.getByLabelText("Details")).toHaveTextContent("/srv/sftp/customer-a");
  });

  it("separates recorded changes and follows an exact job trace", async()=>{
    mockAuditFetch();
    renderRoute("/audit?trace=job-1");
    expect(await screen.findByText("Configuration (1)")).toBeInTheDocument();
    expect(screen.getByText("Access (0)")).toBeInTheDocument();
    fireEvent.click(screen.getByText("Clear trace"));
    fireEvent.click(await screen.findByText("Access (1)"));
    expect(await screen.findByLabelText("Audit event list")).toHaveTextContent("ssh_key_status_changed");
    expect(screen.getByLabelText("Audit event list")).not.toHaveTextContent("workflow_reconcile_job_created");
  });

  it("renders empty state", async () => {
    mockAuditFetch({ auditEventsOverride: [] });
    renderRoute("/audit");

    expect(await screen.findByText("No audit events were returned by the backend.")).toBeInTheDocument();
  });

  it("renders user-friendly error state", async () => {
    mockAuditFetch({ auditStatus: 503 });
    renderRoute("/audit");

    expect(await screen.findByText(/currently unavailable/i)).toBeInTheDocument();
  });

  it("opens selected audit event detail", async () => {
    mockAuditFetch();
    renderRoute("/audit");

    await screen.findAllByText("workflow_reconcile_job_created");
    fireEvent.click(screen.getByRole("button", { name: "View" }));
    expect(screen.getByLabelText("Audit event detail")).toHaveTextContent("workflow_reconcile_job_created");
    expect(screen.getByLabelText("Audit event detail")).toHaveTextContent("Created workflow reconcile job");
  });

  it("filters by event type, actor, resource, and date range", async () => {
    mockAuditFetch();
    renderRoute("/audit");

    await screen.findAllByText("workflow_reconcile_job_created");
    fireEvent.change(screen.getByLabelText("Event type"), { target: { value: "ssh_key_status_changed" } });
    expect(within(await screen.findByRole("table")).queryByText("workflow_reconcile_job_created")).not.toBeInTheDocument();
    expect(within(await screen.findByRole("table")).getByText("ssh_key_status_changed")).toBeInTheDocument();

    fireEvent.change(screen.getByLabelText("Actor"), { target: { value: "root-admin" } });
    expect(await screen.findByText("No audit events matched the current filters.")).toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: "Clear filters" }));
    fireEvent.change(screen.getByLabelText("Resource"), { target: { value: "user-alice" } });
    expect(within(await screen.findByRole("table")).getByText("workflow_reconcile_job_created")).toBeInTheDocument();
    expect(within(await screen.findByRole("table")).queryByText("ssh_key_status_changed")).not.toBeInTheDocument();

    fireEvent.change(screen.getByLabelText("Start date"), { target: { value: "2026-01-06" } });
    expect(await screen.findByText("No audit events matched the current filters.")).toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: "Clear filters" }));
    fireEvent.change(screen.getByLabelText("End date"), { target: { value: "2026-01-05" } });
    expect(within(await screen.findByRole("table")).getByText("workflow_reconcile_job_created")).toBeInTheDocument();
    expect(within(await screen.findByRole("table")).queryByText("ssh_key_status_changed")).not.toBeInTheDocument();
  });

  it("renders navigation links for related users and jobs", async () => {
    mockAuditFetch();
    renderRoute("/audit");

    await screen.findAllByText("workflow_reconcile_job_created");
    fireEvent.click(screen.getByRole("button", { name: "View" }));
    const detail = screen.getByLabelText("Audit event detail");
    expect(within(detail).getByRole("link", { name: "Open user" })).toHaveAttribute("href", "/users/user-alice");
    expect(within(detail).getByRole("link", { name: "Open job" })).toHaveAttribute("href", "/jobs/job-1");
  });

  it("dashboard links to audit explorer", async () => {
    mockAuditFetch();
    renderRoute("/dashboard");

    expect(await screen.findByRole("link", { name: "View All Audit Events" })).toHaveAttribute("href", "/audit");
  });
});

function renderRoute(path: string): void {
  render(
    <QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}>
      <PrincipalProvider>
        <RouterProvider router={createMemoryRouter(appRoutes, { initialEntries: [path] })} />
      </PrincipalProvider>
    </QueryClientProvider>
  );
}

function mockAuditFetch({
  auditEventsOverride,
  auditStatus = 200,
  auditResponse
}: {
  auditEventsOverride?: unknown;
  auditStatus?: number;
  auditResponse?: Promise<Response>;
} = {}): void {
  vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
    const request = parseRequest(input, init);
    if (request.path === "/health") {
      return jsonResponse({ status: "ok" });
    }
    if (request.path === "/admin/principals") {
      return jsonResponse([]);
    }
    if (request.path === "/audit-events") {
      if (auditResponse !== undefined) {
        return auditResponse;
      }
      if (auditStatus !== 200) {
        return jsonResponse({ detail: "audit unavailable" }, auditStatus);
      }
      const params=new URL(String(input),"http://localhost").searchParams;
      if(!params.has("view"))return jsonResponse(auditEventsOverride??auditEvents);
      const all=(auditEventsOverride as typeof auditEvents??auditEvents);
      const scoped=all.filter(e=> (!params.get("trace")||params.get("trace")===e.metadata.job_id)&&
        (!params.get("actor")||params.get("actor")===e.actor)&&(!params.get("action")||params.get("action")===e.action)&&
        (!params.get("resource")||params.get("resource")===e.target_id)&&
        (!params.get("start")||Date.parse(e.timestamp)>=Date.parse(params.get("start")!))&&
        (!params.get("end")||Date.parse(e.timestamp)<Date.parse(params.get("end")!)));
      const access=scoped.filter(e=>e.id==="audit-2");
      return jsonResponse({root:"/srv/a",items:(params.get("view")==="Access"?access:scoped).slice().reverse(),
        actors:all.map(e=>e.actor),event_types:all.map(e=>e.action),
        counts:{"All events":scoped.length,Access:access.length,Configuration:scoped.length-access.length}});
    }
    if (request.path === "/users/readiness") {
      return jsonResponse({ summary: { healthy: 0, warning: 0, failed: 0, unknown: 0, issue_counts: {} }, users: [] });
    }
    if (request.path === "/users/workflows") {
      return jsonResponse({
        totals: {
          users_needing_attention: 0,
          users_with_pending_approvals: 0,
          users_with_reconciliation_needed: 0,
          healthy_users: 0
        },
        issue_counts: {},
        action_counts: {},
        users: []
      });
    }
    if (request.path === "/drift-report") {
      return jsonResponse({ has_drift: false, items: [] });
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
