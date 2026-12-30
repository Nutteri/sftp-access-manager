import { canApprove, canReapprove } from "./JobShared";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { createMemoryRouter, RouterProvider } from "react-router-dom";

import { PrincipalProvider } from "../../test/PrincipalProvider";
import { appRoutes } from "../../routes";

const jobOne = {
  id: "job-1",
  kind: "reconcile",
  status: "pending",
  dry_run: false,
  payload: { managed_root: "/srv/sftp" },
  result: {},
  logs: [],
  error: null,
  created_at: "2026-01-02T10:00:00Z",
  updated_at: "2026-01-02T10:00:00Z"
};

const jobTwo = {
  ...jobOne,
  id: "job-2",
  status: "failed",
  created_at: "2026-01-03T10:00:00Z",
  updated_at: "2026-01-03T10:00:00Z"
};

const pendingAction = {
  id: "action-1",
  job_id: "job-1",
  action_index: 0,
  action_kind: "create_directory",
  canonical_action_kind: "create_directory",
  description: "Create managed folder",
  parameters: { path: "/srv/sftp/alice" },
  planned_action_hash: "hash-1",
  resource_type: "folder",
  resource_scope: "/srv/sftp/alice",
  resource_id: "folder-alice",
  managed_root: "/srv/sftp",
  approval_required: true,
  approved: false,
  approved_by: null,
  approved_at: null,
  approval_reason: null,
  apply_status: "pending",
  applied_by: null,
  applied_at: null,
  apply_error: null,
  execution_attempts: 0,
  created_at: "2026-01-02T10:01:00Z",
  updated_at: "2026-01-02T10:01:00Z"
};

const approvedAction = {
  ...pendingAction,
  id: "action-2",
  action_index: 1,
  action_kind: "set_acl",
  canonical_action_kind: "set_acl",
  description: "Set access ACL",
  parameters: { path: "/srv/sftp/alice", permission: "read" },
  planned_action_hash: "hash-2",
  approved: true,
  approved_by: "ops-admin",
  approved_at: "2026-01-02T10:10:00Z",
  approval_reason: "Reviewed",
  apply_status: "approved"
};

const failedAction = {
  ...approvedAction,
  id: "action-3",
  job_id: "job-2",
  apply_status: "failed",
  apply_error: "User manager blocked. Review UID ownership."
};

describe("job review and approval pages", () => {
  beforeEach(() => {
    vi.restoreAllMocks();
    localStorage.setItem("sftpAccessManager.devPrincipal", "ops-admin");
    localStorage.setItem("sftpAccessManager.devPrincipalMode", "administrative_user");
  });

  it("shows a manager block and recovery guidance", async () => {
    mockJobsFetch();
    renderRoute("/jobs/job-2");
    expect(await screen.findByText("Account provisioning blocked")).toBeInTheDocument();
    expect(screen.getByText(/Review UID ownership/)).toBeInTheDocument();
  });

  it("jobs page renders loading state", async () => {
    const deferred = createDeferred<Response>();
    vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
      const request = parseRequest(input, init);
      if (request.path === "/health" || request.path === "/admin/principals") {
        return jsonResponse([]);
      }
      return deferred.promise;
    });

    renderRoute("/jobs");

    expect(await screen.findByText("Loading jobs...")).toBeInTheDocument();
    deferred.resolve(jsonResponse([]));
  });

  it("jobs page renders success, empty, and error states", async () => {
    mockJobsFetch();
    renderRoute("/jobs");
    expect((await screen.findAllByRole("link", { name: "reconcile" }))[0]).toBeInTheDocument();
    expect(screen.getByText("1 approved · 1 pending")).toBeInTheDocument();

    mockJobsFetch({ jobs: [] });
    renderRoute("/jobs");
    expect(await screen.findByText("No caller-visible jobs were returned by the backend.")).toBeInTheDocument();

    mockJobsFetch({ errorPath: "/jobs" });
    renderRoute("/jobs");
    expect(await screen.findByText(/not authorized/i)).toBeInTheDocument();
  });

  it("job detail renders metadata, action table, approval status, and apply status", async () => {
    mockJobsFetch();
    renderRoute("/jobs/job-1");

    expect(await screen.findByRole("heading", { level: 2, name: "reconcile" })).toBeInTheDocument();
    expect(screen.getByText("Create managed folder")).toBeInTheDocument();
    expect(screen.getAllByText("pending").length).toBeGreaterThan(0);
    expect(screen.getAllByText("approved").length).toBeGreaterThan(0);
    expect(screen.getByText("Approval State")).toBeInTheDocument();
    expect(screen.getByText("Apply State")).toBeInTheDocument();
  });

  it("explains independent review and hides self approval", async () => {
    mockJobsFetch({own:true});
    renderRoute("/jobs/job-1");
    expect(await screen.findByText(/A different administrator must approve/)).toBeInTheDocument();
    expect(screen.queryByRole("button", {name:"Approve"})).toBeNull();
    expect(screen.queryByRole("button", {name:"Reapprove"})).toBeNull();
  });

  it("approval confirmation appears, approve API is called, and data refreshes", async () => {
    mockJobsFetch();
    renderRoute("/jobs/job-1");

    fireEvent.click(await screen.findByRole("button", { name: "Approve" }));
    const dialog = screen.getByRole("dialog");
    expect(within(dialog).getByText("Approved changes can run automatically.")).toBeInTheDocument();

    fireEvent.change(within(dialog).getByRole("textbox"),{target:{value:"Confirmed scope"}});
    fireEvent.click(within(dialog).getByRole("button", { name: "Approve" }));

    await waitFor(() => {
      const approveCall = vi
        .mocked(globalThis.fetch)
        .mock.calls.find(([input, init]) => String(input).includes("/approve") && init?.method === "POST");
      expect(JSON.parse(String(approveCall?.[1]?.body))).toEqual({ reason: expect.any(String) });
      expect(countRequests("/jobs/job-1/actions")).toBeGreaterThan(1);
    });
  });

  it("reapprove API is called after confirmation", async () => {
    mockJobsFetch();
    renderRoute("/jobs/job-1");

    const reviewButtons = await screen.findAllByRole("button", { name: "Review" });
    fireEvent.click(reviewButtons[1]);
    fireEvent.click(await screen.findByRole("button", { name: "Reapprove" }));
    const dialog = screen.getByRole("dialog");
    expect(within(dialog).getByText("Reapprove this action?")).toBeInTheDocument();

    fireEvent.change(within(dialog).getByRole("textbox"),{target:{value:"Confirmed scope"}});
    fireEvent.click(within(dialog).getByRole("button", { name: "Reapprove" }));

    await waitFor(() => {
      const reapproveCall = vi
        .mocked(globalThis.fetch)
        .mock.calls.find(([input, init]) => String(input).includes("/reapprove") && init?.method === "POST");
      expect(JSON.parse(String(reapproveCall?.[1]?.body))).toEqual({ reason: expect.any(String) });
    });
  });

  it("backend approval error is displayed", async () => {
    mockJobsFetch({ approveStatus: 409 });
    renderRoute("/jobs/job-1");

    fireEvent.click(await screen.findByRole("button", { name: "Approve" }));
    fireEvent.change(screen.getByRole("textbox"),{target:{value:"Confirmed scope"}});
    fireEvent.click(within(screen.getByRole("dialog")).getByRole("button", { name: "Approve" }));

    expect(await screen.findByText(/resource state changed/i)).toBeInTheDocument();
    expect(screen.queryByRole("dialog")).toBeNull();
    expect(vi.mocked(globalThis.fetch).mock.calls.filter(([,init])=>init?.method==="POST")).toHaveLength(1);
  });

  it("approvals queue renders actions and navigates to job detail", async () => {
    mockJobsFetch();
    const router = renderRoute("/approvals");

    expect(await screen.findByText("create directory")).toBeInTheDocument();
    expect(screen.queryByText("set acl")).not.toBeInTheDocument();

    fireEvent.click(screen.getByRole("link", { name: "reconcile" }));

    await waitFor(() => expect(router.state.location.pathname).toBe("/jobs/job-1"));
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

function mockJobsFetch(
  overrides: {
    jobs?: unknown;
    pending?: boolean;
    own?: boolean;
    errorPath?: string;
    approveStatus?: number;
  } = {}
): void {
  vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
    const request = parseRequest(input, init);
    if (request.path === overrides.errorPath) {
      return jsonResponse({ detail: "permission denied" }, 403);
    }
    if (request.path === "/health" || request.path === "/admin/principals") {
      return jsonResponse([]);
    }
    if (request.path === "/jobs") {
      return jsonResponse(overrides.jobs ?? [jobOne,jobTwo].map((j,i)=>({...j,workflow:j.kind,actions:
        (i?[failedAction]:[pendingAction,approvedAction]).map(a=>({id:a.id,kind:a.action_kind,scope:a.resource_scope,
          status:a.apply_status,required:a.approval_required,approved:a.approved,closed:false}))})));
    }
    if (request.path === "/jobs/job-1") {
      if (overrides.own) return jsonResponse({...jobOne, status:"pending", dry_run:false,
        result:{submission:{principal_id:"test-administrator"}}});
      return jsonResponse(overrides.pending ? {...jobOne, status: "pending", dry_run: false} : jobOne);
    }
    if (request.path === "/jobs/job-1/decision") {
      return jsonResponse(jobOne);
    }
    if (request.path === "/jobs/job-2") {
      return jsonResponse(jobTwo);
    }
    if (request.path === "/jobs/job-1/actions" && request.method === "GET") {
      return jsonResponse({ actions: [pendingAction, approvedAction] });
    }
    if (request.path === "/jobs/job-2/actions" && request.method === "GET") {
      return jsonResponse({ actions: [failedAction] });
    }
    if (request.path === "/jobs/job-1/actions/action-1/approve" && request.method === "POST") {
      if (overrides.approveStatus !== undefined) {
        return jsonResponse({ detail: "approval no longer valid" }, overrides.approveStatus);
      }
      return jsonResponse({ action: { ...pendingAction, approved: true, approved_by: "ops-admin" } });
    }
    if (request.path === "/jobs/job-1/actions/action-2/reapprove" && request.method === "POST") {
      return jsonResponse({ action: approvedAction });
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

function countRequests(path: string): number {
  return vi.mocked(globalThis.fetch).mock.calls.filter(([input]) => new URL(String(input), "http://localhost").pathname === path)
    .length;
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

it("requires a reason and submits the selected action for rejection", async () => {
  mockJobsFetch({pending: true});
  renderRoute("/jobs/job-1");
  fireEvent.change(await screen.findByLabelText("Decision"), {target: {value: "reject"}});
  const submit = screen.getByRole("button", {name: "Confirm decision"});
  expect(submit).toBeDisabled();
  fireEvent.change(screen.getByLabelText("Decision reason"), {target: {value: "Wrong folder"}});
  fireEvent.click(submit);
  await waitFor(() => {
    const call = vi.mocked(globalThis.fetch).mock.calls.find(([url]) => String(url).endsWith("/decision"));
    expect(JSON.parse(String(call?.[1]?.body))).toEqual({decision:"reject", reason:"Wrong folder", action_id:"action-1"});
  });
});

it("routes withdrawn and failed actions through reapproval only", () => {
  for (const apply_status of ["withdrawn", "failed", "refused"]) {
    const action = {...pendingAction, apply_status};
    expect(canApprove(action)).toBe(false);
    expect(canReapprove(action)).toBe(true);
  }
  expect(canApprove(pendingAction)).toBe(true);
  expect(canReapprove(pendingAction)).toBe(false);
});
