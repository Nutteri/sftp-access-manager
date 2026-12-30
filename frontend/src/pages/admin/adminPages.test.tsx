import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { createMemoryRouter, RouterProvider } from "react-router-dom";

import { PrincipalProvider } from "../../test/PrincipalProvider";
import { appRoutes } from "../../test/legacyRoutes";

const principalRoot = {
  id: "principal-root",
  username: "root-admin",
  principal_type: "superuser",
  display_name: "Root Admin",
  email: "root@example.test",
  is_active: true,
  created_at: "2026-01-01T00:00:00Z",
  updated_at: "2026-01-01T00:00:00Z",
  disabled_at: null
};

const principalOperator = {
  id: "principal-operator",
  username: "ops-admin",
  principal_type: "administrative_user",
  display_name: "Ops Admin",
  email: "ops@example.test",
  is_active: true,
  created_at: "2026-01-02T00:00:00Z",
  updated_at: "2026-01-02T00:00:00Z",
  disabled_at: null
};

const inactivePrincipal = {
  id: "principal-inactive",
  username: "inactive-admin",
  principal_type: "administrative_user",
  display_name: null,
  email: null,
  is_active: false,
  created_at: "2026-01-03T00:00:00Z",
  updated_at: "2026-01-03T00:00:00Z",
  disabled_at: "2026-01-04T00:00:00Z"
};

const endUserPrincipal = {
  id: "principal-end-user",
  username: "managed-user",
  principal_type: "end_user",
  display_name: null,
  email: null,
  is_active: true,
  created_at: "2026-01-05T00:00:00Z",
  updated_at: "2026-01-05T00:00:00Z",
  disabled_at: null
};

const roleReader = {
  id: "role-reader",
  name: "Scope reader",
  description: "Can read admin metadata",
  is_system_role: true,
  is_active: true,
  permissions: ["principal.read", "administrative_role.read"]
};

const scopeRoot = {
  id: "scope-root",
  scope_type: "managed_root_path",
  scope_value: "/srv/sftp",
  description: "Default managed root",
  created_at: "2026-01-01T00:00:00Z",
  updated_at: "2026-01-01T00:00:00Z"
};

const assignmentActive = {
  id: "assignment-active",
  principal: principalOperator,
  role: roleReader,
  scope: scopeRoot,
  assigned_by_principal_id: "principal-root",
  is_active: true,
  created_at: "2026-01-06T00:00:00Z",
  revoked_at: null
};

const assignmentRevoked = {
  ...assignmentActive,
  id: "assignment-revoked",
  is_active: false,
  revoked_at: "2026-01-07T00:00:00Z"
};

describe("admin management pages", () => {
  beforeEach(() => {
    vi.restoreAllMocks();
    localStorage.setItem("sftpAccessManager.devPrincipal", "root-admin");
    localStorage.setItem("sftpAccessManager.devPrincipalMode", "superuser");
  });

  it("principals page renders loading, success, and error states", async () => {
    const deferred = createDeferred<Response>();
    const fetchMock = vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
      const request = parseRequest(input, init);
      if (request.path === "/health") {
        return jsonResponse({ status: "ok" });
      }
      if (request.path === "/admin/principals") {
        return deferred.promise;
      }
      return jsonResponse({ detail: "not found" }, 404);
    });

    renderAdminRoute("/admin/principals");

    expect(await screen.findByText("Loading administrative principals...")).toBeInTheDocument();
    deferred.resolve(jsonResponse([principalRoot, principalOperator]));
    expect(await screen.findByRole("link", { name: "ops-admin" })).toBeInTheDocument();

    fetchMock.mockImplementation(async (input, init) => {
      const request = parseRequest(input, init);
      if (request.path === "/health") {
        return jsonResponse({ status: "ok" });
      }
      return jsonResponse({ detail: "permission denied" }, 403);
    });

    renderAdminRoute("/admin/principals");
    expect(await screen.findByText(/not authorized/i)).toBeInTheDocument();
  });

  it("create administrative user form submits a valid payload and does not allow end_user", async () => {
    const calls: Array<{ path: string; method: string; body: unknown }> = [];
    mockAdminFetch(calls);
    renderAdminRoute("/admin/principals");

    fireEvent.click(await screen.findByRole("button", { name: "Create administrative user" }));
    const form = screen.getByRole("form", { name: "Create administrative principal" });
    expect(within(form).queryByRole("option", { name: /end_user/i })).not.toBeInTheDocument();

    fireEvent.change(within(form).getByLabelText("Username"), { target: { value: "new-admin" } });
    fireEvent.change(within(form).getByLabelText("Display name"), { target: { value: "New Admin" } });
    fireEvent.change(within(form).getByLabelText("Email"), { target: { value: "new@example.test" } });
    fireEvent.click(within(form).getByRole("button", { name: "Create administrative user" }));

    await waitFor(() =>
      expect(calls).toContainEqual({
        path: "/admin/principals",
        method: "POST",
        body: {
          username: "new-admin",
          principal_type: "administrative_user",
          display_name: "New Admin",
          email: "new@example.test",
          is_active: true
        }
      })
    );
  });

  it("principal detail shows metadata and active status", async () => {
    mockAdminFetch();
    renderAdminRoute("/admin/principals/principal-operator");

    expect(await screen.findByRole("heading", { name: "ops-admin" })).toBeInTheDocument();
    expect(screen.getByText("Ops Admin")).toBeInTheDocument();
    expect(screen.getAllByText("active").length).toBeGreaterThan(0);
  });

  it("roles page renders permissions read-only", async () => {
    mockAdminFetch();
    renderAdminRoute("/admin/roles");

    expect(await screen.findByText("Scope reader")).toBeInTheDocument();
    expect(screen.getByText("principal.read")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /create/i })).not.toBeInTheDocument();
  });

  it("scopes page renders scope values", async () => {
    mockAdminFetch();
    renderAdminRoute("/admin/scopes");

    expect(await screen.findByText("/srv/sftp")).toBeInTheDocument();
    expect(screen.getByText("Default managed root")).toBeInTheDocument();
  });

  it("assignments page renders assignment rows", async () => {
    mockAdminFetch();
    renderAdminRoute("/admin/assignments");

    expect((await screen.findAllByText("ops-admin")).length).toBeGreaterThan(0);
    expect(screen.getAllByText("Scope reader").length).toBeGreaterThan(0);
    expect(screen.getByText("revoked")).toBeInTheDocument();
  });

  it("assignment form submits principal_id, role_id, and scope_id", async () => {
    const calls: Array<{ path: string; method: string; body: unknown }> = [];
    mockAdminFetch(calls);
    renderAdminRoute("/admin/assignments");

    fireEvent.click(await screen.findByRole("button", { name: "Create assignment" }));
    const form = await screen.findByRole("form", { name: "Create administrative role assignment" });
    expect(within(form).queryByRole("option", { name: /managed-user/i })).not.toBeInTheDocument();

    fireEvent.change(within(form).getByLabelText("Principal"), { target: { value: "principal-operator" } });
    fireEvent.change(within(form).getByLabelText("System role"), { target: { value: "role-reader" } });
    fireEvent.change(within(form).getByLabelText("Scope"), { target: { value: "scope-root" } });
    fireEvent.click(within(form).getByRole("button", { name: "Assign role" }));

    await waitFor(() =>
      expect(calls).toContainEqual({
        path: "/admin/assignments",
        method: "POST",
        body: {
          principal_id: "principal-operator",
          role_id: "role-reader",
          scope_id: "scope-root"
        }
      })
    );
  });

  it("revoke action calls revoke endpoint after confirmation", async () => {
    const calls: Array<{ path: string; method: string; body: unknown }> = [];
    mockAdminFetch(calls);
    vi.spyOn(window, "confirm").mockReturnValue(true);
    renderAdminRoute("/admin/assignments");

    fireEvent.click(await screen.findByRole("button", { name: "Revoke" }));

    await waitFor(() =>
      expect(calls).toContainEqual({
        path: "/admin/assignments/assignment-active/revoke",
        method: "PATCH",
        body: undefined
      })
    );
  });

  it("unauthorized API response renders a user-friendly message", async () => {
    vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
      const request = parseRequest(input, init);
      if (request.path === "/health") {
        return jsonResponse({ status: "ok" });
      }
      return jsonResponse({ detail: "permission denied" }, 403);
    });

    renderAdminRoute("/admin/roles");

    expect(await screen.findByText(/not authorized/i)).toBeInTheDocument();
  });
});

function renderAdminRoute(path: string): void {
  render(
    <QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}>
      <PrincipalProvider>
        <RouterProvider router={createMemoryRouter(appRoutes, { initialEntries: [path] })} />
      </PrincipalProvider>
    </QueryClientProvider>
  );
}

function mockAdminFetch(calls: Array<{ path: string; method: string; body: unknown }> = []): void {
  vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
    const request = parseRequest(input, init);
    calls.push({ path: request.path, method: request.method, body: request.body });

    if (request.path === "/health") {
      return jsonResponse({ status: "ok" });
    }
    if (request.path === "/admin/principals" && request.method === "GET") {
      return jsonResponse([principalRoot, principalOperator, inactivePrincipal, endUserPrincipal]);
    }
    if (request.path === "/admin/principals" && request.method === "POST") {
      return jsonResponse({ ...principalOperator, id: "principal-new", username: request.body?.username ?? "new-admin" }, 201);
    }
    if (request.path === "/admin/principals/principal-operator") {
      return jsonResponse(principalOperator);
    }
    if (request.path === "/admin/roles") {
      return jsonResponse([roleReader]);
    }
    if (request.path === "/admin/scopes") {
      return jsonResponse([scopeRoot]);
    }
    if (request.path === "/admin/assignments" && request.method === "GET") {
      return jsonResponse([assignmentActive, assignmentRevoked]);
    }
    if (request.path === "/admin/assignments" && request.method === "POST") {
      return jsonResponse(assignmentActive, 201);
    }
    if (request.path === "/admin/assignments/assignment-active/revoke") {
      return jsonResponse({ ...assignmentActive, is_active: false, revoked_at: "2026-01-08T00:00:00Z" });
    }
    return jsonResponse({ detail: "not found" }, 404);
  });
}

function parseRequest(input: RequestInfo | URL, init?: RequestInit): { path: string; method: string; body: any } {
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
