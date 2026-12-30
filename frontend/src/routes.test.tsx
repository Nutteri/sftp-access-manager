import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen } from "@testing-library/react";
import { createMemoryRouter, RouterProvider } from "react-router-dom";

import { PrincipalProvider } from "./test/PrincipalProvider";
import { appRoutes } from "./test/legacyRoutes";

describe("routes", () => {
  it("renders admin routes", async () => {
    localStorage.setItem("sftpAccessManager.devPrincipal", "root-admin");
    localStorage.setItem("sftpAccessManager.devPrincipalMode", "superuser");
    vi.spyOn(globalThis, "fetch").mockImplementation(async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url.endsWith("/health")) {
        return jsonResponse({ status: "ok" });
      }
      if (url.endsWith("/admin/principals")) {
        return jsonResponse([
          {
            id: "principal-1",
            username: "root-admin",
            principal_type: "superuser",
            display_name: "Root Admin",
            email: null,
            is_active: true,
            created_at: "2026-01-01T00:00:00Z",
            updated_at: "2026-01-01T00:00:00Z",
            disabled_at: null
          }
        ]);
      }
      if (url.endsWith("/admin/roles")) {
        return jsonResponse([
          {
            id: "role-1",
            name: "Admin reader",
            description: "Read-only admin metadata",
            is_system_role: true,
            is_active: true,
            permissions: ["administrative_role.read"]
          }
        ]);
      }
      return jsonResponse({ detail: "not found" }, 404);
    });

    render(
      <QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}>
        <PrincipalProvider>
          <RouterProvider router={createMemoryRouter(appRoutes, { initialEntries: ["/admin/roles"] })} />
        </PrincipalProvider>
      </QueryClientProvider>
    );

    expect(await screen.findByRole("heading", { name: "Administrative Roles" })).toBeInTheDocument();
    expect(await screen.findByText("Admin reader")).toBeInTheDocument();
  });
});

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      "Content-Type": "application/json"
    }
  });
}
