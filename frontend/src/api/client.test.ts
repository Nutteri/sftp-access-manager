import { createApiClient } from "./client";
import { createAdminPrincipal } from "./admin";

describe("api client", () => {
  it("adds the selected root", async () => {
    const fetchImpl = vi.fn(async (_input: RequestInfo | URL, _init?: RequestInit) => jsonResponse({ status: "ok" }));
    const client = createApiClient({
      baseUrl: "http://api.example.test/",
      rootId: "a",
      fetchImpl: fetchImpl as unknown as typeof fetch
    });

    await client.request<{ status: string }>("/health");

    expect(fetchImpl).toHaveBeenCalledWith(
      "http://api.example.test/health",
      expect.objectContaining({
        headers: expect.any(Headers)
      })
    );
    const init = fetchImpl.mock.calls[0][1] as RequestInit;
    expect(new Headers(init.headers).get("X-SFTP-Root")).toBe("a");
  });

  it("handles backend JSON errors consistently", async () => {
    const fetchImpl = vi.fn(async (_input: RequestInfo | URL, _init?: RequestInit) =>
      jsonResponse({ detail: "permission denied" }, 403)
    );
    const client = createApiClient({
      baseUrl: "",
      rootId: "a",
      fetchImpl: fetchImpl as unknown as typeof fetch
    });

    await expect(client.request("/admin/principals")).rejects.toMatchObject({
      name: "ApiError",
      status: 403,
      message: "permission denied",
      detail: "permission denied"
    });
  });

  it("admin API calls use the CSRF header", async () => {
    const fetchImpl = vi.fn(async (_input: RequestInfo | URL, _init?: RequestInit) =>
      jsonResponse({
        id: "principal-2",
        username: "new-admin",
        principal_type: "administrative_user",
        display_name: null,
        email: null,
        is_active: true,
        created_at: "2026-01-01T00:00:00Z",
        updated_at: "2026-01-01T00:00:00Z",
        disabled_at: null
      })
    );
    const client = createApiClient({
      baseUrl: "http://api.example.test",
      csrfToken: "token",
      fetchImpl: fetchImpl as unknown as typeof fetch
    });

    await createAdminPrincipal(client, {
      username: "new-admin",
      principal_type: "administrative_user",
      display_name: null,
      email: null,
      is_active: true
    });

    const init = fetchImpl.mock.calls[0][1] as RequestInit;
    expect(fetchImpl.mock.calls[0][0]).toBe("http://api.example.test/admin/principals");
    expect(init.method).toBe("POST");
    expect(new Headers(init.headers).get("X-CSRF-Token")).toBe("token");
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

it("blocks writes before dispatch for an audit-only management client",async()=>{
  const fetchImpl=vi.fn(async()=>jsonResponse({status:"ok"}));
  const client=createApiClient({baseUrl:"/backend",readOnly:true,fetchImpl});
  for(const method of ["post","PUT","PATCH","DELETE"]){
    await expect(client.request("/jobs",{method})).rejects.toMatchObject({status:403});
  }
  expect(fetchImpl).not.toHaveBeenCalled();
  await client.request("/jobs");
  expect(fetchImpl).toHaveBeenCalledTimes(1);
});
