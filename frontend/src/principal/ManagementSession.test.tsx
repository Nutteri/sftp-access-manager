import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { ManagementSession } from "./ManagementSession";
import { usePrincipal } from "./PrincipalContext";

const profile = {
  id: "owner", username: "bootstrap", principal_type: "superuser", csrf_token: "csrf",
  must_change: false, roots: [{ id: "a", path: "/sftp/a" }, { id: "b", path: "/sftp/b" }]
};

function Operations() {
  const { apiClient } = usePrincipal();
  return <button onClick={() => apiClient.request("/roles")}>List roles</button>;
}

function mount() {
  render(<QueryClientProvider client={new QueryClient()}>
    <ManagementSession><Operations /></ManagementSession>
  </QueryClientProvider>);
}

afterEach(() => vi.restoreAllMocks());

it("blocks mismatches and sends only the current and new passwords", async () => {
  const fetcher = vi.spyOn(globalThis, "fetch")
    .mockResolvedValueOnce(Response.json({...profile, must_change: true}))
    .mockResolvedValueOnce(new Response(null, {status: 204}));
  mount();
  fireEvent.change(await screen.findByLabelText("Current password"), {target: {value: "temporary password"}});
  fireEvent.change(screen.getByLabelText(/^New password/), {target: {value: "replacement password"}});
  const confirm = screen.getByLabelText("Confirm new password");
  expect(confirm).toBeRequired();
  fireEvent.change(confirm, {target: {value: "replacement password "}});
  fireEvent.click(screen.getByText("Save password"));
  expect(screen.getByText(/New passwords do not match/)).toBeInTheDocument();
  expect(fetcher).toHaveBeenCalledTimes(1);
  fireEvent.change(confirm, {target: {value: "replacement password"}});
  fireEvent.click(screen.getByText("Save password"));
  await screen.findByText("Password updated. Sign in again.");
  expect(JSON.parse(String(fetcher.mock.calls[1][1]?.body))).toEqual({
    current_password: "temporary password", password: "replacement password"
  });
});

it("signs in and delegates only checked root IDs without rendering operations", async () => {
  const fetcher = vi.spyOn(globalThis, "fetch").mockImplementation(async (url) => {
    if (url === "/auth/session") return Response.json({}, {status: 401});
    if (url === "/auth/login") return Response.json(profile);
    return Response.json([]);
  });
  mount();
  fireEvent.change(await screen.findByLabelText("Username"), {target: {value: "bootstrap"}});
  fireEvent.change(screen.getByLabelText("Password"), {target: {value: "password"}});
  fireEvent.click(screen.getByText("Sign in"));
  fireEvent.click(await screen.findByLabelText("/sftp/b"));
  fireEvent.change(screen.getByLabelText("Username"), {target: {value: "admin"}});
  fireEvent.change(screen.getByLabelText("Temporary password"), {target: {value: "long temporary password"}});
  fireEvent.click(screen.getByText("Create administrator"));
  await screen.findByText("Administrator saved.");
  const post = fetcher.mock.calls.find(([url, opts]) => url === "/identity/administrators" && opts?.method === "POST")?.[1];
  expect(JSON.parse(String(post?.body)).assignments).toEqual([{root_id:"b",role:"read_only_auditor",team_ids:[]}]);
  expect(JSON.parse(String(post?.body)).root_ids).toEqual(["b"]);
  expect(new Headers(post?.headers).get("X-CSRF-Token")).toBe("csrf");
  expect(screen.queryByText("List roles")).toBeNull();
});

it("uses the selected root on operational requests", async () => {
  const fetcher = vi.spyOn(globalThis, "fetch").mockImplementation(async () =>
    Response.json({...profile, principal_type:"administrative_user"}));
  mount();
  fireEvent.change(await screen.findByLabelText("SFTP root"), {target:{value:"b"}});
  fireEvent.click(screen.getByText("List roles"));
  await waitFor(() => expect(fetcher).toHaveBeenCalledTimes(2));
  expect(new Headers(fetcher.mock.calls[1][1]?.headers).get("X-SFTP-Root")).toBe("b");
});


it("edits a delegated role and team with the reviewed version", async () => {
  const account = {id:"limited", username:"limited", is_active:true, roots:profile.roots,
    version:"v1", assignments:[{root_id:"a", role:"read_only_auditor", team_ids:[]}]};
  const fetcher = vi.spyOn(globalThis,"fetch").mockImplementation(async url => {
    if (url === "/auth/session") return Response.json({...profile, teams:{a:{ops:"Operations"}}});
    return Response.json([account]);
  });
  mount();
  fireEvent.change(await screen.findByLabelText("Role for /sftp/a *"), {target:{value:"access_manager"}});
  fireEvent.click(screen.getByLabelText("Operations"));
  fireEvent.click(screen.getByText("Save roles and teams"));
  await screen.findByText("Administrator saved.");
  const put = fetcher.mock.calls.find(([, opts]) => opts?.method === "PUT")?.[1];
  expect(JSON.parse(String(put?.body))).toEqual({version:"v1",root_ids:["a"],
    assignments:[{root_id:"a", role:"access_manager", team_ids:["ops"]}]});
});
