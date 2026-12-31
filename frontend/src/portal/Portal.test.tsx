import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { ManagementSession } from "../principal/ManagementSession";

const profile = {username:"person", principal_type:"end_user", csrf_token:"token", must_change:false, roots:[]};
const initial = {id:"assignment", username:"shared", status:"none", key_id:null,access:"active",folders:[{path:"/reports",permission:"read",changes_at:null}]};
const data = {username:"person", host:"sftp.example.test", port:2222, host_fingerprints:["SHA256:server"], key_days:90, activity:[]};

function mount() {
  render(<QueryClientProvider client={new QueryClient()}>
    <ManagementSession portal><span>Management console</span></ManagementSession>
  </QueryClientProvider>);
}

afterEach(() => {
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
});

it("uses portal login and never requests operational resources", async () => {
  const mock = vi.spyOn(globalThis,"fetch").mockImplementation(async url => {
    if (url === "/auth/session") return Response.json({}, {status:401});
    if (url === "/auth/login") return Response.json(profile);
    return Response.json({...data, targets:[initial]});
  });
  mount();
  fireEvent.change(await screen.findByLabelText("Username"), {target:{value:"person"}});
  fireEvent.change(screen.getByLabelText("Password"), {target:{value:"login"}});
  fireEvent.click(screen.getByText("Sign in"));
  await screen.findByText("My SFTP accounts");
  await screen.findByText(data.host);
  expect(screen.getByText("/reports")).toBeVisible();
  expect(screen.getByText("Read only")).toBeVisible();
  expect(screen.queryByText("Management console")).toBeNull();
  expect(JSON.parse(String(mock.mock.calls[1][1]?.body)).plane).toBe("portal");
  expect(mock.mock.calls.map(([url]) => url)).toEqual(["/auth/session","/auth/login","/api/portal/me"]);
  fireEvent.click(screen.getByText("Request key"));
  expect(screen.queryByLabelText(/passphrase/i)).toBeNull();
  fireEvent.change(screen.getByLabelText("Confirm your portal password"), {target:{value:"login"}});
  fireEvent.click(screen.getByText("Request key"));
  await screen.findByText(/Key requested/);
  const post = mock.mock.calls.find(([url]) => url === "/api/portal/targets/assignment/keys");
  expect(JSON.parse(String(post?.[1]?.body))).toEqual({password:"login",previous:null});
  expect(new Headers(post?.[1]?.headers).get("X-CSRF-Token")).toBe("token");
  expect(localStorage.length).toBe(0);
});

it("saves the binary response once and refreshes the account without showing key material", async () => {
  let downloaded = false;
  const click = vi.spyOn(HTMLAnchorElement.prototype,"click").mockImplementation(() => {});
  vi.stubGlobal("URL", class extends URL {
    static createObjectURL() { return "blob:test"; }
    static revokeObjectURL() {}
  });
  vi.spyOn(globalThis,"fetch").mockImplementation(async url => {
    if (url === "/auth/session") return Response.json(profile);
    if (url === "/api/portal/targets/assignment/keys/key/download") {
      downloaded = true;
      return new Response("mock file data", {headers:{"content-type":"application/octet-stream"}});
    }
    return Response.json({...data, targets:[{...initial, key_id:"key",key_expires_at:"2035-01-02T00:00:00Z",status:downloaded ? "downloaded" : "ready"}]});
  });
  mount();
  fireEvent.click(await screen.findByText("Download once"));
  fireEvent.change(screen.getByLabelText("Confirm your portal password"), {target:{value:"login"}});
  fireEvent.click(screen.getByText("Save key file"));
  await waitFor(() => expect(click).toHaveBeenCalledOnce());
  await screen.findByText("Key Downloaded");
  expect(screen.getByText(/Key expires/)).not.toBeVisible();
  expect(screen.getByText(/OpenSSH and scheduled/)).not.toBeVisible();
  for (const label of [/One-time download used/, /Download started/, /Rotate key/, /Revoke key/, /Assigned folders/]) {
    expect(screen.getByText(label)).toBeVisible();
  }
  fireEvent.click(screen.getByText("Connect with SFTP"));
  expect(screen.getByText(/OpenSSH and scheduled/)).toBeVisible();
  expect(screen.getByText(/Key expires/)).not.toBeVisible();
  fireEvent.click(screen.getByText("Key details"));
  expect(screen.getByText(/Key expires/)).toBeVisible();
  await screen.findByText(data.host_fingerprints[0]);
  expect(screen.queryByText("Download once")).toBeNull();
  expect(screen.queryByText(/mock file data/)).toBeNull();
  expect(screen.getByText(/sftp -i/)).toHaveTextContent("shared@sftp.example.test");
});


it("distinguishes manual review from installation and warns of failed removal", async () => {
  let awaiting = true;
  vi.spyOn(globalThis,"fetch").mockImplementation(async url => {
    if (url === "/auth/session") return Response.json(profile);
    return Response.json({...data,targets:[{...initial,status:"pending",key_id:"key",
      enrollment_policy:"manual",awaiting_approval:awaiting,removal_status:"failed"}]});
  });
  mount();
  await screen.findByText(/Waiting for administrator approval/);
  expect(screen.getByRole("alert")).toHaveTextContent("Key removal failed");
  expect(screen.queryByText("Download once")).toBeNull();
  awaiting = false;
  fireEvent.click(screen.getByText("Refresh"));
  await screen.findByText(/Installing your public key/);
});


it("uses the issuing session confirmation without resending the portal password", async () => {
  let issued = false;
  const mock = vi.spyOn(globalThis,"fetch").mockImplementation(async url => {
    if (url === "/auth/session") return Response.json(profile);
    if (url === "/api/portal/targets/assignment/keys") {
      issued = true;
      return Response.json({key_id:"key", confirmation:"temporary"});
    }
    if (String(url).endsWith("/download")) return Response.json({detail:"Confirm again"},{status:409});
    return Response.json({...data, targets:[issued ? {...initial,status:"ready",key_id:"key"} : initial]});
  });
  mount();
  fireEvent.click(await screen.findByText("Request key"));
  fireEvent.change(screen.getByLabelText("Confirm your portal password"), {target:{value:"login"}});
  fireEvent.click(screen.getByText("Request key"));
  fireEvent.click(await screen.findByText("Download once"));
  expect(screen.queryByLabelText("Confirm your portal password")).toBeNull();
  fireEvent.click(screen.getByText("Save key file"));
  await screen.findByLabelText("Confirm your portal password");
  const download = mock.mock.calls.find(([url]) => String(url).endsWith("/download"));
  expect(JSON.parse(String(download?.[1]?.body))).toEqual({confirmation:"temporary"});
  expect(localStorage.length).toBe(0);
});

it("validates before enrollment and never offers pickup for an imported key", async () => {
  let imported = false;
  const mock = vi.spyOn(globalThis,"fetch").mockImplementation(async (url,options) => {
    if (url === "/auth/session") return Response.json(profile);
    if (String(url).endsWith("/validate")) return Response.json({algorithm:"Ed25519",fingerprint:"SHA256:preview",challenge:"proof"});
    if (String(url).endsWith("/import")) {
      expect(JSON.parse(String(options?.body))).toEqual({public_key:"ssh-ed25519 fixture",password:"confirm",previous:null,
        challenge:"proof",signature:"-----BEGIN SSH SIGNATURE-----\nAQID\n-----END SSH SIGNATURE-----"});
      imported = true;
      return Response.json({});
    }
    return Response.json({...data,targets:[{...initial,provisioning_policy:"import",
      ...(imported ? {status:"imported",key_id:"key"} : {})}]});
  });
  mount();
  fireEvent.click(await screen.findByText("Import public key"));
  expect(screen.queryByText("Request key")).toBeNull();
  const field = screen.getByLabelText(/SSH public key/);
  fireEvent.change(field,{target:{value:"-----BEGIN OPENSSH PRIVATE KEY-----"}});
  expect(field).toHaveValue("");
  fireEvent.change(field,{target:{value:"ssh-ed25519 fixture"}});
  fireEvent.click(screen.getByText("Validate key"));
  await screen.findByText("SHA256:preview");
  expect(screen.getByText("Confirm and enroll")).toBeDisabled();
  expect(screen.getByText("Download challenge")).toHaveAttribute("download","sftp-challenge.txt");
  fireEvent.change(screen.getByLabelText(/Signed challenge/),{target:{files:[{
    name:"test.sig",size:65,text:async()=>"-----BEGIN SSH SIGNATURE-----\nAQID\n-----END SSH SIGNATURE-----"
  }]}});
  await waitFor(()=>expect(screen.getByText("Confirm and enroll")).toBeEnabled());
  fireEvent.change(screen.getByLabelText(/Confirm your portal password/),{target:{value:"confirm"}});
  fireEvent.click(screen.getByText("Confirm and enroll"));
  await screen.findByText("Key imported");
  expect(screen.queryByText("Download once")).toBeNull();
  expect(mock.mock.calls.every(([,options])=>!String(options?.body).includes("PRIVATE KEY"))).toBe(true);
});

it("offers both methods under user choice and clears a preview when the key changes", async () => {
  vi.spyOn(globalThis,"fetch").mockImplementation(async url => {
    if (url === "/auth/session") return Response.json(profile);
    if (String(url).endsWith("/validate")) return Response.json({algorithm:"Ed25519",fingerprint:"SHA256:preview"});
    return Response.json({...data,targets:[{...initial,provisioning_policy:"choice"}]});
  });
  mount();
  await screen.findByText("Generate and download key");
  fireEvent.click(screen.getByText("Import public key"));
  const field = screen.getByLabelText(/SSH public key/);
  fireEvent.change(field,{target:{value:"ssh-ed25519 first"}});
  fireEvent.click(screen.getByText("Validate key"));
  await screen.findByText("Confirm and enroll");
  fireEvent.change(field,{target:{value:"ssh-ed25519 changed"}});
  expect(screen.queryByText("Confirm and enroll")).toBeNull();
  expect(screen.getByText("Validate key")).toBeVisible();
});
