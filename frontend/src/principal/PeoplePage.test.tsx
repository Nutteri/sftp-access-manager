import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { MemoryRouter, Routes, Route } from "react-router-dom";
import { ManagementSession } from "./ManagementSession";
import { CreateEndUser } from "./EndUserForms";
import { PeoplePage } from "./PeoplePage";

afterEach(() => vi.restoreAllMocks());

function mount(url="/people") {
  render(<QueryClientProvider client={new QueryClient({defaultOptions:{queries:{retry:false}}})}>
    <MemoryRouter initialEntries={[url]}><ManagementSession><Routes><Route path="/create-end-user" element={<CreateEndUser/>}/><Route path="/people/:personId?" element={<PeoplePage />}/></Routes></ManagementSession></MemoryRouter>
  </QueryClientProvider>);
}

const profile = {
  id:"actor", username:"admin", principal_type:"administrative_user", must_change:false,
  assignments:[{root_id:"a",role:"platform_admin"}], csrf_token:"token", roots:[{id:"a", path:"/srv/a"}]
};

it("requires disable and exact confirmation before deleting an administrator", async () => {
  let active = true;
  let deleted = false;
  const fetcher = vi.spyOn(globalThis,"fetch").mockImplementation(async (url, opts) => {
    if (url === "/auth/session") return Response.json({...profile, principal_type:"superuser"});
    if (opts?.method === "POST") {
      active = false;
      deleted = String(url).endsWith("/delete");
      return Response.json({removal_jobs:[]});
    }
    return Response.json(deleted ? [] : [{...profile, is_active:active}]);
  });
  mount();
  fireEvent.click(await screen.findByText("Disable administrator"));
  expect(screen.queryByText("Delete administrator")).toBeNull();
  expect(screen.getByText("Confirm disable")).toBeDisabled();
  fireEvent.change(screen.getByLabelText("Type admin to confirm"), {target:{value:"admin"}});
  fireEvent.click(screen.getByText("Confirm disable"));
  fireEvent.click(await screen.findByText("Delete administrator"));
  expect(screen.getByText("Confirm delete")).toBeDisabled();
  fireEvent.change(screen.getByLabelText("Type admin to confirm"), {target:{value:"admin"}});
  fireEvent.click(screen.getByText("Confirm delete"));
  await waitFor(() => expect(deleted).toBe(true));
  expect(fetcher.mock.calls.filter(([,opts]) => opts?.method === "POST").map(([url]) => url)).toEqual([
    "/identity/administrators/actor/lifecycle/disable", "/identity/administrators/actor/lifecycle/delete"
  ]);
});

it("assigns an enabled target by ID in the selected root", async () => {
  const fetcher = vi.spyOn(globalThis,"fetch").mockImplementation(async url => {
    if (url === "/auth/session") return Response.json(profile);
    if (url === "/users") return Response.json([
      {id:"t1", username:"shared", enabled:true}, {id:"t2", username:"blocked", enabled:false}
    ]);
    return Response.json([{id:"p", username:"person", is_active:true, entitlements:[]}]);
  });
  mount();
  expect(await screen.findByRole("link",{name:"person"})).toHaveAttribute("href","/people/p");
  expect(screen.queryByText("Plan SFTP access")).toBeNull();
  expect(screen.queryByText("Create end user")).toBeNull();
  fireEvent.click(screen.getByText("person"));
  fireEvent.click(await screen.findByText("Assign target account"));
  const select = await screen.findByLabelText("Target account");
  expect(screen.queryByText("blocked")).toBeNull();
  fireEvent.change(select, {target:{value:"t1"}});
  fireEvent.click(screen.getByText("Assign target"));
  await screen.findByText("Changes saved.");
  const post = fetcher.mock.calls.find(([,opts]) => opts?.method === "POST");
  expect(post?.[0]).toBe("/identity/end-users/p/entitlements");
  expect(JSON.parse(String(post?.[1]?.body))).toEqual({target_id:"t1"});
  expect(new Headers(post?.[1]?.headers).get("X-SFTP-Root")).toBe("a");
});


it("confirms the temporary password locally and opens created user details", async () => {
  const person = {id:"p",username:"alice",enrollment_policy:"automatic",policy_revision:1,is_active:true,entitlements:[]};
  const post = vi.fn();
  vi.spyOn(globalThis,"fetch").mockImplementation(async (url,opts)=>{
    if(url==="/auth/session") return Response.json(profile);
    if(opts?.method==="POST"){post(JSON.parse(String(opts.body)));return Response.json(person);}
    return Response.json(url==="/users"?[]:[person]);
  });
  mount("/create-end-user");
  fireEvent.change(await screen.findByLabelText("Username"),{target:{value:"alice"}});
  const password="example-long-password";
  fireEvent.change(screen.getByLabelText("Temporary password"),{target:{value:password}});
  const confirm=screen.getByLabelText("Confirm temporary password");
  fireEvent.change(confirm,{target:{value:password+"x"}});
  const create=screen.getByRole("button",{name:"Create end user"});
  fireEvent.click(create);
  expect(post).not.toHaveBeenCalled();
  expect(screen.getByRole("alert")).toHaveTextContent("Passwords do not match");
  fireEvent.change(confirm,{target:{value:password}});
  fireEvent.click(create);
  await screen.findByRole("heading",{name:"alice"});
  expect(post).toHaveBeenCalledWith({username:"alice",password,enrollment_policy:"automatic",provisioning_policy:"generate"});
});

it("submits a versioned policy change with a reason and links to returned jobs", async () => {
  let manual=false;
  const post=vi.fn();
  vi.spyOn(globalThis,"fetch").mockImplementation(async (url,opts)=>{
    if(url==="/auth/session") return Response.json(profile);
    if(opts?.method==="POST"){
      post(url,JSON.parse(String(opts.body)));manual=true;
      return Response.json({pending_jobs:["job1"]});
    }
    return Response.json(url==="/users"?[]:[{id:"p",username:"alice",enrollment_policy:manual?"manual":"automatic",
      policy_revision:manual?4:3,is_active:true,entitlements:[]}]);
  });
  mount("/people#person-p");
  fireEvent.click(await screen.findByText("Change policy"));
  fireEvent.change(screen.getByLabelText("Credential enrollment policy"),{target:{value:"manual"}});
  fireEvent.change(screen.getByLabelText("Reason for change"),{target:{value:"Require review"}});
  fireEvent.click(screen.getByText("Save changes"));
  expect(await screen.findByText("Review job job1")).toHaveAttribute("href","/jobs/job1");
  expect(post).toHaveBeenCalledWith("/identity/end-users/p/enrollment-policy",
    {enrollment_policy:"manual",provisioning_policy:"generate",policy_revision:3,reason:"Require review"});
  await screen.findByText("Manual approval");
});
