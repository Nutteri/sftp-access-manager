import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { AccessOverview } from "./AccessOverview";
import { jobState } from "./overview";

const request = vi.fn();
vi.mock("../../principal/PrincipalContext", () => ({usePrincipal:() => ({apiClient:{request}})}));
const progress = {id:"job",status:"pending",applied:0,total:6,waiting:6};
const account = {
  target_id:"user",username:"alice_sftp",access:"provisioning",target_status:"active",other_assignments:1,
  credential:{status:"unavailable"},provisioning:progress,removals:[],
  folders:[{id:"f",path:"/data/invoices",permission:"write",effective:false,
    sources:[{role_id:"r",role:"writers",permission:"write",expires_at:null}]}]
};
const person = {id:"p",username:"alice",active:true,enrollment_policy:"automatic",accounts:[account]};
const data = {root:"/srv/a",total:1,people:[person]};
function show(): void {
  render(<QueryClientProvider client={new QueryClient()}><MemoryRouter><AccessOverview/></MemoryRouter></QueryClientProvider>);
}
beforeEach(() => request.mockReset());

it("distinguishes configured access from active access and links back to resources",async () => {
  request.mockResolvedValue(data);
  show();
  expect(await screen.findByText("alice")).toBeInTheDocument();
  expect(screen.getByText(/Configured folders/)).toBeInTheDocument();
  expect(screen.getByText(/Awaiting approval/)).toBeInTheDocument();
  expect(screen.getByRole("link",{name:"Provisioning job"})).toHaveAttribute("href","/jobs/job");
  expect(screen.getByRole("link",{name:"alice_sftp"})).toHaveAttribute("href","/users/user");
  expect(screen.getByRole("link",{name:"/data/invoices"})).toHaveAttribute("href","/folders/f");
  expect(screen.getByText(/Assignment conflict/)).toBeInTheDocument();
  expect(screen.getByText("Manage end user")).toHaveAttribute("href","/people#person-p");
});
it("flags outstanding removal even after revocation",async () => {
  request.mockResolvedValue({...data,people:[{...person,accounts:[{...account,access:"disabled",
    credential:{status:"revoked"},removals:[{...progress,id:"remove"}]}]}]});
  show();
  expect(await screen.findByText(/may still work/)).toBeInTheDocument();
  expect(screen.getByRole("link",{name:"Key removal job"})).toHaveAttribute("href","/jobs/remove");
});
it("searches on the server and filters end users",async () => {
  request.mockResolvedValueOnce(data).mockResolvedValue({...data,total:0,people:[]});
  show();
  await screen.findByText("alice");
  fireEvent.change(screen.getByRole("searchbox"),{target:{value:"A/B"}});
  fireEvent.click(screen.getByRole("button",{name:"Search"}));
  await screen.findByText("No matching end users.");
  expect(request.mock.calls[1][0]).toContain("search=A%2FB");
  fireEvent.change(screen.getByLabelText("End users"),{target:{value:"unassigned"}});
  await waitFor(() => expect(request.mock.calls[2][0]).toContain("state=unassigned"));
});
it("distinguishes queued, running and failed work",() => {
  expect(jobState({...progress,waiting:0})).toBe("Queued");
  expect(jobState({...progress,waiting:0,applied:2})).toBe("In progress");
  expect(jobState({...progress,status:"failed"})).toBe("Failed");
});

it("links each overlapping access path to its grant and target evidence",async()=>{
  const folder=account.folders[0];
  const sources=["read","write"].map(permission=>({permission,grant_id:"g-"+permission,role_id:permission,role:permission}));
  request.mockResolvedValue({...data,people:[{...person,accounts:[{...account,folders:[{...folder,sources}]}]}]});
  show();
  fireEvent.click(await screen.findByText("2 roles"));
  expect(screen.getByText(/Removing one grant/)).toBeInTheDocument();
  expect(screen.getAllByRole("link",{name:"View grant"}).map(a=>a.getAttribute("href"))).toEqual(["/grants?grant=g-read","/grants?grant=g-write"]);
  expect(screen.getByText("Observed State →")).toHaveAttribute("href","/users/user?section=Health");
});
