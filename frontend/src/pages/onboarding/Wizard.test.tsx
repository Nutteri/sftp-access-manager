import { fireEvent, render, screen } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { Wizard } from "./Wizard";
import { issues, expiry, localTime, type Draft, type Options } from "./request";

const request = vi.fn();
vi.mock("../../principal/PrincipalContext", () => ({usePrincipal:() => ({apiClient:{request}})}));
const options: Options = {
  defaults:{parent:"/data",owner:null,group:null,mode:"0700",enrollment_policy:"automatic"},
  version:0, root:"/sftp/a", people:[{id:"p",username:"existing"}],targets:[{id:"t",username:"shared"}],
  folders:[{id:"f",path:"/data/invoices"}],roles:[{id:"r",name:"invoices_rw"}]
};
const draft: Draft = {id:"d",version:1,status:"draft",intent:{justification:"Invoice exchange",new_person:"alice",access:[]}};
const click = async (name:string): Promise<void> => {
  fireEvent.click(await screen.findByRole("button",{name}));
};
const fill = (name:string,value:string): void => {
  fireEvent.change(screen.getByLabelText(name),{target:{value}});
};
beforeEach(() => request.mockReset());

it("saves a dedicated account request, previews a matching role and invalidates review on edit",async () => {
  request.mockResolvedValueOnce(draft).mockResolvedValueOnce({...draft,version:2}).mockResolvedValueOnce({
    person:"alice",create_person:true,target:"alice_sftp",create_target:true,enrollment_policy:"automatic",
    warnings:[],blockers:[],defaults_version:0,
    access:[{path:"/data/invoices",permission:"write",operation:"assign_role",role:"invoices_rw"}]
  });
  render(<Wizard initial={null} options={options} close={vi.fn()}/>);
  expect(screen.getByLabelText("Credential enrollment")).toHaveValue("automatic");
  fill("Portal username","alice");
  await click("Continue");
  expect(await screen.findByLabelText("SFTP account")).toHaveValue("new");
  await click("Continue");
  await screen.findByLabelText("Folder");
  fill("Folder","f");
  fill("Permission","write");
  fill("Reason for access *","Invoice exchange");
  await click("Review access");
  expect(await screen.findByText(/Reuse role invoices_rw/)).toBeInTheDocument();
  expect(request.mock.calls[1][1].body).toMatchObject({version:1,intent:{access:[{permission:"write",folder_id:"f"}]}});
  expect(request).toHaveBeenLastCalledWith("/access-requests/d/preview",{method:"POST",body:{version:2}});
  await click("Back");
  expect(screen.queryByText(/Reuse role/)).toBeNull();
  expect(screen.getByLabelText("Permission")).toHaveValue("write");
});
it("keeps a stale edit on screen without overwriting the newer version",async () => {
  request.mockRejectedValueOnce(new Error("Draft closed or changed"));
  const close=vi.fn();
  render(<Wizard initial={draft} options={options} close={close}/>);
  fill("Key provisioning policy","choice");
  fill("Credential enrollment","manual");
  await click("Save and exit");
  expect(await screen.findByRole("alert")).toHaveTextContent("Draft closed or changed");
  expect(screen.getByLabelText("Credential enrollment")).toHaveValue("manual");
  expect(screen.getByLabelText("Key provisioning policy")).toHaveValue("choice");
  expect(close).not.toHaveBeenCalled();
});
it("retains existing enrollment and shows inherited access before adding folders",async () => {
  render(<Wizard initial={{...draft,intent:{person_id:"p",target_id:"t",access:[]}}} options={options} close={vi.fn()}/>);
  expect(screen.queryByLabelText("Credential enrollment")).toBeNull();
  expect(screen.queryByLabelText("Key provisioning policy")).toBeNull();
  await click("Continue");
  expect(await screen.findByText(/Only unassigned/)).toBeInTheDocument();
  expect(request).not.toHaveBeenCalled();
});
it("rejects removed dependencies without silently creating replacements",async () => {
  render(<Wizard initial={{...draft,intent:{person_id:"gone",access:[]}}} options={options} close={vi.fn()}/>);
  await click("Continue");
  expect(await screen.findByRole("alert")).toHaveTextContent("available end user");
  expect(request).not.toHaveBeenCalled();
});
it("checks duplicate paths and expiry boundaries in local time",() => {
  const grant = {folder_id:"f",permission:"read" as const};
  const date = "2099-04-04T15:00";
  expect(localTime(expiry(date))).toBe(date);
  expect(issues({access:[grant,{new_path:"/data/invoices",permission:"write"}]},options)).toMatch(/only once/);
  const access = [{...grant,expires_at:expiry(date)}];
  expect(issues({access,target_id:"t"},options)).toMatch(/dedicated/);
  expect(issues({access,entitlement_expires_at:expiry("2099-04-04T14:00")},options)).toMatch(/within/);
  expect(issues({access,entitlement_expires_at:expiry(date)},options)).toBeUndefined();
});

it("confirms the temporary password and submits only the reviewed version and digest", async () => {
  const ready = {...draft, intent:{justification:"Invoice exchange",new_person:"alice",access:[{new_path:"/data/invoices",permission:"write" as const}]}};
  request.mockResolvedValueOnce({digest:"reviewed",person:"alice",create_person:true,target:"alice_sftp",
    create_target:true,enrollment_policy:"automatic",warnings:[],blockers:[],defaults_version:0,access:[]})
    .mockResolvedValueOnce({...ready,status:"submitted",provisioning_job_id:"job-a"});
  render(<MemoryRouter><Wizard initial={ready} options={options} close={vi.fn()}/></MemoryRouter>);
  await click("Continue");
  await screen.findByLabelText("SFTP account");
  await click("Continue");
  await click("Review access");
  await screen.findByLabelText("Temporary portal password");
  fill("Temporary portal password","synthetic password");
  fill("Confirm temporary password","different password");
  fireEvent.click(screen.getByRole("checkbox"));
  await click("Submit request");
  expect(await screen.findByRole("alert")).toHaveTextContent("do not match");
  expect(request).toHaveBeenCalledTimes(1);
  fill("Confirm temporary password","synthetic password");
  await click("Submit request");
  expect(await screen.findByRole("link",{name:"View provisioning job"})).toHaveAttribute("href","/jobs/job-a");
  expect(request).toHaveBeenLastCalledWith("/access-requests/d/submit",{
    method:"POST",body:{version:1,digest:"reviewed",password:"synthetic password"}
  });
  expect(screen.queryByLabelText("Temporary portal password")).toBeNull();
});
