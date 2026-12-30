import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { fireEvent, render, screen } from "@testing-library/react";
import type { Job, JobAction } from "../../api/types";
import { RequestApproval, untouched } from "./RequestApproval";

const request = vi.fn();
vi.mock("../../principal/PrincipalContext", () => ({usePrincipal:() => ({apiClient:{request}})}));
const job: Job = {id:"job", kind:"reconcile", logs:[], error:null, created_at:"", updated_at:"", status:"pending", dry_run:false, result:{},
  payload:{workflow:"access_request",approval_digest:"digest"}};
const actions = ["a","b"].map(id => ({
  id, approval_required:true, approved:false, execution_attempts:0, apply_status:"pending"
})) as JobAction[];
const review = {requester:"admin", digest:"digest", request_id:"id", actions:[
  {id:"a",description:"Create the target"}, {id:"b",description:"Create the group"}],
  review:{root:"/srv/a", access:[], target:"alice_sftp", person:"alice", create_target:true,
    create_person:true, enrollment_policy:"automatic", warnings:[], blockers:[]}};
function show(): void {
  render(<QueryClientProvider client={new QueryClient()}>
    <RequestApproval job={job} actions={actions}/>
  </QueryClientProvider>);
}
beforeEach(() => request.mockReset());
it.each(["approve","reject"])("records a bounded %s decision and requires a reason",async choice => {
  request.mockResolvedValueOnce(review).mockResolvedValueOnce({decision:choice, actor:"reviewer", reason:"Verified",
    at:"2026-01-01T10:00:00Z",action_count:2});
  show();
  await screen.findByText("Review access request");
  expect(screen.queryByText(/Draft saved/)).toBeNull();
  fireEvent.change(screen.getByLabelText("Request decision"), {target:{value:choice}});
  const confirm = screen.getByRole("button");
  expect(confirm).toBeDisabled();
  fireEvent.change(screen.getByLabelText("Decision reason"),{target:{value:"  Verified  "}});
  fireEvent.click(confirm);
  await screen.findByText(/reviewer/);
  expect(request).toHaveBeenLastCalledWith("/jobs/job/request-approval",{
    method:"POST",body:{digest:"digest",reason:"Verified",action_count:2,decision:choice}
  });
  expect(screen.queryByRole("button")).toBeNull();
});
it("requires a fresh review after a conflict", async () => {
  request.mockResolvedValueOnce(review).mockRejectedValueOnce(new Error("Changed request"));
  show();
  fireEvent.change(await screen.findByLabelText("Request decision"),{target:{value:"approve"}});
  fireEvent.change(screen.getByLabelText("Decision reason"),{target:{value:"Checked"}});
  fireEvent.click(screen.getByRole("button"));
  expect(await screen.findByRole("alert")).toHaveTextContent("Changed request");
  expect(screen.getByRole("button",{name:"Approve request"})).toBeDisabled();
  request.mockResolvedValueOnce(review);
  fireEvent.click(screen.getByRole("button",{name:"Reload review"}));
  expect(await screen.findByDisplayValue("Choose a decision")).toBeInTheDocument();
  expect(screen.getByLabelText("Decision reason")).toHaveValue("");
  expect(request.mock.calls.filter(([,opts])=>opts?.method==="POST")).toHaveLength(1);
});
it("does not group unrelated, completed, empty or partially reviewed plans",() => {
  expect(untouched(job,actions)).toBe(true);
  expect(untouched({...job,payload:{}},actions)).toBe(false);
  expect(untouched({...job,status:"succeeded"},actions)).toBe(false);
  expect(untouched(job,[])).toBe(false);
  expect(untouched(job,[actions[0],{...actions[1],approved:true}])).toBe(false);
});
