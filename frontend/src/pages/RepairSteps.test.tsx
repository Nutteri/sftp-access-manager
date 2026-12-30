import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen, fireEvent, waitFor } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { RepairSteps } from "./RepairSteps";

const request = vi.fn();
vi.mock("../principal/PrincipalContext",()=>({usePrincipal:()=>({apiClient:{request}})}));

const plan = {steps:["Create directory"],digest:"digest",impact:"Preserve files"};
function show(state:string):void {
  request.mockReset().mockResolvedValue(plan);
  render(<QueryClientProvider client={new QueryClient()}><MemoryRouter>
    <RepairSteps id="one" state={state} manage version={4} reload={vi.fn()}
      repair={state==="open"?null:{...plan,status:"pending",job_id:"id",mine:true,requester:"Ada",reviewer:null,reason:"Restore"}}/>
  </MemoryRouter></QueryClientProvider>);
}

it("keeps all five steps visible and submits only the reviewed plan",async()=>{
  show("open");
  expect(screen.getAllByRole("button")).toHaveLength(5);
  fireEvent.click(screen.getByText("1 Review"));
  await screen.findByText("Create directory");
  expect(screen.getByText("✓ Review")).toBeDisabled();
  expect(screen.getByText("2 Submit")).toBeDisabled();
  fireEvent.change(screen.getByLabelText("Repair reason *"),{target:{value:"Confirmed"}});
  fireEvent.click(screen.getByText("2 Submit"));
  await waitFor(()=>expect(request).toHaveBeenCalledWith("/findings/one/reconcile",
    {method:"POST",body:{version:4,digest:"digest",reason:"Confirmed"}}));
});
it("blocks approval by the requester",()=>{
  show("awaiting_approval");
  fireEvent.change(screen.getByLabelText("Repair reason *"),{target:{value:"Confirmed"}});
  expect(screen.getByText("3 Approve")).toBeDisabled();
  expect(screen.getByText("5 Verify")).toBeDisabled();
});
it("requests independent observation only after execution",async()=>{
  show("awaiting_verification");
  fireEvent.click(screen.getByText("5 Verify"));
  await waitFor(()=>expect(request).toHaveBeenCalledWith("/findings/one/verify",
    {method:"POST",body:{version:4}}));
});
