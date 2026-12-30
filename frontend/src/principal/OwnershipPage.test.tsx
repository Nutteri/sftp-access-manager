import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { OwnershipPage } from "./OwnershipPage";

const request = vi.fn();
vi.mock("./PrincipalContext",()=>({usePrincipal:()=>({apiClient:{request}})}));

function show(mine:boolean): void {
  request.mockReset().mockResolvedValue({
    manage:true, administrators:{id:"Reviewer"},
    teams:[{id:"a", name:"Finance", members:["id"], selectable:true, gap:false}],
    items:[{name:"Invoices", kind:"folder", team:null, resource_id:"f", pending:true,
      requester:"Requester", destination:"a", reason:"New responsibility", revision:3, mine}]
  });
  render(<QueryClientProvider client={new QueryClient()}><OwnershipPage/></QueryClientProvider>);
}

it("lets the requester withdraw but hides self approval",async()=>{
  show(true);
  fireEvent.click(await screen.findByText("Review pending transfer"));
  expect(screen.queryByText("Approve transfer")).toBeNull();
  expect(screen.getByText("Withdraw")).toBeDisabled();
});

it("submits a reviewed revision and reason",async()=>{
  show(false);
  fireEvent.click(await screen.findByText("Review pending transfer"));
  expect(screen.getByText(/Root administrators → Finance/)).toBeInTheDocument();
  fireEvent.change(screen.getByLabelText("Reason *"),{target:{value:"Confirmed"}});
  fireEvent.click(screen.getByText("Approve transfer"));
  await waitFor(()=>expect(request).toHaveBeenCalledWith("/ownership/transfers",{
    method:"POST",body:{action:"approve",kind:"folder",resource_id:"f",revision:3,destination:"a",reason:"Confirmed"}
  }));
});
