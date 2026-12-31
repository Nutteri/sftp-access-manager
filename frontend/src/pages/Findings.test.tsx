import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen, fireEvent, waitFor } from "@testing-library/react";
import { MemoryRouter, Routes, Route } from "react-router-dom";
import { Findings } from "./Findings";

const request = vi.fn();
vi.mock("../principal/PrincipalContext",()=>({usePrincipal:()=>({apiClient:{request}})}));

const item = {id:"incident",resource_id:"one",kind:"folder",name:"Incoming",property:"Directory",severity:"high",rule:"drift",
  version:4,coverage:"fresh",owner:"Finance",state:"exception_requested"};
function show(mine:boolean,identity?:string):void {
  request.mockResolvedValue({item:identity?{...item,state:"open",property:"Directory identity"}:item,
    mine,manage:true,current:{desired:["directory"],evidence:{observed:[identity??"absent"]}},comparison:{desired:["directory"],
    evidence:{observed:["previous"]}},history:[]});
  render(<QueryClientProvider client={new QueryClient()}><MemoryRouter initialEntries={["/findings/incident"]}>
    <Routes><Route path="/findings/:id" element={<Findings/>}/></Routes>
  </MemoryRouter></QueryClientProvider>);
}

it("prevents self review and shows the previous observation", async()=>{
  show(true);
  await screen.findByText("Awaiting an independent reviewer");
  expect(screen.getByText("absent")).toBeInTheDocument();
  expect(screen.queryByText("Approve exception")).toBeNull();
});

it("includes the reviewed version and reason in a decision", async()=>{
  show(false);
  const approve = await screen.findByText("Approve exception");
  expect(approve).toBeDisabled();
  fireEvent.change(screen.getByLabelText("Reason *"),{target:{value:"Window checked"}});
  fireEvent.click(approve);
  await waitFor(()=>expect(request).toHaveBeenCalledWith("/findings/incident",
    {method:"POST",body:{version:4,reason:"Window checked",action:"approve"}}));
});

it("uses the current observation and links to the affected resource",async()=>{
  show(true);
  await screen.findByText("Awaiting an independent reviewer");
  expect(screen.getByText("Desired State")).toBeInTheDocument();
  expect(screen.getByText("Observed State")).toBeInTheDocument();
  expect(screen.getByText("Resource health")).toHaveAttribute("href","/resource-health?resource_id=one");
});

it("offers independent review of a replacement",async()=>{
  show(false,"replacement");
  await screen.findByText(/Folder identity/);
  expect(screen.getByLabelText("Reconciliation")).toBeInTheDocument();
});

it("requires operator protection before identity review",async()=>{
  show(false,"protection unavailable");
  await screen.findByText("Operator procedure");
  expect(screen.queryByLabelText("Reconciliation")).toBeNull();
});
