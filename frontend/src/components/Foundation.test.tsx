import {fireEvent,render,screen,within} from "@testing-library/react";
import {MemoryRouter} from "react-router-dom";
import {Navigation,visibleRoute} from "./Navigation";
import {ResourceTable} from "./ResourceTable";
import {Message,Steps,Confirmation} from "./Foundation";

it("keeps M8 menu order and distinguishes the selected audit view",()=>{
  render(<MemoryRouter initialEntries={["/audit?view=Configuration"]}>
    <Navigation principalKind="administrative_user" administrativeRole="platform_admin"/>
  </MemoryRouter>);
  expect(screen.getAllByRole("link").map(a=>a.textContent)).toEqual([
    "Control center","Findings","Resource health","Access overview","End users","Target accounts","Folders","Roles","Grants",
    "Access requests","Approvals","Create end user","Create target account","Create folder","Create role","Create grant",
    "Jobs & workflows","Access","Configuration","Administrative","Ownership","Policies","System health"
  ]);
  expect(screen.getByRole("link",{current:"page"})).toHaveTextContent("Configuration");
});

it("limits creation, review and audit links by role, including nested destinations",()=>{
  expect(visibleRoute("/create-folder","read_only_auditor")).toBe(false);
  expect(visibleRoute("/audit?view=Configuration","access_manager")).toBe(false);
  expect(visibleRoute("/findings/one","approval_operator")).toBe(false);
  expect(visibleRoute("/jobs/id","approval_operator")).toBe(true);
  expect(visibleRoute("/create-role","access_manager")).toBe(true);
  expect(visibleRoute("/people","unknown")).toBe(false);
});

it("filters and sorts the complete collection before paging and resets an empty result",()=>{
  const rows=Array.from({length:18},(_,i)=>({id:String(i),name:"record"+i,status:i%2?"Active":"Disabled"}));
  render(<MemoryRouter><ResourceTable rows={rows} label="records" columns={[
    {label:"Name",value:r=>r.name},{label:"Status",value:r=>r.status}
  ]}/></MemoryRouter>);
  expect(screen.queryByText("record17")).toBeNull();
  fireEvent.click(screen.getByText("Next"));
  expect(screen.getByText("record17")).toBeInTheDocument();
  fireEvent.change(screen.getByLabelText("Filter by status"),{target:{value:"Active"}});
  expect(screen.getByText("9 of 18")).toBeInTheDocument();
  fireEvent.click(screen.getByRole("button",{name:"Name"}));
  fireEvent.click(screen.getByRole("button",{name:"Name"}));
  expect(within(screen.getAllByRole("row")[1]).getByText("record17")).toBeInTheDocument();
  fireEvent.change(screen.getByRole("searchbox"),{target:{value:"missing"}});
  expect(screen.getByText("No matches")).toBeInTheDocument();
  fireEvent.click(screen.getByText("Clear filters"));
  expect(screen.getByText("record0")).toBeInTheDocument();
});

it("retains completed steps and keeps worker-controlled progress non-interactive",()=>{
  const action=vi.fn();
  render(<Steps labels={["Review","Apply","Verify"]} current={1} enabled={false} onStep={action}/>);
  expect(screen.getByText("✓ Review")).toBeDisabled();
  expect(screen.getByText("2 Apply")).toHaveAttribute("aria-current","step");
  screen.getAllByRole("button").forEach(b=>fireEvent.click(b));
  expect(action).not.toHaveBeenCalled();
});

it("provides an explicit stale retry and cancels a confirmation without submitting",()=>{
  const retry=vi.fn(),cancel=vi.fn();
  render(<><Message kind="stale" title="Previous evidence" retry={retry}/>
    <Confirmation title="Disable" cancel={cancel} busy={false}>Review impact</Confirmation></>);
  fireEvent.click(screen.getByText("Try again"));
  expect(retry).toHaveBeenCalledOnce();
  fireEvent(screen.getByRole("dialog"),new Event("cancel",{cancelable:true}));
  expect(cancel).toHaveBeenCalledOnce();
});
