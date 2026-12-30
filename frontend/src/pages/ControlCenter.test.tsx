import {render,screen} from "@testing-library/react";
import {QueryClient,QueryClientProvider} from "@tanstack/react-query";
import {MemoryRouter} from "react-router-dom";
import {ControlCenter,ReviewBadge} from "./ControlCenter";

const request=vi.fn();
vi.mock("../principal/PrincipalContext",()=>({usePrincipal:()=>({apiClient:{request},administrativeRole:"access_manager"})}));

function show(){
  render(<QueryClientProvider client={new QueryClient()}><MemoryRouter>
    <ControlCenter/><ReviewBadge id="a"/><ReviewBadge id="b"/>
  </MemoryRouter></QueryClientProvider>);
}

it("places drift first and routes resource counts to the correct scope", async()=>{
  request.mockResolvedValueOnce({active:3,affected:2,exceptions:0,items:[{id:"first",severity:"critical",name:"Alice",property:"Account",state:"open"}],
    overview:{critical:1,incomplete:0,checked:4,resources:{a:{count:1,first:"first"},b:{count:2,first:"second"}},
      operations:{signals:[
        {finding:"first",category:"Drift",severity:"critical",title:"Alice · Account",desired:"Present",observed:"Absent"},
        {job:"job",category:"Decisions",title:"Review required",severity:"medium"}],coverage:{fresh:4},certificates:[]},
      work:[{id:"job",state:"Review required",label:"Request",created_at:"2026-01-02T00:00:00Z"}]}});
  request.mockResolvedValue({summary:{healthy:12,warning:2,failed:1,unknown:3}});
  show();
  expect(await screen.findByText("critical · Drift")).toBeInTheDocument();
  expect(screen.getByText("1 to review")).toHaveAttribute("href","/findings/first");
  expect(screen.getByText("2 to review")).toHaveAttribute("href","/findings?resource_id=b");
  expect(screen.getByText(/Review required/).closest("a")).toHaveAttribute("href","/jobs/job");
  expect(await screen.findByText("12")).toBeInTheDocument();
  expect(screen.getByText("Needs attention").parentElement).toHaveTextContent("6");
  expect(screen.getByRole("button",{name:"Refresh"})).toHaveClass("primary-button");
  expect(request).toHaveBeenCalledTimes(2);
});

it("never displays a healthy summary on failure",async()=>{
  request.mockRejectedValue(new Error("Access denied"));
  show();
  expect(await screen.findByText(/Control center unavailable/)).toBeInTheDocument();
  expect(screen.queryByText(/No outstanding/)).toBeNull();
});

it.each([
  [0,0,0,"No managed checks yet"],
  [2,1,0,"Verification incomplete"],
  [2,0,1,"Accepted exceptions in effect"],
  [2,0,0,"All managed checks verified"],
] as const)("distinguishes coverage and exception states (%s, %s, %s)",async(checked,incomplete,exceptions,title)=>{
  request.mockResolvedValue({active:exceptions,affected:0,exceptions,items:[],
    overview:{checked,incomplete,resources:{},operations:{signals:[],coverage:{fresh:checked-incomplete},certificates:[]}}});
  show();
  expect(await screen.findByRole("heading",{name:title})).toBeInTheDocument();
});
