import {QueryClient,QueryClientProvider} from "@tanstack/react-query";
import {MemoryRouter} from "react-router-dom";
import {render,screen} from "@testing-library/react";
import {Policies} from "./Policies";
import {SystemHealth} from "./SystemHealth";

const request=vi.fn();
vi.mock("../principal/PrincipalContext",()=>({usePrincipal:()=>({apiClient:{request},administrativeRole:"access_manager"})}));

function show(page:React.ReactElement){
  render(<QueryClientProvider client={new QueryClient()}><MemoryRouter>{page}</MemoryRouter></QueryClientProvider>);
}

it("shows the selected root default and hides unauthorized routes",async()=>{
  request.mockResolvedValue({root:"/files",enrollment:"manual",version:2,certificate_days:14,key_days:7,review_hours:24});
  show(<Policies/>);
  expect(await screen.findByText("Manual approval")).toBeInTheDocument();
  expect(screen.queryByRole("link",{name:/System health/})).toBeNull();
});

it("distinguishes missing execution history from failed checks",async()=>{
  request.mockImplementation(async(path:string)=>{
    if(path==="/health")return {status:"ok"};
    if(path==="/system-health")return {worker:null,scheduler:{drift:{result:"failed",at:"2026-01-01T12:00:00Z"}}};
    return {overview:{operations:{coverage:{},certificates:[],signals:[]}}};
  });
  show(<SystemHealth/>);
  expect(await screen.findByText("No record")).toBeInTheDocument();
  expect(screen.getByText("failed")).toBeInTheDocument();
  expect(screen.getByText("No checks")).toBeInTheDocument();
});
