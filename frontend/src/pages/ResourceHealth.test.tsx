import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { ApiError } from "../api/client";
import { ResourceHealth } from "./ResourceHealth";

const request = vi.fn();
vi.mock("../principal/PrincipalContext",()=>({usePrincipal:()=>({apiClient:{request}})}));

it("retains a previous difference while showing incomplete evidence and explicitly refreshes", async()=>{
  const base = {name:"Incoming",owner:"Finance",kind:"folder",resource_id:"one",desired:["directory"],
    collector:"stat", evidence:{observed:["absent"],attempted_at:"2026-01-01T10:00:00Z"}};
  request.mockResolvedValue({root:"/srv/lab", evaluated_at:"2026-01-01T10:00:00Z", differences:1,
    incomplete:1,resources:1,checks:[
      {...base,property:"Directory",difference:true,coverage:"failed"},
      {...base,property:"Default ACL",difference:false,coverage:"fresh",desired:[],evidence:{observed:[]}}
    ]});
  render(<QueryClientProvider client={new QueryClient()}><ResourceHealth/></QueryClientProvider>);
  expect(await screen.findByText("Last differed")).toBeInTheDocument();
  expect(screen.getByText("Last known only")).toBeInTheDocument();
  expect(screen.getByText("failed")).toBeInTheDocument();
  fireEvent.click(screen.getByLabelText("Needs attention only"));
  expect(screen.queryByText("Default ACL")).toBeNull();
  fireEvent.click(screen.getByText("Refresh"));
  await waitFor(()=>expect(request).toHaveBeenCalledWith("/resource-health/refresh",{method:"POST"}));
});


it("hides cached data after access is denied", async()=>{
  request.mockResolvedValueOnce({root:"/srv/secret",evaluated_at:"2026-01-01T10:00:00Z",
    differences:0,incomplete:0,resources:0,checks:[]})
    .mockRejectedValueOnce(new ApiError("Access denied",403,null));
  render(<QueryClientProvider client={new QueryClient()}><ResourceHealth/></QueryClientProvider>);
  await screen.findByText(/secret/);
  fireEvent.click(screen.getByText("Refresh"));
  await screen.findByRole("alert");
  expect(screen.queryByText(/secret/)).toBeNull();
  request.mockRejectedValueOnce(new Error("Network unavailable"));
  fireEvent.click(screen.getByText("Try again"));
  await waitFor(()=>expect(request).toHaveBeenLastCalledWith("/resource-health",expect.anything()));
  expect(screen.queryByText(/secret/)).toBeNull();
});

it("recovers a failed read without resubmitting a scan",async()=>{
  request.mockReset().mockRejectedValueOnce(new Error("Service offline")).mockResolvedValue({
    root:"/srv/lab",evaluated_at:"2026-01-01T10:00:00Z",differences:0,incomplete:0,resources:0,checks:[]
  });
  render(<QueryClientProvider client={new QueryClient()}><ResourceHealth/></QueryClientProvider>);
  fireEvent.click(await screen.findByText("Try again"));
  expect(await screen.findByText("No managed checks in this root.")).toBeInTheDocument();
  expect(request.mock.calls.map(([url])=>url)).toEqual(["/resource-health","/resource-health"]);
});
