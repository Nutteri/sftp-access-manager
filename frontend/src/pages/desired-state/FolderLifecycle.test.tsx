import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { FolderLifecycle } from "./FolderLifecycle";

afterEach(cleanup);

const folder = {id: "f", path: "/srv/a/invoices", group: "billing", owner: "root", mode: 488, description: null};

function setup(enabled: boolean, grants = 0) {
  const request = vi.fn().mockResolvedValueOnce({ targets: 0, grants, descendants: 0, pending_removals: 0,
    preview_token: "snapshot" }).mockResolvedValueOnce({id: "job1"});
  render(<MemoryRouter><QueryClientProvider client={new QueryClient()}>
    <FolderLifecycle folder={{...folder, enabled}} client={{request}} />
  </QueryClientProvider></MemoryRouter>);
  return request;
}

it("blocks retirement until dependencies are resolved", async () => {
  setup(true, 1);
  fireEvent.click(screen.getByText("Review impact"));
  await screen.findByText(/Reassign targets/);
  expect(screen.queryByText("Disable folder")).toBeNull();
});

it("requires the full path and links to the approval job", async () => {
  const request = setup(false);
  fireEvent.click(screen.getByText("Review impact"));
  const button = await screen.findByText("Request deregistration");
  expect(screen.getByText(/Existing Linux access/)).toBeInTheDocument();
  fireEvent.change(screen.getByLabelText("Reason for change"), {target: {value: "retire"}});
  fireEvent.change(screen.getByLabelText("Confirm full path"), {target: {value: "/srv/a"}});
  expect(button).toBeDisabled();
  fireEvent.change(screen.getByLabelText("Confirm full path"), {target: {value: folder.path}});
  fireEvent.click(button);
  expect(await screen.findByText("Review retirement job")).toHaveAttribute("href", "/jobs/job1");
  expect(request).toHaveBeenLastCalledWith("/folders/f/delete", {method:"POST",
    body:{confirm_path:folder.path, reason:"retire", preview_token:"snapshot"}});
});

it("only offers disablement on an active folder", async () => {
  setup(true);
  fireEvent.click(screen.getByText("Review impact"));
  expect(await screen.findByText("Disable folder")).toBeDisabled();
  expect(screen.queryByText("Request deregistration")).toBeNull();
});

it("submits description changes without relocating the folder", async () => {
  const request = setup(true);
  request.mockReset().mockResolvedValueOnce({...folder, description:"Reports"});
  fireEvent.change(screen.getByLabelText("Description"), {target: {value: "Reports"}});
  fireEvent.change(screen.getByLabelText("Reason for change"), {target: {value: "review"}});
  fireEvent.click(screen.getByText("Save description"));
  await screen.findByText("Description saved.");
  expect(request).toHaveBeenCalledWith("/folders/f", {method: "PATCH",
    body:{description:"Reports",reason:"review"}});
});
