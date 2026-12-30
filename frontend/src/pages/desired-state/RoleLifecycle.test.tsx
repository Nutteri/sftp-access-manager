import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { RoleLifecycle } from "./RoleLifecycle";

afterEach(cleanup);

function setup(enabled: boolean, members = 0) {
  const request = vi.fn().mockResolvedValueOnce({ members, grants: 0, owned_folders: 0, preview_token: "snapshot" })
    .mockResolvedValueOnce({ id: "job1" });
  render(<MemoryRouter><QueryClientProvider client={new QueryClient()}>
    <RoleLifecycle client={{request}} role={{id: "a", name: "finance", description: null, linux_group: "sftp_finance", enabled}} />
  </QueryClientProvider></MemoryRouter>);
  fireEvent.click(screen.getByText("Review impact"));
  return request;
}

it("blocks retirement when dependencies remain", async () => {
  setup(true, 1);
  await screen.findByText(/Remove memberships/);
  expect(screen.queryByText("Disable role")).toBeNull();
});

it("requires a fresh confirmation and separate deletion request", async () => {
  const request = setup(false);
  const button = await screen.findByText("Request role deletion");
  expect(button).toBeDisabled();
  fireEvent.change(screen.getByLabelText("Reason for change"), {target: {value: "retire"}});
  fireEvent.change(screen.getByLabelText("Confirm role name"), {target: {value: "finance"}});
  fireEvent.click(button);
  expect(await screen.findByText("Review deletion job")).toHaveAttribute("href", "/jobs/job1");
  expect(request).toHaveBeenLastCalledWith("/roles/a/delete", {method:"POST",
    body:{confirm_name:"finance", reason:"retire", preview_token:"snapshot"}});
});

it("only offers disablement on an active role", async () => {
  setup(true);
  expect(await screen.findByText("Disable role")).toBeDisabled();
  expect(screen.queryByText("Request role deletion")).toBeNull();
});
