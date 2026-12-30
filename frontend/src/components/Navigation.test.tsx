import { render, screen } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";

import { Navigation } from "./Navigation";

describe("navigation", () => {
  it("offers approvals without drift or audit for approval operators", () => {
    render(<MemoryRouter><Navigation principalKind="administrative_user" administrativeRole="approval_operator" /></MemoryRouter>);
    expect(screen.getByText("Approvals")).toBeInTheDocument();
    expect(screen.queryByText("Findings")).toBeNull();
    expect(screen.queryByText("Audit")).toBeNull();
  });

  it("renders superuser management links for superusers", () => {
    render(
      <MemoryRouter>
        <Navigation principalKind="superuser" />
      </MemoryRouter>
    );

    expect(screen.getByRole("link", { name: "Principals" })).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Admin roles" })).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Scopes" })).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Assignments" })).toBeInTheDocument();
    expect(screen.queryByRole("link", { name: "Admin overview" })).not.toBeInTheDocument();
    expect(screen.queryByRole("link", { name: "Target accounts" })).not.toBeInTheDocument();
    expect(screen.queryByRole("link", { name: "Readiness" })).not.toBeInTheDocument();
  });

  it("hides superuser links for administrative users", () => {
    render(
      <MemoryRouter>
        <Navigation principalKind="administrative_user" />
      </MemoryRouter>
    );

    expect(screen.getByRole("link", { name: "Target accounts" })).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Jobs & workflows" })).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "System health" })).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Control center" })).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Configuration" })).toBeInTheDocument();
    expect(screen.queryByRole("link", { name: "Principals" })).not.toBeInTheDocument();
  });
});
