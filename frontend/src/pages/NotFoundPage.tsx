import type { ReactElement } from "react";
import { Link } from "react-router-dom";

export function NotFoundPage(): ReactElement {
  return (
    <section className="page-stack">
      <div className="page-heading">
        <p className="eyebrow">Not found</p>
        <h2>Route not found</h2>
        <p>Check the address or return to the dashboard.</p>
      </div>
      <Link className="button-link" to="/dashboard">
        Go to dashboard
      </Link>
    </section>
  );
}
