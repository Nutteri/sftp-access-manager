import type { ReactElement } from "react";
import { useRouteError } from "react-router-dom";

export function RouteFailure(): ReactElement {
  const error = useRouteError();
  const moduleFailed = error instanceof Error && /dynamically imported module|module script|loading chunk|preload css|importing a module/i.test(error.message);
  return <Recovery moduleFailed={moduleFailed} />;
}

export function ModuleFailure(): ReactElement {
  return <Recovery moduleFailed />;
}

function Recovery({moduleFailed}: {moduleFailed:boolean}): ReactElement {
  return <section className="summary-panel" role="alert">
    <h1>{moduleFailed ? "Page update required" : "This page could not open"}</h1>
    <p>{moduleFailed ? "A page file could not load. The application may have been updated, or your connection may have been interrupted." : "Try reloading this page. If the problem continues, contact your administrator."}</p>
    <p>Reloading may discard unsaved changes.</p>
    <button type="button" onClick={() => window.location.reload()}>Reload page</button>
  </section>;
}
