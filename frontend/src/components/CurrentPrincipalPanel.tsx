import type { ReactElement } from "react";

import { usePrincipal } from "../principal/PrincipalContext";

export function CurrentPrincipalPanel(): ReactElement {
  const {
    selectedUsername,
    principalKind,
    principalSource,
    currentPrincipal,
    isLoadingPrincipal,
    principalError
  } = usePrincipal();

  return (
    <section className="summary-panel" aria-label="Current principal">
      <div className="summary-row">
        <span>Principal</span>
        <strong>{selectedUsername.trim() || "not selected"}</strong>
      </div>
      <div className="summary-row">
        <span>Type</span>
        <strong>{principalKind}</strong>
      </div>
      <div className="summary-row">
        <span>Source</span>
        <strong>{principalSource.replace("_", " ")}</strong>
      </div>
      {currentPrincipal !== null ? (
        <p className="muted">
          {currentPrincipal.display_name ?? currentPrincipal.username}
          {currentPrincipal.email !== null ? ` · ${currentPrincipal.email}` : ""}
        </p>
      ) : null}
      {isLoadingPrincipal ? <p className="muted">Checking administrator details...</p> : null}
      {principalError !== null ? <p className="inline-error">{principalError}</p> : null}
    </section>
  );
}
