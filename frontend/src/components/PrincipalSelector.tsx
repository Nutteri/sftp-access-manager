import type { ChangeEvent, ReactElement } from "react";

import { usePrincipal, type PrincipalMode } from "../principal/PrincipalContext";

const principalModes: Array<{ label: string; value: PrincipalMode }> = [
  { label: "Auto from API", value: "auto" },
  { label: "Superuser", value: "superuser" },
  { label: "Administrative user", value: "administrative_user" },
  { label: "Unknown", value: "unknown" }
];

export function PrincipalSelector(): ReactElement {
  const { selectedUsername, setSelectedUsername, principalMode, setPrincipalMode } = usePrincipal();

  return (
    <section className="principal-selector" aria-label="Development principal">
      <div>
        <span className="eyebrow">Development-only principal</span>
        <label className="field-label" htmlFor="dev-principal">
          X-SFTP-Principal
        </label>
      </div>
      <input
        id="dev-principal"
        value={selectedUsername}
        onChange={(event: ChangeEvent<HTMLInputElement>) => setSelectedUsername(event.target.value)}
        placeholder="admin username"
      />
      <select
        aria-label="Development principal type"
        value={principalMode}
        onChange={(event: ChangeEvent<HTMLSelectElement>) => setPrincipalMode(event.target.value as PrincipalMode)}
      >
        {principalModes.map((mode) => (
          <option key={mode.value} value={mode.value}>
            {mode.label}
          </option>
        ))}
      </select>
    </section>
  );
}
