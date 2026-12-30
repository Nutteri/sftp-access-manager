import { createContext, useContext } from "react";
import type { ApiClient } from "../api/client";
import type { AdminPrincipal, PrincipalType } from "../api/types";

export type PrincipalMode = PrincipalType | "auto" | "unknown";
export type PrincipalKind = PrincipalType | "unknown";

export type PrincipalContextValue = {
  apiClient: ApiClient;
  rootPath?: string;
  teamId?: string;
  selectTeam?: (id: string) => void;
  apiBaseUrl: string;
  selectedUsername: string;
  setSelectedUsername: (username: string) => void;
  principalMode: PrincipalMode;
  setPrincipalMode: (mode: PrincipalMode) => void;
  principalKind: PrincipalKind;
  administrativeRole?: string;
  administratorId?: string;
  principalSource: "session" | "admin_api" | "development_override" | "unverified";
  currentPrincipal: AdminPrincipal | null;
  isLoadingPrincipal: boolean;
  principalError: string | null;
};

export const PrincipalContext = createContext<PrincipalContextValue | null>(null);

export function usePrincipal(): PrincipalContextValue {
  const context = useContext(PrincipalContext);
  if (context === null) {
    throw new Error("usePrincipal must be used inside PrincipalProvider");
  }
  return context;
}
