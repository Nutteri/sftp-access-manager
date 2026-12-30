import { useQuery } from "@tanstack/react-query";
import { useMemo, useState } from "react";
import type { ReactElement, ReactNode } from "react";

import { createApiClient, ApiError } from "../api/client";
import type { AdminPrincipal } from "../api/types";

import { PrincipalContext, type PrincipalMode, type PrincipalKind, type PrincipalContextValue } from "../principal/PrincipalContext";

const STORAGE_USERNAME_KEY = "sftpAccessManager.devPrincipal";
const STORAGE_MODE_KEY = "sftpAccessManager.devPrincipalMode";
const apiBaseUrl = import.meta.env.VITE_API_BASE_URL ?? "";

export function PrincipalProvider({ children }: { children: ReactNode }): ReactElement {
  const [selectedUsername, setSelectedUsernameState] = useState<string>(() => {
    return localStorage.getItem(STORAGE_USERNAME_KEY) ?? import.meta.env.VITE_DEV_PRINCIPAL ?? "";
  });
  const [principalMode, setPrincipalModeState] = useState<PrincipalMode>(() => {
    return parsePrincipalMode(localStorage.getItem(STORAGE_MODE_KEY));
  });

  const apiClient = useMemo(
    () =>
      createApiClient({
        baseUrl: apiBaseUrl,
      }),
    [selectedUsername]
  );

  const principalsQuery = useQuery({
    queryKey: ["admin-principals", selectedUsername],
    queryFn: () => apiClient.request<AdminPrincipal[]>("/admin/principals"),
    enabled: selectedUsername.trim().length > 0,
    retry: false
  });

  const currentPrincipal =
    principalsQuery.data?.find((principal: AdminPrincipal) => principal.username === selectedUsername.trim()) ?? null;
  const autoKind: PrincipalKind = currentPrincipal?.principal_type ?? "unknown";
  const principalKind: PrincipalKind = principalMode === "auto" ? autoKind : principalMode;
  const principalSource =
    principalMode !== "auto" ? "development_override" : currentPrincipal === null ? "unverified" : "admin_api";

  const principalError = principalQueryError(principalsQuery.error);

  function setSelectedUsername(username: string): void {
    setSelectedUsernameState(username);
    localStorage.setItem(STORAGE_USERNAME_KEY, username);
  }

  function setPrincipalMode(mode: PrincipalMode): void {
    setPrincipalModeState(mode);
    localStorage.setItem(STORAGE_MODE_KEY, mode);
  }

  const value: PrincipalContextValue = {
    apiClient,
    apiBaseUrl,
    selectedUsername,
    setSelectedUsername,
    principalMode,
    setPrincipalMode,
    principalKind,
    administratorId: currentPrincipal?.id ?? 'test-administrator',
    principalSource,
    currentPrincipal,
    isLoadingPrincipal: principalsQuery.isLoading,
    principalError
  };

  return <PrincipalContext.Provider value={value}>{children}</PrincipalContext.Provider>;
}

function parsePrincipalMode(value: string | null): PrincipalMode {
  if (
    value === "auto" ||
    value === "superuser" ||
    value === "administrative_user" ||
    value === "end_user" ||
    value === "unknown"
  ) {
    return value;
  }
  return "auto";
}

function principalQueryError(error: Error | null): string | null {
  if (error === null) {
    return null;
  }
  if (error instanceof ApiError) {
    return `Admin principal lookup failed with ${error.status}: ${error.message}`;
  }
  return error.message;
}
