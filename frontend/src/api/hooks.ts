import { useQuery } from "@tanstack/react-query";

import { usePrincipal } from "../principal/PrincipalContext";
import type { HealthResponse } from "./types";

export function useHealthCheck(): ReturnType<typeof useQuery<HealthResponse>> {
  const { apiClient } = usePrincipal();

  return useQuery({
    queryKey: ["health"],
    queryFn: () => apiClient.request<HealthResponse>("/health"),
    retry: false
  });
}
