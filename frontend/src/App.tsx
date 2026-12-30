import { ApiError } from "./api/client";
import { QueryCache, QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { RouterProvider } from "react-router-dom";
import { useMemo } from "react";
import type { ReactElement } from "react";

import { ManagementSession } from "./principal/ManagementSession";
import { createAppRouter } from "./routes";

const queryClient = new QueryClient({
  queryCache:new QueryCache({
    onError:(error,query)=>{
      // A later transport failure must never revive evidence from an earlier authorization.
      if(error instanceof ApiError && [401,403].includes(error.status)){
        query.setState({data:undefined,dataUpdatedAt:0});
      }
    }
  }),
  defaultOptions: {
    mutations: { retry:false, networkMode:"always" },
    queries: {
      refetchOnWindowFocus: false,
      retry: 1
    }
  }
});

export function App(): ReactElement {
  const portal = /^\/portal\/?$/.test(window.location.pathname);
  const router = useMemo(() => portal ? null : createAppRouter(), [portal]);

  return (
    <QueryClientProvider client={queryClient}>
      <ManagementSession portal={portal} onRootChange={()=>void router?.navigate("/control",{replace:true})}>
        {router && <RouterProvider router={router} />}
      </ManagementSession>
    </QueryClientProvider>
  );
}
