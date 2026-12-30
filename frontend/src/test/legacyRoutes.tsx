// Isolate historical page tests from the authenticated router.
import { appRoutes as operationalRoutes } from "../routes";
import type { RouteObject } from "react-router-dom";
import { AssignmentsPage } from "../pages/admin/AssignmentsPage";
import { PrincipalDetailPage } from "../pages/admin/PrincipalDetailPage";
import { PrincipalsPage } from "../pages/admin/PrincipalsPage";
import { RolesPage } from "../pages/admin/RolesPage";
import { ScopesPage } from "../pages/admin/ScopesPage";

export const appRoutes: RouteObject[] = operationalRoutes.map(route => route.index ? route : ({
  ...route,
  children: [
      { path: "admin/principals", element: <PrincipalsPage /> },
      { path: "admin/principals/:principalId", element: <PrincipalDetailPage /> },
      { path: "admin/roles", element: <RolesPage /> },
      { path: "admin/scopes", element: <ScopesPage /> },
      { path: "admin/assignments", element: <AssignmentsPage /> },
    ...(route.children ?? [])
  ]
}));
