import { ModuleFailure, RouteFailure } from "./RouteFailure";
import { Navigate, createBrowserRouter, type RouteObject } from "react-router-dom";

import { CreateEndUser } from "./principal/EndUserForms";
import { PeoplePage } from "./principal/PeoplePage";
import { AppLayout } from "./components/AppLayout";
import { NotFoundPage } from "./pages/NotFoundPage";
import { AuditPage } from "./pages/audit/AuditPage";
import { Policies } from "./pages/Policies";
import { ControlCenter } from "./pages/ControlCenter";
import { DashboardPage } from "./pages/dashboard/DashboardPage";
import { FolderDetailPage } from "./pages/desired-state/FolderDetailPage";
import { FoldersPage } from "./pages/desired-state/FoldersPage";
import { GrantsPage } from "./pages/desired-state/GrantsPage";
import { InboundKeysPage } from "./pages/desired-state/InboundKeysPage";
import { RoleDetailPage } from "./pages/desired-state/RoleDetailPage";
import { RolesPage as AccessRolesPage } from "./pages/desired-state/RolesPage";
import { ServiceIdentityKeysPage } from "./pages/desired-state/ServiceIdentityKeysPage";
import { UserDetailPage } from "./pages/desired-state/UserDetailPage";
import { UsersPage } from "./pages/desired-state/UsersPage";
import { ApprovalsPage } from "./pages/jobs/ApprovalsPage";
import { JobDetailPage } from "./pages/jobs/JobDetailPage";
import { JobsPage } from "./pages/jobs/JobsPage";
import { SystemHealth } from "./pages/SystemHealth";
import { ReadinessPage } from "./pages/operator/ReadinessPage";
import { WorkflowsPage } from "./pages/operator/WorkflowsPage";

export const appRoutes: RouteObject[] = [
  {
    path: "/",
    element: <AppLayout />,
    errorElement: <RouteFailure />,
    children: [
      { index: true, element: <Navigate to="/control" replace /> },
      { path: "policies", element: <Policies /> },
      { path: "create-target-account", element: <UsersPage creating /> },
      { path: "create-folder", element: <FoldersPage creating /> },
      { path: "create-role", element: <AccessRolesPage creating /> },
      { path: "create-grant", element: <GrantsPage creating /> },
      { path: "control", element: <ControlCenter /> },
      { path: "dashboard", element: <DashboardPage /> },
      { path: "findings/:id?", errorElement: <RouteFailure />, lazy: () => import("./pages/Findings").then(m => ({Component: m.Findings})).catch(() => ({Component: ModuleFailure})) },
      { path: "resource-health", errorElement: <RouteFailure />, lazy: () => import("./pages/ResourceHealth").then(m => ({Component: m.HealthPage})).catch(() => ({Component: ModuleFailure})) },
      { path: "access", errorElement: <RouteFailure />, lazy: () => import("./pages/access/AccessOverview").then(m => ({Component: m.AccessOverview})).catch(() => ({Component: ModuleFailure})) },
      { path: "onboarding", errorElement: <RouteFailure />, lazy: () => import("./pages/onboarding/RequestsPage").then(m => ({Component: m.RequestsPage})).catch(() => ({Component: ModuleFailure})) },
      { path: "ownership", errorElement: <RouteFailure />, lazy: () => import("./principal/OwnershipPage").then(m => ({Component: m.OwnershipPage})).catch(() => ({Component: ModuleFailure})) },
      { path: "create-end-user", element: <CreateEndUser /> },
      { path: "people/:personId?", element: <PeoplePage /> },
      { path: "users", element: <UsersPage /> },
      { path: "users/:userId", element: <UserDetailPage /> },
      { path: "users/:userId/keys", element: <InboundKeysPage /> },
      { path: "users/:userId/service-identity-keys", element: <ServiceIdentityKeysPage /> },
      { path: "roles", element: <AccessRolesPage /> },
      { path: "roles/:roleId", element: <RoleDetailPage /> },
      { path: "folders", element: <FoldersPage /> },
      { path: "folders/:folderId", element: <FolderDetailPage /> },
      { path: "grants", element: <GrantsPage /> },
      { path: "jobs", element: <JobsPage /> },
      { path: "jobs/:jobId", element: <JobDetailPage /> },
      { path: "approvals", element: <ApprovalsPage /> },
      { path: "audit", element: <AuditPage /> },
      { path: "workflows", element: <WorkflowsPage /> },
      { path: "system-health", element: <SystemHealth /> },
      { path: "readiness", element: <ReadinessPage /> },
      { path: "*", element: <NotFoundPage /> }
    ]
  }
];

export function createAppRouter(): ReturnType<typeof createBrowserRouter> {
  return createBrowserRouter(appRoutes);
}
