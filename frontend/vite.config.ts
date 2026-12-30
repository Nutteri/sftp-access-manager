import react from "@vitejs/plugin-react";
import { defineConfig } from "vitest/config";
import type { Plugin } from "vite";

const devApiProxyTarget = process.env.VITE_DEV_API_PROXY_TARGET ?? "http://127.0.0.1:8000";
const appRoutePrefixes = [
  "/admin",
  "/dashboard",
  "/access",
  "/onboarding",
  "/people",
  "/users",
  "/roles",
  "/folders",
  "/grants",
  "/jobs",
  "/approvals",
  "/audit",
  "/workflows",
  "/readiness",
  "/drift"
];

export default defineConfig({
  plugins: [spaHtmlFallbackBeforeApiProxy(), react()],
  server: {
    proxy: {
      "/api/portal": devApiProxyTarget,
      "/auth": devApiProxyTarget,
      "/access-overview": devApiProxyTarget,
      "/access-requests": devApiProxyTarget,
      "/identity": devApiProxyTarget,
      "/grant-revocations": devApiProxyTarget,
      "/health": devApiProxyTarget,
      "/users": devApiProxyTarget,
      "/jobs": devApiProxyTarget,
      "/audit-events": devApiProxyTarget,
      "/reconcile": devApiProxyTarget,
      "/inventory": devApiProxyTarget,
      "/drift-report": devApiProxyTarget,
      "/effective-access": devApiProxyTarget,
      "/roles": devApiProxyTarget,
      "/folders": devApiProxyTarget,
      "/permission-grants": devApiProxyTarget
    }
  },
  test: {
    environment: "jsdom",
    globals: true,
    setupFiles: "./src/test/setup.ts"
  }
});

function spaHtmlFallbackBeforeApiProxy(): Plugin {
  return {
    name: "sftp-access-manager-spa-html-fallback",
    configureServer(server) {
      server.middlewares.use((request, _response, next) => {
        const acceptsHtml = request.headers.accept?.includes("text/html") ?? false;
        const path = request.url?.split("?")[0] ?? "";
        if (acceptsHtml && appRoutePrefixes.some((prefix) => path === prefix || path.startsWith(`${prefix}/`))) {
          request.url = "/";
        }
        next();
      });
    }
  };
}
