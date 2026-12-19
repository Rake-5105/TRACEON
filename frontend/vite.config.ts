import { fileURLToPath } from "node:url";
import path from "node:path";
import { defineConfig, loadEnv, type ProxyOptions } from "vite";
import react from "@vitejs/plugin-react";

const projectRoot = path.dirname(fileURLToPath(import.meta.url));

export default defineConfig(({ command, mode }) => {
  const env = loadEnv(mode, path.resolve(projectRoot, ".."), "");
  let proxy: Record<string, ProxyOptions> = {};
  if (command === "serve") {
    const token = process.env.DEV_API_TOKEN ?? env.DEV_API_TOKEN;
    if (!token || token.length < 32) {
      throw new Error("Run scripts/setup-dev.ps1 to generate a local development API token.");
    }
    const target = process.env.VITE_API_PROXY_TARGET ?? env.VITE_API_PROXY_TARGET ?? "http://127.0.0.1:8000";
    proxy = { "/api": {
      target,
      changeOrigin: true,
      ws: true,
      configure: (server) => {
        server.on("proxyReq", (request) => request.setHeader("Authorization", `Bearer ${token}`));
        server.on("proxyReqWs", (request) => request.setHeader("Authorization", `Bearer ${token}`));
      }
    } };
  }
  return {
    plugins: [react()],
    server: {
      host: process.env.VITE_BIND_HOST ?? "127.0.0.1",
      port: Number(process.env.FRONTEND_PORT ?? env.FRONTEND_PORT ?? 5173),
      strictPort: true,
      proxy
    }
  };
});
