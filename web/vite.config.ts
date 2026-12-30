import react from "@vitejs/plugin-react";
import { defineConfig } from "vitest/config";

// The proxy makes the page and the API one site, as they are in production, so the cookies work. Add the paths of your
// own API routes to it.
export default defineConfig({
  plugins: [react()],
  server: { port: 5173, strictPort: true, proxy: { "/auth": "http://localhost:8000" } },
  test: { environment: "jsdom" },
});
