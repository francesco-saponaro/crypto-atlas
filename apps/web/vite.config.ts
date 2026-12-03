import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

export default defineConfig({
  plugins: [react()],
  server: {
    host: "127.0.0.1", // only this computer, like the API
    port: 5173,
    // The browser calls /api on the web app's own address and Vite forwards it to the API.
    // Same origin, so the API never has to allow other sites (no CORS to open).
    proxy: { "/api": "http://127.0.0.1:3000" },
  },
  preview: { host: "127.0.0.1", port: 4173, proxy: { "/api": "http://127.0.0.1:3000" } },
});
