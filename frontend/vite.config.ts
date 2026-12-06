import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

// In dev, the UI calls /api/* and the Vite server forwards it to the FastAPI backend.
export default defineConfig({
  plugins: [react()],
  server: {
    port: 5173,
    proxy: {
      "/api": { target: process.env.WARDEN_API ?? "http://localhost:8000", ws: true, changeOrigin: true },
    },
  },
});
