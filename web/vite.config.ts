import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";
export default defineConfig({
  plugins: [react()],
  build: { license: { fileName: "third-party-licenses.txt" } },
  server: {
    proxy: {
      "/guide": "http://127.0.0.1:8000",
      "/api": "http://127.0.0.1:8000",
    },
  },
});
