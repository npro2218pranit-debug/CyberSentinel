import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

// base: "./" makes the built app work from any folder or sub-path
// (GitHub Pages, a shared drive, or a plain double-clicked index.html).
export default defineConfig({
  plugins: [react()],
  base: "./",
  build: {
    outDir: "dist",
    emptyOutDir: true,
  },
});
