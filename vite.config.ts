import { defineConfig } from "vite";

export default defineConfig({
  base: "/chacha20poly1305/",
  build: {
    outDir: "dist",
    emptyOutDir: true,
    rollupOptions: {
      input: ["index.html", "math.html"],
    },
  },
});
