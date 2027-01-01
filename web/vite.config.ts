import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';

// Production output is embedded into the Go binary (internal/webui/dist).
// Everything is same-origin and local: no CDN, fonts, or external assets.
export default defineConfig({
  plugins: [react()],
  base: '/',
  build: {
    outDir: '../internal/webui/dist',
    emptyOutDir: true,
    sourcemap: false,
    cssCodeSplit: false,
  },
});
