import { fileURLToPath, URL } from 'node:url'
import { defineConfig } from 'vitest/config'
import vue from '@vitejs/plugin-vue'
import tailwindcss from '@tailwindcss/vite'

const host = process.env.TAURI_DEV_HOST

export default defineConfig({
  plugins: [vue(), tailwindcss()],
  resolve: {
    alias: {
      '@': fileURLToPath(new URL('./src', import.meta.url)),
    },
  },
  clearScreen: false,
  build: {
    // The bundle is read from the app's own files, never fetched over a
    // network, so the size at which Vite suggests splitting it for a slow
    // connection means nothing here. Well above today's size, so that real
    // bloat still gets a warning.
    chunkSizeWarningLimit: 1000,
  },
  test: {
    // Components and stores are tested against a DOM that needs no browser.
    environment: 'happy-dom',
    include: ['src/**/*.test.ts'],
  },
  server: {
    port: 1420,
    strictPort: true,
    host: host || false,
    hmr: host
      ? {
          protocol: 'ws',
          host,
          port: 1421,
        }
      : undefined,
    watch: {
      ignored: ['**/src-tauri/**'],
    },
  },
})
