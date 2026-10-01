/// <reference types="vitest/config" />
import { defineConfig } from 'vite'
import vue from '@vitejs/plugin-vue'

/** dev 期把后端 API 前缀转发到 FastAPI（prod 由 FastAPI StaticFiles 同源挂载，无需代理） */
const BACKEND = 'http://localhost:8000'
const API_PREFIXES = [
  '/scans',
  '/authorizations',
  '/skills',
  '/mcps',
  '/checks',
  '/runtime',
  '/targets',
  '/auth',
  '/findings',
] as const

export default defineConfig({
  plugins: [vue()],
  server: {
    port: 5173,
    proxy: Object.fromEntries(
      API_PREFIXES.map((prefix) => [prefix, { target: BACKEND, changeOrigin: true }]),
    ),
  },
  test: {
    environment: 'happy-dom',
    include: ['tests/**/*.test.ts'],
  },
})
