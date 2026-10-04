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
  '/tools',
] as const

export default defineConfig({
  plugins: [vue()],
  server: {
    port: 5173,
    proxy: Object.fromEntries(
      API_PREFIXES.map((prefix) => [
        prefix,
        {
          target: BACKEND,
          changeOrigin: true,
          // 页面路由与 API 同前缀（/scans/new、/scans/:id、/targets/authorize…）：
          // 浏览器导航（Accept: text/html）回落 index.html 走 SPA 路由，
          // 仅 fetch/XHR（JSON/SSE）进代理——与 prod 的 SPA fallback 行为一致。
          bypass: (req) =>
            req.headers.accept?.includes('text/html') ? '/index.html' : undefined,
        },
      ]),
    ),
  },
  test: {
    environment: 'happy-dom',
    include: ['tests/**/*.test.ts'],
  },
})
