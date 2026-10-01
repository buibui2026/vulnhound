import { fileURLToPath } from 'node:url'
import { defineConfig, devices } from '@playwright/test'

/**
 * 面板 E2E（Task 9 ③）：DVWA 真靶场全流程（目标→连接→授权→发起→审批→SSE→详情→报告）。
 * 前置：DVWA 跑在 :8080（make lab-up）；webServer 自动拉起 uvicorn(:8000) + vite dev(:5173)。
 * 运行：cd frontend && npm run test:e2e（CI：npx playwright test）
 */
const REPO = fileURLToPath(new URL('../', import.meta.url))

export default defineConfig({
  testDir: './e2e',
  timeout: 240_000, // 全流程一条龙（真扫描），预算给足
  expect: { timeout: 20_000 },
  fullyParallel: false, // 共享同一 DVWA/后端，串行最稳
  retries: process.env.CI ? 1 : 0,
  workers: 1,
  reporter: process.env.CI ? [['github'], ['html', { open: 'never' }]] : 'list',
  use: {
    baseURL: 'http://localhost:5173',
    trace: 'retain-on-failure',
    locale: 'zh-CN',
  },
  projects: [{ name: 'chromium', use: { ...devices['Desktop Chrome'] } }],
  webServer: [
    {
      // 后端：uvicorn 工厂模式（默认库 ~/.vulnhound/vulnhound.db；须在仓库根执行 uv）
      command: 'uv run uvicorn vulnhound.api.app:create_app --factory --port 8000',
      url: 'http://localhost:8000/scans',
      cwd: REPO,
      reuseExistingServer: !process.env.CI,
      timeout: 120_000,
    },
    {
      // 前端：vite dev（:5173 代理 API 前缀 → :8000）
      command: 'npm run dev',
      url: 'http://localhost:5173/',
      reuseExistingServer: !process.env.CI,
      timeout: 120_000,
    },
  ],
})
