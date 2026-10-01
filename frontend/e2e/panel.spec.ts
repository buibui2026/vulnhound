import { expect, test } from '@playwright/test'

/**
 * 面板全流程 E2E（Task 9 ③）：真 DVWA 靶场（:8080）上走通
 * 目标录入 → 连接测试 → 授权 → 发起 → 审批中心批准 → SSE 推进 →
 * 详情页 findings → 报告页检测项。
 *
 * 审批触发方式：授权走 localhost:8080（练习授权页），发起扫描用
 * 127.0.0.1:8080（同一 DVWA 的未授权主机变体）→ 停在 awaiting_approval。
 * 幂等：跑前先撤销 127.0.0.1 的历史授权（本地共享库 ~/.vulnhound）。
 */

const DVWA = 'http://localhost:8080/'
const DVWA_ALT = 'http://127.0.0.1:8080/' // 未授权变体：触发审批回路
const ALT_PATTERN = 'http://127.0.0.1:8080/*'

test('面板全流程：目标→连接→授权→发起→审批→SSE→详情→报告', async ({ page }) => {
  test.setTimeout(240_000)

  // ① 打开面板：未配 VH_PANEL_USER → 免登录直进；侧栏四组导航在位
  await page.goto('/')
  await expect(page).toHaveURL(/\/targets$/)
  await expect(page.locator('.sidebar .logo')).toContainText('VulnHound')
  await expect(page.locator('.hint:has-text("加载中…")')).toHaveCount(0) // 目标/授权表就绪

  // 幂等前置：撤销 127.0.0.1 历史授权（否则二次运行不再触发审批）
  const staleAuthz = page.locator(`[data-pattern="${ALT_PATTERN}"]`)
  if (await staleAuthz.count()) {
    await staleAuthz.locator('[data-act="revoke"]').click()
    await expect(staleAuthz).toHaveCount(0)
  }

  // ② 添加目标 + 测试连接（POST /targets/probe · trace 留痕）
  await page.fill('#vh-target-url', DVWA)
  await page.click('[data-act="probe"]')
  await expect(page.locator('.probe-result.ok')).toContainText('可达')

  // ③ 授权：添加并配置授权 → 检测项目录加载（默认勾选非 destructive）→ 保存并继续
  await page.click('[data-act="add"]')
  await expect(page).toHaveURL(/\/targets\/authorize/)
  await expect(page.locator('[data-check="sensitive-files"]')).toBeVisible()
  await expect(page.locator('[data-check="file-upload"] .destructive')).toBeVisible()
  await page.click('[data-act="save"]')
  await expect(page).toHaveURL(/\/scans\/new/)

  // ④ 发起扫描：携未授权变体进发起页，仅保留该目标 + 仅勾 sensitive-files
  await page.goto(`/scans/new?url=${encodeURIComponent(DVWA_ALT)}`)
  const altRow = page.locator(`.field [data-target="${DVWA_ALT}"]`)
  if (await altRow.count()) {
    await altRow.locator('input').check() // 历史运行遗留的目标行确保选中
  }
  // 其余目标全部取消（已授权的 localhost 预选等）——只扫未授权变体
  const others = page.locator(`.field [data-target]:not([data-target="${DVWA_ALT}"]) input`)
  for (const box of await others.all()) await box.uncheck()
  // 检测项：取消「按授权清单全量执行」，仅保留 sensitive-files（快速且非破坏）
  await page.uncheck('[data-all-checks]')
  await expect(page.locator('[data-check="sensitive-files"]')).toBeVisible()
  for (const row of await page.locator('.field [data-check]').all()) {
    if ((await row.getAttribute('data-check')) !== 'sensitive-files') {
      await row.locator('input').uncheck()
    }
  }
  await page.click('[data-act="start"]')
  await expect(page).toHaveURL(/\/scans\/(?!new\/?$)[^/?]+$/) // 排除 /scans/new（含带查询串）
  const scanId = new URL(page.url()).pathname.split('/').pop()!

  // ⑤ 未授权目标 → awaiting_approval（安全门）
  await expect(page.locator('.detail-head .badge')).toContainText('awaiting_approval')

  // ⑥ 审批中心：侧栏进入，批准该扫描（human-in-loop）
  await page.click('.sidebar nav a:has-text("审批中心")')
  await expect(page).toHaveURL(/\/approvals$/)
  const card = page.locator(`.approval-card[data-scan="${scanId}"]`)
  await expect(card).toBeVisible()
  await card.locator('[data-act="approve"]').click()
  await expect(card).toHaveCount(0) // 决策生效 → 从待审批列表移除

  // ⑦ 详情页等待 SSE 推进到终态：completed（真扫描，预算给足）
  await page.goto(`/scans/${scanId}`)
  await expect(page.locator('.detail-head .badge')).toContainText('completed', {
    timeout: 180_000,
  })
  await expect(page.locator('.meta-text')).toContainText(/SSE 已(连接|结束)/)

  // ⑧ 详情页：执行时间线 + findings 卡（GET /scans/{id}/findings）+ trace 留痕
  await expect(page.locator('h3', { hasText: '执行时间线' })).toBeVisible()
  await expect(page.locator('h3', { hasText: 'Findings（' })).toBeVisible()
  await expect(page.locator('.findings-table')).toBeVisible()
  await expect(page.locator('h3', { hasText: 'HTTP Trace' })).toBeVisible()

  // ⑨ 报告页：md 渲染（含检测项附录）+ HTML iframe 切换
  await page.goto(`/scans/${scanId}/report`)
  await expect(page.locator('.rep-body')).toBeVisible({ timeout: 30_000 })
  await expect(page.locator('.rep-body')).toContainText('VulnHound 扫描报告')
  await expect(page.locator('.rep-body')).toContainText('检测项')
  await page.click('[role="tab"]:has-text("HTML")')
  await expect(page.locator('.rep-frame')).toBeVisible()
})
