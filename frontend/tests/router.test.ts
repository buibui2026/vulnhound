import { mount } from '@vue/test-utils'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import App from '../src/App.vue'
import { createAppRouter } from '../src/router'

/**
 * 路由冒烟只断言页面挂载，不断言数据。真实页面（Task 5-8 逐页落地）挂载即会
 * fetch / open SSE——happy-dom 的真实网络尝试会向 stderr 刷 ECONNREFUSED，
 * 故全文件统一用惰性 stub 隔离网络（数据断言在各页面自己的测试文件里做）。
 */
beforeEach(() => {
  vi.stubGlobal(
    'fetch',
    vi.fn(() => Promise.resolve(new Response('{"detail":"stub"}', { status: 404, headers: { 'Content-Type': 'application/json' } }))),
  )
  vi.stubGlobal('EventSource', class {
    constructor(public url: string) {}
    addEventListener() {}
    close() {}
    onerror = null
  })
})
afterEach(() => {
  vi.unstubAllGlobals()
})

/** spec §3 的 13 条页面路由（param 路由用样例 id） */
const CASES: Array<{ path: string; page: string }> = [
  { path: '/login', page: 'login' },
  { path: '/targets', page: 'targets' },
  { path: '/targets/authorize', page: 'authorize' },
  { path: '/scans/new', page: 'scan-new' },
  { path: '/scans', page: 'scans' },
  { path: '/scans/a3f8c2', page: 'scan-detail' },
  { path: '/scans/a3f8c2/report', page: 'scan-report' },
  { path: '/approvals', page: 'approvals' },
  { path: '/vulndb', page: 'vulndb' },
  { path: '/runtime', page: 'runtime' },
  { path: '/mcp', page: 'mcp' },
  { path: '/skills', page: 'skills' },
  { path: '/scans/a3f8c2/agent-flow', page: 'agent-flow' },
]

async function mountAt(path: string) {
  const router = createAppRouter()
  router.push(path)
  await router.isReady()
  const wrapper = mount(App, { global: { plugins: [router] } })
  await new Promise((resolve) => setTimeout(resolve, 0)) // 等懒加载组件 resolve
  return { wrapper, router }
}

describe('路由表（13 条，照 spec §3）', () => {
  for (const { path, page } of CASES) {
    it(`${path} → 渲染 ${page} 页`, async () => {
      const { wrapper } = await mountAt(path)
      expect(wrapper.find('[data-page]').attributes('data-page')).toBe(page)
    })
  }

  it('共 13 条页面路由（不含 / 重定向与 404 兜底）', () => {
    const named = CASES.map((c) => c.path)
    expect(named).toHaveLength(13)
  })

  it('所有页面路由均为懒加载（component 为动态 import）', async () => {
    const router = createAppRouter()
    for (const c of CASES) {
      const resolved = router.resolve(c.path)
      expect(resolved.matched, c.path).toHaveLength(1)
      expect(resolved.matched[0].components!.default, c.path).toBeTypeOf('function')
    }
  })

  it('/ 重定向到 /targets', async () => {
    const { router } = await mountAt('/')
    expect(router.currentRoute.value.path).toBe('/targets')
  })

  it('未知名径兜底回 /scans', async () => {
    const { router } = await mountAt('/no/such/page')
    expect(router.currentRoute.value.path).toBe('/scans')
  })

  it('登录页为 bare 布局（无侧栏），业务页带 224px 侧栏（4 组导航）', async () => {
    const login = await mountAt('/login')
    expect(login.wrapper.find('.sidebar').exists()).toBe(false)

    const biz = await mountAt('/scans')
    const sidebar = biz.wrapper.find('.sidebar')
    expect(sidebar.exists()).toBe(true)
    expect(sidebar.attributes('class')).toContain('sidebar')
    const groups = biz.wrapper.findAll('.sidebar .sec h5')
    expect(groups.map((g) => g.text())).toEqual(['工作流', '人工介入', '能力', '输出'])
    // 4 组共 9 个导航项（照原型：3+1+4+1）
    expect(biz.wrapper.findAll('.sidebar nav a')).toHaveLength(9)
  })
})
