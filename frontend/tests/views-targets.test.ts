/**
 * Task 5（E 线）视图冒烟 + ApprovalCard 提交流：
 * Targets / Authorize / Approvals / ScanNew 渲染与关键交互，
 * fetch 全部走 client.ts 同源封装（stub global fetch）。
 */
import { flushPromises, mount } from '@vue/test-utils'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import type { Component } from 'vue'
import ApprovalCard from '../src/components/ApprovalCard.vue'
import Approvals from '../src/views/Approvals.vue'
import Authorize from '../src/views/Authorize.vue'
import ScanNew from '../src/views/ScanNew.vue'
import Targets from '../src/views/Targets.vue'
import { createAppRouter } from '../src/router'

/* ===== 测试夹具（与后端 pydantic 契约一一对应） ===== */

const CHECKS = [
  { id: 'sensitive-files', name: '敏感信息泄露（.git/.env/备份）', severity: 'medium', applies_to: ['url'], destructive: false, enabled: true },
  { id: 'sqli-error', name: 'SQL 注入 · 报错型', severity: 'high', applies_to: ['query', 'form'], destructive: false, enabled: true },
  { id: 'sqli-blind-time', name: 'SQL 注入 · 时间盲注', severity: 'high', applies_to: ['query', 'form'], destructive: false, enabled: true },
  { id: 'xss-reflected', name: 'XSS · 反射型', severity: 'high', applies_to: ['query', 'form'], destructive: false, enabled: true },
  { id: 'cmd-injection', name: '命令注入', severity: 'high', applies_to: ['query', 'form'], destructive: false, enabled: true },
  { id: 'file-inclusion', name: '文件包含 LFI', severity: 'high', applies_to: ['query'], destructive: false, enabled: true },
  { id: 'file-upload', name: '文件上传', severity: 'high', applies_to: ['upload'], destructive: true, enabled: true },
]

const TARGETS = [
  { url: 'http://localhost:8080/', connection_status: 'connected', auth_status: 'authorized', expires_at: '2026-10-31T00:00:00Z' },
  { url: 'http://192.168.1.20:9001/', connection_status: 'unknown', auth_status: 'unauthorized', expires_at: null },
  { url: 'https://demo.example.com/', connection_status: 'error', auth_status: 'unauthorized', expires_at: null },
]

const AUTHZ = [
  {
    target_pattern: 'http://localhost:8080/*',
    scope: { exclude_paths: [], max_rate: 5 },
    allowed_check_ids: ['sensitive-files', 'sqli-error', 'sqli-blind-time', 'xss-reflected', 'cmd-injection'],
    expires_at: '2026-10-31T00:00:00Z',
    approved_by: 'api:yangkun',
    notes: null,
  },
]

const SCANS = [
  { scan_id: 'b7d1e9', target: 'http://localhost:8080/', state: 'awaiting_approval', phase: null, findings_summary: {}, progress: {} },
  { scan_id: 'a3f8c2', target: 'http://localhost:8080/', state: 'running', phase: 'detect', findings_summary: {}, progress: { requests_sent: 37 } },
  { scan_id: 'c9a4f3', target: 'http://192.168.1.20:9001/', state: 'completed', phase: 'report', findings_summary: {}, progress: {} },
]

const APPROVAL_B7 = {
  request: {
    target: 'http://localhost:8080/',
    scope: { exclude_paths: [], max_rate: 5 },
    requested_check_ids: ['file-upload'],
    expires_options: [7, 30, 90],
  },
}

function jsonResponse(data: unknown, status = 200) {
  return new Response(JSON.stringify(data), { status, headers: { 'Content-Type': 'application/json' } })
}

/** 按 `METHOD /path` 分发的 fetch stub；未命中路由返回 404（便于发现意外请求） */
function stubFetch(routes: Record<string, unknown>) {
  return vi.fn((input: string | URL | Request, init?: RequestInit) => {
    const url = String(input)
    const method = (init?.method ?? 'GET').toUpperCase()
    const key = `${method} ${url}`
    if (!(key in routes)) return Promise.resolve(jsonResponse({ detail: `no route: ${key}` }, 404))
    const v = routes[key]
    return Promise.resolve(jsonResponse(typeof v === 'function' ? v() : v))
  })
}

function callsOf(fetchMock: ReturnType<typeof stubFetch>, method: string, urlPart: string) {
  return fetchMock.mock.calls.filter(([u, init]) => {
    const m = ((init as RequestInit | undefined)?.method ?? 'GET').toUpperCase()
    return m === method && String(u).includes(urlPart)
  })
}

async function mountView(component: Component, path: string) {
  const router = createAppRouter()
  router.push(path)
  await router.isReady()
  const wrapper = mount(component, { global: { plugins: [router] } })
  await flushPromises()
  return { wrapper, router }
}

function checked(input: Element | undefined): boolean {
  return (input as HTMLInputElement | undefined)?.checked ?? false
}

beforeEach(() => {
  localStorage.clear()
})

afterEach(() => {
  vi.unstubAllGlobals()
})

/* ===== Targets.vue ===== */

describe('Targets 页', () => {
  it('渲染：步骤条 + 添加表单 + 目标表（连接/授权徽章）+ 授权记录表（撤销）', async () => {
    const fetchMock = stubFetch({ 'GET /targets': TARGETS, 'GET /authorizations': AUTHZ })
    vi.stubGlobal('fetch', fetchMock)
    const { wrapper } = await mountView(Targets, '/targets')

    // 4 步步骤条
    expect(wrapper.findAll('.step').map((s) => s.text())).toEqual(['1添加目标', '2测试连接', '3获得授权', '4发起扫描'])
    expect(wrapper.find('input#vh-target-url').exists()).toBe(true)

    // 目标表：3 行，徽章口径 connected→可达 / error→不可达 / unauthorized→未授权
    const rows = wrapper.findAll('tbody tr')
    expect(rows).toHaveLength(4) // 3 目标 + 1 授权记录
    expect(wrapper.find('[data-target="http://localhost:8080/"]').text()).toContain('可达')
    expect(wrapper.find('[data-target="http://localhost:8080/"]').text()).toContain('已授权')
    expect(wrapper.find('[data-target="https://demo.example.com/"]').text()).toContain('不可达')
    expect(wrapper.find('[data-target="http://192.168.1.20:9001/"]').text()).toContain('未授权')

    // 授权记录：pattern + 检测项计数 + 撤销按钮
    const rec = wrapper.find('[data-pattern="http://localhost:8080/*"]')
    expect(rec.exists()).toBe(true)
    expect(rec.text()).toContain('5 项')
    expect(rec.find('[data-act="revoke"]').exists()).toBe(true)
  })

  it('测试连接：POST /targets/probe 并就地展示结论', async () => {
    const fetchMock = stubFetch({
      'GET /targets': [],
      'GET /authorizations': [],
      'POST /targets/probe': { reachable: true, status: 200, latency_ms: 38.2, server: 'nginx/1.24' },
    })
    vi.stubGlobal('fetch', fetchMock)
    const { wrapper } = await mountView(Targets, '/targets')

    await wrapper.find('input#vh-target-url').setValue('http://192.168.1.20:8080/')
    await wrapper.find('[data-act="probe"]').trigger('click')
    await flushPromises()

    const probeCalls = callsOf(fetchMock, 'POST', '/targets/probe')
    expect(probeCalls).toHaveLength(1)
    expect(JSON.parse((probeCalls[0][1] as RequestInit).body as string)).toEqual({ url: 'http://192.168.1.20:8080/' })
    const msg = wrapper.find('.probe-result')
    expect(msg.text()).toContain('可达')
    expect(msg.text()).toContain('200')
    expect(msg.text()).toContain('nginx')
  })

  it('添加并配置授权：携 URL 跳 /targets/authorize', async () => {
    const fetchMock = stubFetch({ 'GET /targets': [], 'GET /authorizations': [] })
    vi.stubGlobal('fetch', fetchMock)
    const { wrapper, router } = await mountView(Targets, '/targets')

    await wrapper.find('input#vh-target-url').setValue('http://192.168.1.20:9001/')
    await wrapper.find('[data-act="add"]').trigger('click')
    await vi.waitFor(() => expect(router.currentRoute.value.path).toBe('/targets/authorize'))
    expect(router.currentRoute.value.query.url).toBe('http://192.168.1.20:9001/')
  })

  it('撤销授权：DELETE /authorizations/{pattern} 后刷新', async () => {
    const fetchMock = stubFetch({
      'GET /targets': TARGETS,
      'GET /authorizations': AUTHZ,
      'DELETE /authorizations/http://localhost:8080/*': { status: 'revoked' },
    })
    vi.stubGlobal('fetch', fetchMock)
    const { wrapper } = await mountView(Targets, '/targets')

    await wrapper.find('[data-act="revoke"]').trigger('click')
    await flushPromises()

    expect(callsOf(fetchMock, 'DELETE', '/authorizations/http://localhost:8080/*')).toHaveLength(1)
    // 撤销成功后重新拉取目标与授权清单
    expect(callsOf(fetchMock, 'GET', '/targets')).toHaveLength(2)
  })
})

/* ===== Authorize.vue ===== */

describe('Authorize 页', () => {
  it('渲染：7 检测项勾选，destructive 红标且默认不勾，其余默认勾选；有效期 7/30/90', async () => {
    const fetchMock = stubFetch({ 'GET /checks': CHECKS })
    vi.stubGlobal('fetch', fetchMock)
    const { wrapper } = await mountView(Authorize, '/targets/authorize?url=http://192.168.1.20:9001/')

    expect(wrapper.find('h3').text()).toContain('http://192.168.1.20:9001/')
    const boxes = wrapper.findAll('[data-check] input[type="checkbox"]')
    expect(boxes).toHaveLength(7)
    expect(checked(boxes.at(6)?.element)).toBe(false) // file-upload 默认不勾
    for (let i = 0; i < 6; i++) expect(checked(boxes.at(i)?.element)).toBe(true)
    expect(wrapper.find('[data-check="file-upload"]').text()).toContain('⚠ destructive')

    const options = wrapper.findAll('[data-ttl] option')
    expect(options.map((o) => o.text())).toEqual(['30 天', '7 天', '90 天'])
  })

  it('保存并继续：POST /authorizations（origin+/* pattern · 显式清单 · ISO 到期）→ /scans/new', async () => {
    const fetchMock = stubFetch({ 'GET /checks': CHECKS, 'POST /authorizations': { status: 'created' } })
    vi.stubGlobal('fetch', fetchMock)
    const { wrapper, router } = await mountView(Authorize, '/targets/authorize?url=http://192.168.1.20:9001/')

    // happy-dom 的 select setValue 须传字符串（数字会失配选项 → v-model 得 undefined）
    await wrapper.find('[data-ttl]').setValue('7')
    await wrapper.find('[data-act="save"]').trigger('click')
    await flushPromises()

    const posts = callsOf(fetchMock, 'POST', '/authorizations')
    expect(posts).toHaveLength(1)
    const body = JSON.parse((posts[0][1] as RequestInit).body as string)
    expect(body.target_pattern).toBe('http://192.168.1.20:9001/*')
    expect(body.allowed_check_ids).toEqual(['sensitive-files', 'sqli-error', 'sqli-blind-time', 'xss-reflected', 'cmd-injection', 'file-inclusion'])
    expect(body.scope).toEqual({ exclude_paths: [], max_rate: 5 })
    expect(body.approved_by).toBe('panel:local')
    const expires = Date.parse(body.expires_at)
    expect(expires).toBeGreaterThan(Date.now() + 6 * 86_400_000)
    expect(expires).toBeLessThan(Date.now() + 8 * 86_400_000)
    await vi.waitFor(() => expect(router.currentRoute.value.path).toBe('/scans/new'))
  })

  it('稍后再说：回 /targets 不发写请求', async () => {
    const fetchMock = stubFetch({ 'GET /checks': CHECKS })
    vi.stubGlobal('fetch', fetchMock)
    const { wrapper, router } = await mountView(Authorize, '/targets/authorize')

    await wrapper.find('[data-act="later"]').trigger('click')
    await vi.waitFor(() => expect(router.currentRoute.value.path).toBe('/targets'))
    expect(callsOf(fetchMock, 'POST', '/authorizations')).toHaveLength(0)
  })
})

/* ===== ScanNew.vue ===== */

describe('ScanNew 页', () => {
  it('渲染：已授权目标预选，未授权标「将触发审批」；检测项默认全量；CI 关', async () => {
    const fetchMock = stubFetch({ 'GET /targets': TARGETS, 'GET /checks': CHECKS })
    vi.stubGlobal('fetch', fetchMock)
    const { wrapper } = await mountView(ScanNew, '/scans/new')

    const authorized = wrapper.find('[data-target="http://localhost:8080/"] input')
    const unauth = wrapper.find('[data-target="http://192.168.1.20:9001/"] input')
    expect(checked(authorized.element)).toBe(true)
    expect(checked(unauth.element)).toBe(false)
    expect(wrapper.find('[data-target="http://192.168.1.20:9001/"]').text()).toContain('将触发审批')

    expect(checked(wrapper.find('[data-all-checks]').element)).toBe(true) // 全量 → checks=null
    expect(wrapper.find('[data-check="file-upload"]').exists()).toBe(false) // 未展开明细
    expect(checked(wrapper.find('[data-ci]').element)).toBe(false)
  })

  it('提交：POST /scans（checks=null 全量）→ 跳扫描详情', async () => {
    const fetchMock = stubFetch({
      'GET /targets': TARGETS,
      'GET /checks': CHECKS,
      'POST /scans': { scan_id: 'a3f8c2', state: 'authorized' },
    })
    vi.stubGlobal('fetch', fetchMock)
    const { wrapper, router } = await mountView(ScanNew, '/scans/new')

    await wrapper.find('[data-act="start"]').trigger('click')
    await flushPromises()

    const posts = callsOf(fetchMock, 'POST', '/scans')
    expect(posts).toHaveLength(1)
    expect(JSON.parse((posts[0][1] as RequestInit).body as string)).toEqual({
      targets: ['http://localhost:8080/'],
      checks: null,
      ci: false,
      max_concurrency: 3,
    })
    await vi.waitFor(() => expect(router.currentRoute.value.path).toBe('/scans/a3f8c2'))
  })

  it('CI 开 + 收窄检测项：提交体带 ci:true 与显式 checks 列表', async () => {
    const fetchMock = stubFetch({
      'GET /targets': TARGETS,
      'GET /checks': CHECKS,
      'POST /scans': { scan_id: 'zz0001', state: 'created' },
    })
    vi.stubGlobal('fetch', fetchMock)
    const { wrapper } = await mountView(ScanNew, '/scans/new')

    await wrapper.find('[data-ci]').setValue(true)
    await wrapper.find('[data-all-checks]').setValue(false) // 展开逐项
    expect(wrapper.find('[data-check="file-upload"]').exists()).toBe(true)
    await wrapper.find('[data-check="file-upload"] input').setValue(false) // 剔除 destructive

    await wrapper.find('[data-act="start"]').trigger('click')
    await flushPromises()

    const body = JSON.parse((callsOf(fetchMock, 'POST', '/scans')[0][1] as RequestInit).body as string)
    expect(body.ci).toBe(true)
    expect(body.checks).toHaveLength(6)
    expect(body.checks).not.toContain('file-upload')
    expect(body.targets).toEqual(['http://localhost:8080/'])
  })
})

/* ===== Approvals.vue + ApprovalCard.vue ===== */

describe('Approvals 页（审批中心）', () => {
  function routes() {
    return {
      'GET /scans': SCANS,
      'GET /checks': CHECKS,
      'GET /scans/b7d1e9/approval': APPROVAL_B7,
    }
  }

  it('只列 awaiting_approval 扫描，徽章计数 1，卡片带 destructive 警标', async () => {
    const fetchMock = stubFetch(routes())
    vi.stubGlobal('fetch', fetchMock)
    const { wrapper } = await mountView(Approvals, '/approvals')

    expect(wrapper.find('[data-page="approvals"]').exists()).toBe(true)
    expect(wrapper.find('.head').text()).toContain('1 待审批')
    expect(wrapper.findAllComponents(ApprovalCard)).toHaveLength(1)
    const card = wrapper.findComponent(ApprovalCard)
    expect(card.props('scanId')).toBe('b7d1e9')
    expect(card.text()).toContain('file-upload')
    expect(card.text()).toContain('destructive')
    // 非待审批扫描不产生审批单请求
    expect(fetchMock.mock.calls.some(([u]) => String(u).includes('/scans/a3f8c2/approval'))).toBe(false)
  })

  it('批准流：ApprovalCard 勾选+ttl → POST approve → 卡片移除出空态', async () => {
    const fetchMock = stubFetch({ ...routes(), 'POST /scans/b7d1e9/approve': { scan_id: 'b7d1e9', state: 'running' } })
    vi.stubGlobal('fetch', fetchMock)
    const { wrapper } = await mountView(Approvals, '/approvals')

    await wrapper.find('[data-ttl]').setValue('90')
    await wrapper.find('[data-act="approve"]').trigger('click')
    await flushPromises()

    const posts = callsOf(fetchMock, 'POST', '/scans/b7d1e9/approve')
    expect(posts).toHaveLength(1)
    expect(JSON.parse((posts[0][1] as RequestInit).body as string)).toEqual({
      approved: true,
      approved_check_ids: ['file-upload'],
      ttl_days: 90,
    })
    // 决策后列表移除 → 空态
    expect(wrapper.findAllComponents(ApprovalCard)).toHaveLength(0)
    expect(wrapper.text()).toContain('暂无待审批项')
  })
})

describe('ApprovalCard 组件（可复用·供 ScanDetail 内嵌）', () => {
  const PROPS = {
    scanId: 'b7d1e9',
    approval: APPROVAL_B7,
    checks: CHECKS,
  }

  it('拒绝流：POST approve approved:false 空 清单，emit decided(approved:false)', async () => {
    const fetchMock = stubFetch({ 'POST /scans/b7d1e9/approve': { scan_id: 'b7d1e9', state: 'rejected' } })
    vi.stubGlobal('fetch', fetchMock)
    const wrapper = mount(ApprovalCard, { props: PROPS })

    await wrapper.find('[data-act="reject"]').trigger('click')
    await flushPromises()

    expect(JSON.parse((callsOf(fetchMock, 'POST', 'approve')[0][1] as RequestInit).body as string)).toEqual({
      approved: false,
      approved_check_ids: [],
      ttl_days: 30, // expires_options 含 30 → 缺省 30
    })
    expect(wrapper.emitted('decided')!.at(-1)).toEqual([{ scanId: 'b7d1e9', approved: false }])
  })

  it('全不勾时批准钮禁用（不可空批）', async () => {
    stubFetch({ 'POST /scans/b7d1e9/approve': { scan_id: 'b7d1e9', state: 'running' } })
    const wrapper = mount(ApprovalCard, { props: PROPS })

    await wrapper.find('[data-check="file-upload"] input').setValue(false)
    expect((wrapper.find('[data-act="approve"]').element as HTMLButtonElement).disabled).toBe(true)
  })
})
