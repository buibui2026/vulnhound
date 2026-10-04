/** Task 8（M6-H 线）：MCP / Skills(ZIP 上传) / 报告 三页 + UploadZone / ReportViewer 组件 */
import { flushPromises, mount } from '@vue/test-utils'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import Mcp from '../src/views/Mcp.vue'
import Skills from '../src/views/Skills.vue'
import Report from '../src/views/Report.vue'
import UploadZone from '../src/components/UploadZone.vue'
import ReportViewer from '../src/components/ReportViewer.vue'
import { createAppRouter } from '../src/router'
import { setToken } from '../src/api/client'

function jsonResponse(data: unknown, status = 200) {
  return new Response(JSON.stringify(data), { status, headers: { 'Content-Type': 'application/json' } })
}

function textResponse(text: string, type: 'text/markdown' | 'text/html') {
  return new Response(text, { headers: { 'Content-Type': type } })
}

beforeEach(() => {
  setToken(null)
  localStorage.clear()
})

afterEach(() => {
  vi.unstubAllGlobals()
})

// ====================================================================
// Mcp.vue —— 工具管理（内置+MCP 统一清单 + 启停）+ MCP 注册（信任硬门槛）
// ====================================================================

const MCP_ITEM = {
  name: 'http-probe',
  command: ['npx', '-y', 'http-probe-mcp'],
  status: 'available',
  tool_names: ['http_probe'],
  trusted: true,
}

const TOOL_ITEMS = [
  { name: 'http_request', description: '发起一个 HTTP 请求', permission: 'network', source: 'builtin', enabled: true },
  { name: 'get_sitemap', description: '读取站点地图摘要', permission: 'safe', source: 'builtin', enabled: true },
]

function mcpFetch(items: unknown[] = [MCP_ITEM]) {
  const state = {
    gets: 0, posts: [] as unknown[], deletes: [] as string[], toggles: [] as { url: string; body: unknown }[],
  }
  const fn = vi.fn(async (url: string, init?: RequestInit) => {
    const method = init?.method ?? 'GET'
    if (url === '/tools' && method === 'GET') return jsonResponse(TOOL_ITEMS)
    if (url.startsWith('/tools/') && url.endsWith('/toggle') && method === 'PUT') {
      state.toggles.push({ url, body: JSON.parse(String(init?.body)) })
      return jsonResponse({ name: 'ok', enabled: true })
    }
    if (url === '/mcps' && method === 'GET') {
      state.gets++
      return jsonResponse(items)
    }
    if (url === '/mcps' && method === 'POST') {
      state.posts.push(JSON.parse(String(init?.body)))
      return jsonResponse({ tools: ['nmap_scan'] }, 201)
    }
    if (url.startsWith('/mcps/') && method === 'DELETE') {
      state.deletes.push(url)
      return jsonResponse({ status: 'unmounted' })
    }
    return jsonResponse({ detail: 'not found' }, 404)
  })
  return { fn, state }
}

async function mountMcp(mock: ReturnType<typeof mcpFetch>) {
  vi.stubGlobal('fetch', mock.fn)
  const wrapper = mount(Mcp)
  await flushPromises()
  return wrapper
}

describe('Mcp.vue', () => {
  it('冒烟：工具清单（内置+权限+来源）+ 注册表单（名称/命令/信任勾选）+ 已挂列表', async () => {
    const mock = mcpFetch()
    const wrapper = await mountMcp(mock)

    // 工具清单：名称 / 说明 / 权限徽章 / 来源
    const toolRow = wrapper.find('tr[data-tool="http_request"]')
    expect(toolRow.exists()).toBe(true)
    expect(toolRow.text()).toContain('发起一个 HTTP 请求')
    expect(toolRow.text()).toContain('network')
    expect(toolRow.text()).toContain('内置')
    expect(wrapper.findAll('tbody tr[data-tool]')).toHaveLength(2)

    // 表单三要素
    expect(wrapper.find('input[placeholder="nmap-mcp"]').exists()).toBe(true)
    expect(wrapper.find('input[placeholder="npx -y nmap-mcp-server"]').exists()).toBe(true)
    expect(wrapper.find('.check input[type="checkbox"]').exists()).toBe(true)

    // 已挂 MCP 列表行：名称 / 命令 / 工具 / 状态
    const rows = wrapper.findAll('tbody tr').filter((r) => r.text().includes('http-probe'))
    expect(rows).toHaveLength(1)
    const row = rows[0]
    expect(row.text()).toContain('npx -y http-probe-mcp')
    expect(row.text()).toContain('http_probe')
    expect(row.text()).toContain('已连接')
    expect(row.find('.btn-danger').exists()).toBe(true)
  })

  it('信任确认是硬门槛：未勾选时注册按钮禁用', async () => {
    const wrapper = await mountMcp(mcpFetch())
    await wrapper.find('input[placeholder="nmap-mcp"]').setValue('nmap-mcp')
    await wrapper.find('input[placeholder="npx -y nmap-mcp-server"]').setValue('npx -y nmap-mcp-server')
    const btn = wrapper.find('.btn-primary')
    expect(btn.attributes('disabled')).toBeDefined() // 填齐但未勾信任 → 禁用
    await wrapper.find('.check input[type="checkbox"]').setValue(true)
    expect(wrapper.find('.btn-primary').attributes('disabled')).toBeUndefined()
  })

  it('注册：POST /mcps（命令按空白切分）→ 列表刷新', async () => {
    const mock = mcpFetch()
    const wrapper = await mountMcp(mock)

    await wrapper.find('input[placeholder="nmap-mcp"]').setValue('nmap-mcp')
    await wrapper.find('input[placeholder="npx -y nmap-mcp-server"]').setValue('npx -y nmap-mcp-server')
    await wrapper.find('.check input[type="checkbox"]').setValue(true)
    await wrapper.find('.btn-primary').trigger('click')
    await flushPromises()

    expect(mock.state.posts).toEqual([
      { name: 'nmap-mcp', command: ['npx', '-y', 'nmap-mcp-server'] },
    ])
    expect(mock.state.gets).toBe(2) // 挂载时 + 注册后刷新
  })

  it('工具启停：取消勾选 → PUT /tools/{name}/toggle {enabled:false}', async () => {
    const mock = mcpFetch()
    const wrapper = await mountMcp(mock)

    await wrapper.find('input[data-toggle="http_request"]').setValue(false)
    await flushPromises()

    expect(mock.state.toggles).toEqual([
      { url: '/tools/http_request/toggle', body: { enabled: false } },
    ])
    expect(mock.state.gets).toBe(2) // 切换后重载清单
  })

  it('移除：DELETE /mcps/{name} → 列表刷新', async () => {
    const mock = mcpFetch()
    const wrapper = await mountMcp(mock)

    const row = wrapper.findAll('tbody tr').filter((r) => r.text().includes('http-probe'))[0]
    await row.find('.btn-danger').trigger('click')
    await flushPromises()

    expect(mock.state.deletes).toEqual(['/mcps/http-probe'])
    expect(mock.state.gets).toBe(2)
  })
})

// ====================================================================
// Skills.vue —— ZIP 上传区 + 已装列表
// ====================================================================

const SKILL_ITEM = { name: 'web-false-positive-patterns', description: '常见误报模式（WAF 拦截页·错误页伪装）' }

function skillsFetch(items: unknown[] = [SKILL_ITEM]) {
  const state = { gets: 0, deletes: [] as string[] }
  const fn = vi.fn(async (url: string, init?: RequestInit) => {
    const method = init?.method ?? 'GET'
    if (url === '/skills' && method === 'GET') {
      state.gets++
      return jsonResponse(items)
    }
    if (url.startsWith('/skills/') && method === 'DELETE') {
      state.deletes.push(url)
      return jsonResponse({ status: 'uninstalled' })
    }
    return jsonResponse({ detail: 'not found' }, 404)
  })
  return { fn, state }
}

async function mountSkills(mock: ReturnType<typeof skillsFetch>) {
  vi.stubGlobal('fetch', mock.fn)
  const wrapper = mount(Skills)
  await flushPromises()
  return wrapper
}

describe('Skills.vue', () => {
  it('冒烟：上传区（拖拽/点击）+ 已装列表（名称/描述/挂载/移除）', async () => {
    const wrapper = await mountSkills(skillsFetch())

    expect(wrapper.findComponent(UploadZone).exists()).toBe(true)
    expect(wrapper.find('.upload-zone').exists()).toBe(true)

    const row = wrapper.find('tr[data-skill="web-false-positive-patterns"]')
    expect(row.exists()).toBe(true)
    expect(row.text()).toContain('web-false-positive-patterns')
    expect(row.text()).toContain('常见误报模式')
    expect(row.text()).toContain('按需注入')
    expect(row.find('.btn-danger').exists()).toBe(true)
  })

  it('上传成功事件 → 已装列表刷新', async () => {
    const mock = skillsFetch()
    const wrapper = await mountSkills(mock)
    expect(mock.state.gets).toBe(1)

    wrapper.findComponent(UploadZone).vm.$emit('installed', { name: 'new-skill', description: 'x' })
    await flushPromises()

    expect(wrapper.find('.form-ok').text()).toContain('new-skill')
    expect(mock.state.gets).toBe(2)
  })

  it('移除：DELETE /skills/{name}', async () => {
    const mock = skillsFetch()
    const wrapper = await mountSkills(mock)

    await wrapper.find('tr[data-skill="web-false-positive-patterns"] .btn-danger').trigger('click')
    await flushPromises()

    expect(mock.state.deletes).toEqual(['/skills/web-false-positive-patterns'])
  })
})

// ====================================================================
// UploadZone.vue —— 拖拽高亮 + multipart 上传（FormData + fetch）
// ====================================================================

function zipFile(name = 'web-recon-skills.zip') {
  return new File(['fake-zip-bytes'], name, { type: 'application/zip' })
}

async function mountZone(fetchMock?: ReturnType<typeof vi.fn>) {
  if (fetchMock) vi.stubGlobal('fetch', fetchMock)
  return mount(UploadZone)
}

describe('UploadZone.vue', () => {
  it('拖入高亮 / 拖出还原', async () => {
    const zone = (await mountZone()).find('.upload-zone')
    const dt = { dataTransfer: { types: ['Files'] } }

    await zone.trigger('dragenter', dt)
    expect(zone.classes()).toContain('drag')
    await zone.trigger('dragover', dt) // 不抛错即阻止浏览器默认打开
    expect(zone.classes()).toContain('drag')

    await zone.trigger('dragleave', dt)
    expect(zone.classes()).not.toContain('drag')
  })

  it('drop ZIP → multipart POST /skills（FormData 字段 file）→ 识别结果 + installed 事件', async () => {
    const fetchMock = vi
      .fn()
      .mockResolvedValue(jsonResponse({ status: 'installed', skill: SKILL_ITEM }, 201))
    const wrapper = await mountZone(fetchMock)

    await wrapper.find('.upload-zone').trigger('drop', { dataTransfer: { files: [zipFile()] } })
    await flushPromises()

    expect(fetchMock).toHaveBeenCalledTimes(1)
    const [url, init] = fetchMock.mock.calls[0] as [string, RequestInit]
    expect(url).toBe('/skills')
    expect(init.method).toBe('POST')
    expect(init.headers).toEqual({}) // multipart 不手动设 Content-Type（boundary 由浏览器生成）
    expect(init.body).toBeInstanceOf(FormData)
    expect((init.body as FormData).get('file')).toBeInstanceOf(File)
    expect(((init.body as FormData).get('file') as File).name).toBe('web-recon-skills.zip')

    const ok = wrapper.find('.upload-ok')
    expect(ok.exists()).toBe(true)
    expect(ok.text()).toContain('web-false-positive-patterns')
    expect(wrapper.find('.upload-err').exists()).toBe(false)
    expect(wrapper.emitted('installed')).toEqual([[SKILL_ITEM]])
  })

  it('非 ZIP 文件本地拒绝（不发请求）', async () => {
    const fetchMock = vi.fn()
    const wrapper = await mountZone(fetchMock)

    await wrapper
      .find('.upload-zone')
      .trigger('drop', { dataTransfer: { files: [new File(['x'], 'skill.txt', { type: 'text/plain' })] } })
    await flushPromises()

    expect(fetchMock).not.toHaveBeenCalled()
    expect(wrapper.find('.upload-err').text()).toContain('仅支持 .zip')
  })

  it('服务端校验失败（422 detail）展示原因', async () => {
    const fetchMock = vi.fn().mockResolvedValue(jsonResponse({ detail: 'ZIP 中未找到 SKILL.md' }, 422))
    const wrapper = await mountZone(fetchMock)

    await wrapper.find('.upload-zone').trigger('drop', { dataTransfer: { files: [zipFile()] } })
    await flushPromises()

    expect(wrapper.find('.upload-err').text()).toContain('ZIP 中未找到 SKILL.md')
    expect(wrapper.find('.upload-ok').exists()).toBe(false)
    expect(wrapper.emitted('installed')).toBeUndefined()
  })
})

// ====================================================================
// ReportViewer.vue —— md 渲染（marked+DOMPurify）与 html iframe
// ====================================================================

describe('ReportViewer.vue', () => {
  // 注：DOMPurify 在 happy-dom 下不可用（节点/属性剥除行为失真，浏览器正常）——
  // ① 用真实管线断言 marked 渲染；② 用 mock 断言"注入路径唯一经 renderMarkdown"的消毒接线契约。
  // 另外 happy-dom 下 DOMPurify 会剥掉首个元素的标签（内容保留），断言的标题不放在 fixture 首位。
  it('md：marked 真实管线渲染进 rep-body', () => {
    const md = '目标 http://t/ · 2026-10-01\n\n# 扫描报告\n\n**加粗**段落\n'
    const wrapper = mount(ReportViewer, { props: { format: 'md', content: md } })

    expect(wrapper.find('.rep-body').exists()).toBe(true)
    expect(wrapper.find('.rep-body h1').text()).toBe('扫描报告')
    expect(wrapper.find('.rep-body strong').text()).toBe('加粗')
    expect(wrapper.find('.rep-body a').attributes('href')).toBe('http://t/')
    expect(wrapper.find('iframe').exists()).toBe(false)
  })

  it('md：v-html 注入唯一出口是 renderMarkdown（含 <script> 的原文不直接进 DOM）', async () => {
    vi.doMock('../src/lib/markdown', () => ({
      renderMarkdown: (md: string) => `<p>SAFE&lt;script&gt;(${md.trim().length})</p>`,
    }))
    try {
      vi.resetModules()
      const { default: ReportViewerFresh } = await import('../src/components/ReportViewer.vue')
      const wrapper = mount(ReportViewerFresh, {
        props: { format: 'md', content: '# x\n\n<script>alert(1)</script>' },
      })
      // rep-body 内容 = renderMarkdown 返回值本身；组件不经第二条路径注入原始 md
      expect(wrapper.find('.rep-body p').text()).toBe('SAFE<script>(30)')
      expect(wrapper.html()).not.toContain('alert(1)')
    } finally {
      vi.doUnmock('../src/lib/markdown')
      vi.resetModules()
    }
  })

  it('html：iframe srcdoc 承载（不注入面板 DOM）', () => {
    const html = '<html><body><h1>HTML 报告</h1></body></html>'
    const wrapper = mount(ReportViewer, { props: { format: 'html', content: html } })

    const frame = wrapper.find('iframe')
    expect(frame.exists()).toBe(true)
    expect(frame.attributes('srcdoc')).toContain('<h1>HTML 报告</h1>')
    expect(frame.attributes('sandbox')).toBeDefined()
    expect(wrapper.find('.rep-body').exists()).toBe(false)
  })

  it('空内容/加载中占位', () => {
    const empty = mount(ReportViewer, { props: { format: 'md', content: '' } })
    expect(empty.find('.rv-empty').exists()).toBe(true)

    const loading = mount(ReportViewer, { props: { format: 'md', content: '', loading: true } })
    expect(loading.find('.rv-state').text()).toContain('报告生成中')
  })
})

// ====================================================================
// Report.vue —— md/html 切换 + 下载入口（走真实路由取 :id）
// ====================================================================

/** 首段非标题：避开 happy-dom 下 DOMPurify 剥首个元素标签的环境怪癖（见 ReportViewer 用例注） */
const MD_BODY = '目标 http://192.168.1.20:9001/ · 2026-10-01\n\n# VulnHound 扫描报告\n\n## 风险总览\n'
const HTML_BODY = '<html><body><h1>HTML 报告</h1></body></html>'

function reportFetch() {
  const state = { urls: [] as string[] }
  const fn = vi.fn(async (url: string) => {
    state.urls.push(url)
    if (url.includes('format=html')) return textResponse(HTML_BODY, 'text/html')
    if (url.includes('format=md')) return textResponse(MD_BODY, 'text/markdown')
    return jsonResponse({ detail: '扫描不存在' }, 404)
  })
  return { fn, state }
}

async function mountReportAt(path: string, mock: ReturnType<typeof reportFetch>) {
  vi.stubGlobal('fetch', mock.fn)
  const router = createAppRouter()
  router.push(path)
  await router.isReady()
  const wrapper = mount(Report, { global: { plugins: [router] } })
  await flushPromises()
  return wrapper
}

describe('Report.vue', () => {
  it('默认 md：GET /scans/{id}/report?format=md → 渲染报告标题与正文 + 下载按钮', async () => {
    const mock = reportFetch()
    const wrapper = await mountReportAt('/scans/c9a4f3/report', mock)

    // 页面并行拉 report/trace/findings——报告本体 URL 只请求一次且为 md
    const reportUrls = mock.state.urls.filter((u) => u.includes('/report'))
    expect(reportUrls).toEqual(['/scans/c9a4f3/report?format=md'])
    expect(wrapper.find('[data-page="scan-report"]').exists()).toBe(true)
    expect(wrapper.find('.page-title').text()).toContain('c9a4f3')
    expect(wrapper.find('.rep-body h1').text()).toBe('VulnHound 扫描报告')
    const dl = wrapper.find('.rep-head .btn-secondary')
    expect(dl.exists()).toBe(true)
    expect(dl.attributes('disabled')).toBeUndefined() // 内容就绪即可下载
  })

  it('切换 HTML：重新请求 format=html → iframe srcdoc 呈现', async () => {
    const mock = reportFetch()
    const wrapper = await mountReportAt('/scans/c9a4f3/report', mock)

    const tabs = wrapper.findAll('.vb-tabs button')
    expect(tabs).toHaveLength(2)
    await tabs[0].trigger('click') // 已在 md → 不重复请求
    expect(mock.state.urls.filter((u) => u.includes('/report'))).toHaveLength(1)

    await tabs[1].trigger('click') // 切 HTML → 重取
    await flushPromises()

    expect(mock.state.urls.filter((u) => u.includes('/report'))).toEqual([
      '/scans/c9a4f3/report?format=md',
      '/scans/c9a4f3/report?format=html',
    ])
    const frame = wrapper.find('iframe')
    expect(frame.exists()).toBe(true)
    expect(frame.attributes('srcdoc')).toContain('HTML 报告')
  })

  it('定向复测卡：待确认默认勾选 → POST /scans/{id}/retest → 跳扫描详情', async () => {
    const FINDINGS = [
      { id: 'f-1', scan_id: 'c9a4f3', check_id: 'sqli-error', entry_id: 'e1', severity: 'high', status: 'needs_review', triage_reason: null },
      { id: 'f-2', scan_id: 'c9a4f3', check_id: 'xss-reflected', entry_id: 'e2', severity: 'high', status: 'confirmed', triage_reason: '已确认' },
      { id: 'f-3', scan_id: 'c9a4f3', check_id: 'cmd-injection', entry_id: 'e3', severity: 'high', status: 'verified', triage_reason: null },
    ]
    const state = { posts: [] as unknown[] }
    const fn = vi.fn(async (url: string, init?: RequestInit) => {
      const method = (init?.method ?? 'GET').toUpperCase()
      if (url === '/scans/c9a4f3/retest' && method === 'POST') {
        state.posts.push(JSON.parse(String(init?.body)))
        return jsonResponse({ scan_id: 'c9a4f3', state: 'retesting' }, 202)
      }
      if (url.includes('format=html')) return textResponse(HTML_BODY, 'text/html')
      if (url.includes('format=md')) return textResponse(MD_BODY, 'text/markdown')
      if (url === '/scans/c9a4f3/findings') return jsonResponse(FINDINGS)
      if (url === '/scans/c9a4f3/trace') return jsonResponse({ scan_id: 'c9a4f3', events: [], http_traces: [] })
      return jsonResponse({ detail: 'not found' }, 404)
    })
    vi.stubGlobal('fetch', fn)
    const router = createAppRouter()
    router.push('/scans/c9a4f3/report')
    await router.isReady()
    const wrapper = mount(Report, { global: { plugins: [router] } })
    await flushPromises()

    const card = wrapper.find('[data-section="retest"]')
    expect(card.exists()).toBe(true)
    expect(card.find('h3').text()).toContain('勾选 2/3') // needs_review + verified 默认勾，confirmed 不勾
    expect(card.find('[data-retest-check="f-1"]').element.checked).toBe(true)
    expect(card.find('[data-retest-check="f-2"]').element.checked).toBe(false)
    expect(card.find('[data-retest-check="f-3"]').element.checked).toBe(true)

    // 取消勾选 f-3 后提交：只带 f-1
    await card.find('[data-retest-check="f-3"]').setValue(false)
    await card.find('[data-action="start-retest"]').trigger('click')
    await flushPromises()

    expect(state.posts).toEqual([{ finding_ids: ['f-1'] }])
    await vi.waitFor(() => expect(router.currentRoute.value.path).toBe('/scans/c9a4f3'))
  })

  it('报告不存在（404 detail）展示错误', async () => {
    const fn = vi.fn(async () => jsonResponse({ detail: '扫描不存在' }, 404))
    const wrapper = await mountReportAt('/scans/nope/report', { fn, state: { urls: [] } })

    expect(wrapper.find('.rep-error').text()).toContain('扫描不存在')
    expect(wrapper.find('.rep-body').exists()).toBe(false)
  })
})

// ====================================================================
// ReportCenter.vue —— 报告中心（目标过滤 + 点选报告）
// ====================================================================

import ReportCenter from '../src/views/ReportCenter.vue'

describe('ReportCenter.vue', () => {
  const SCANS = [
    { scan_id: 'c1', target: 'http://127.0.0.1:8080/', state: 'completed', phase: null,
      findings_summary: { confirmed: 3, needs_review: 1 }, progress: { requests_sent: 120 },
      created_at: '2026-10-01T10:00:00Z', updated_at: '2026-10-01T10:01:38Z' }, // 1分38秒
    { scan_id: 'c2', target: 'http://localhost:8080/', state: 'completed', phase: null,
      findings_summary: {}, progress: { requests_sent: 40 },
      created_at: '2026-10-01T11:00:00Z', updated_at: '2026-10-01T11:00:45Z' }, // 45秒
    { scan_id: 'f1', target: 'http://127.0.0.1:8080/', state: 'failed', phase: null,
      findings_summary: { verified: 2 }, progress: { requests_sent: 80 },
      created_at: '2026-10-01T12:00:00Z', updated_at: '2026-10-01T12:02:05Z' },
    { scan_id: 'r1', target: 'http://127.0.0.1:8080/', state: 'running', phase: 'detect',
      findings_summary: {}, progress: {}, created_at: '2026-10-01T13:00:00Z' },
  ]

  async function mountCenter() {
    const fn = vi.fn(async (url: string) =>
      url === '/scans' ? jsonResponse(SCANS) : jsonResponse({ detail: 'x' }, 404))
    vi.stubGlobal('fetch', fn)
    const router = createAppRouter()
    router.push('/reports')
    await router.isReady()
    const wrapper = mount(ReportCenter, { global: { plugins: [router] } })
    await flushPromises()
    return { wrapper, router }
  }

  it('仅列出已完成扫描；行含目标/findings 徽章/时间/查看报告', async () => {
    const { wrapper } = await mountCenter()
    const rows = wrapper.findAll('tbody tr[data-report]')
    expect(rows.map((r) => r.attributes('data-report'))).toEqual(['c1', 'c2']) // f1 failed、r1 running 默认排除
    const c1 = wrapper.find('[data-report="c1"]')
    expect(c1.text()).toContain('confirmed × 3')
    expect(c1.text()).toContain('needs_review × 1')
    expect(c1.text()).toContain('10-')
    expect(c1.find('td.dur').text()).toBe('1分38秒') // 运行时长列
    expect(wrapper.find('[data-report="c2"] td.dur').text()).toBe('45秒')
    expect(wrapper.find('[data-report="c2"]').text()).toContain('无发现')
  })

  it('目标过滤：只看所选目标的报告', async () => {
    const { wrapper } = await mountCenter()
    await wrapper.find('[data-filter="target"]').setValue('http://localhost:8080/')
    expect(wrapper.findAll('tbody tr[data-report]').map((r) => r.attributes('data-report')))
      .toEqual(['c2'])
  })

  it('删除：confirm 后 DELETE /scans/{id} 并刷新列表', async () => {
    const fn = vi.fn(async (url: string, init?: RequestInit) => {
      const method = (init?.method ?? 'GET').toUpperCase()
      if (url === '/scans' && method === 'GET') return jsonResponse(SCANS)
      if (url === '/scans/c1' && method === 'DELETE') return jsonResponse({ status: 'deleted' })
      return jsonResponse({ detail: 'x' }, 404)
    })
    vi.stubGlobal('fetch', fn)
    vi.stubGlobal('confirm', () => true)
    const router = createAppRouter()
    router.push('/reports')
    await router.isReady()
    const wrapper = mount(ReportCenter, { global: { plugins: [router] } })
    await flushPromises()

    await wrapper.find('[data-del="c1"]').trigger('click')
    await flushPromises()
    const delCall = fn.mock.calls.find((c) => c[0] === '/scans/c1')
    expect(delCall?.[1].method).toBe('DELETE')
  })

  it('放开"仅已完成"后 failed 也入列；点行进报告页', async () => {
    const { wrapper, router } = await mountCenter()
    await wrapper.find('[data-filter="completed-only"]').setValue(false)
    const ids = wrapper.findAll('tbody tr[data-report]').map((r) => r.attributes('data-report'))
    expect(ids).toContain('f1')

    await wrapper.find('[data-report="f1"]').trigger('click')
    await vi.waitFor(() => expect(router.currentRoute.value.path).toBe('/scans/f1/report'))
  })
})
