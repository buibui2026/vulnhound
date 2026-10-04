import { flushPromises, mount } from '@vue/test-utils'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import VulnDb from '../src/views/VulnDb.vue'
import Runtime from '../src/views/Runtime.vue'
import AgentFlow from '../src/components/AgentFlow.vue'
import { agentEventsUrl, getAgentEvents, type AgentEvent, type AgentEventType } from '../src/api/agent-events'
import { createAppRouter } from '../src/router'

/* ---------------- 测试工具 ---------------- */

function jsonResponse(data: unknown, status = 200): Response {
  return new Response(JSON.stringify(data), { status, headers: { 'Content-Type': 'application/json' } })
}

/** 只放行 url 前缀的 fetch stub，其余 404（防串扰） */
function fetchFor(url: string, data: unknown): ReturnType<typeof vi.fn> {
  return vi.fn((input: RequestInfo | URL) => {
    const u = String(input)
    return Promise.resolve(u.startsWith(url) ? jsonResponse(data) : jsonResponse({ detail: `unexpected ${u}` }, 404))
  })
}

function ev(partial: Partial<AgentEvent> & { id: string; seq: number; event_type: AgentEventType }): AgentEvent {
  return { scan_id: 's1', role: 'recon', ts: '2026-10-01T14:02:41+08:00', payload: {}, ...partial }
}

beforeEach(() => {
  localStorage.clear()
})

afterEach(() => {
  vi.unstubAllGlobals()
})

/* ---------------- VulnDb（GET /checks 目录 + 启停） ---------------- */

const CHECKS = [
  { id: 'sensitive-files', name: '敏感信息泄露（.git/.env/备份）', severity: 'medium', applies_to: ['url'], destructive: false, enabled: true },
  { id: 'sqli-error', name: 'SQL 注入 · 报错型', severity: 'high', applies_to: ['query', 'form'], destructive: false, enabled: true },
  { id: 'sqli-blind-time', name: 'SQL 注入 · 时间盲注', severity: 'high', applies_to: ['query', 'form'], destructive: false, enabled: true },
  { id: 'xss-reflected', name: 'XSS · 反射型', severity: 'high', applies_to: ['query', 'form'], destructive: false, enabled: true },
  { id: 'cmd-injection', name: '命令注入', severity: 'high', applies_to: ['query', 'form'], destructive: false, enabled: true },
  { id: 'file-inclusion', name: '文件包含 LFI', severity: 'high', applies_to: ['query'], destructive: false, enabled: true },
  { id: 'file-upload', name: '文件上传', severity: 'high', applies_to: ['upload'], destructive: true, enabled: true },
]

async function mountVulnDb() {
  const fetchMock = fetchFor('/checks', CHECKS)
  vi.stubGlobal('fetch', fetchMock)
  const wrapper = mount(VulnDb)
  await flushPromises()
  return { wrapper, fetchMock }
}

describe('VulnDb 漏洞库页', () => {
  it('渲染 7 检测项：请求 GET /checks，含 id/严重度色标/适用入口/验证器', async () => {
    const { wrapper, fetchMock } = await mountVulnDb()
    expect(fetchMock).toHaveBeenCalledTimes(1)
    expect(String(fetchMock.mock.calls[0][0])).toBe('/checks')

    const rows = wrapper.findAll('tbody tr:not(.detail-row)')
    expect(rows).toHaveLength(7)

    const sqli = wrapper.find('[data-check="sqli-error"]')
    expect(sqli.text()).toContain('SQL 注入 · 报错型')
    expect(sqli.text()).toContain('sqli-error')
    expect(sqli.find('.sev-high').text()).toBe('high')
    expect(sqli.find('.applies').text()).toBe('query / form')
    expect(sqli.find('.verifier').text()).toBe('永真永假差分')

    expect(wrapper.find('[data-check="sensitive-files"] .sev-medium').text()).toBe('medium')
  })

  it('file-upload 行带红色 destructive 标', async () => {
    const { wrapper } = await mountVulnDb()
    const upload = wrapper.find('[data-check="file-upload"]')
    expect(upload.text()).toContain('⚠ destructive')
    // 其他行不带 destructive 标
    expect(wrapper.find('[data-check="sqli-error"]').text()).not.toContain('destructive')
  })

  it('checkbox 启停：取消后行置灰 + 已停用徽章，勾回恢复', async () => {
    const { wrapper } = await mountVulnDb()
    const row = wrapper.find('[data-check="file-upload"]')
    expect(row.classes()).not.toContain('off')

    await row.find('input.chk').setValue(false)
    expect(row.classes()).toContain('off')
    expect(row.text()).toContain('已停用')

    await wrapper.find('[data-check="file-upload"] input.chk').setValue(true)
    expect(wrapper.find('[data-check="file-upload"]').classes()).not.toContain('off')
    expect(wrapper.find('[data-check="file-upload"]').text()).not.toContain('已停用')
  })

  it('详情按钮展开/收起等宽 JSON 详情行', async () => {
    const { wrapper } = await mountVulnDb()
    expect(wrapper.find('.detail-row').exists()).toBe(false)

    await wrapper.find('[data-check="file-upload"] button').trigger('click')
    const detail = wrapper.find('.detail-row')
    expect(detail.exists()).toBe(true)
    expect(detail.text()).toContain('"destructive": true')
    expect(detail.text()).toContain('"applies_to": [')
    expect(detail.text()).toContain('上传后访问验证')

    await wrapper.find('[data-check="file-upload"] button').trigger('click')
    expect(wrapper.find('.detail-row').exists()).toBe(false)
  })
})

/* ---------------- Runtime（三区：LLM 配置 / 角色表 / 执行流） ---------------- */

const RUNTIME_STATUS = {
  llm: { connected: true, base_url: 'https://api.example.com/v1', model: 'gpt-4o-mini', source: 'env' },
  roles: [
    { name: 'recon', phase: 'recon', budget: { max_turns: 8, max_tokens: 20000 }, degraded: false },
    { name: 'attack', phase: 'detect', budget: { max_turns: 4, max_tokens: 12000 }, degraded: false },
    { name: 'triage', phase: 'triage', budget: { max_turns: 4, max_tokens: 8000 }, degraded: false },
    { name: 'report', phase: 'report', budget: { max_turns: 6, max_tokens: 16000 }, degraded: false },
  ],
}

async function mountRuntime(status = RUNTIME_STATUS) {
  const fetchMock = fetchFor('/runtime/status', status)
  vi.stubGlobal('fetch', fetchMock)
  const wrapper = mount(Runtime)
  await flushPromises()
  return { wrapper, fetchMock }
}

describe('Runtime Agent Runtime 页（三区）', () => {
  it('三区齐备：LLM 配置卡 / 角色表 / Agent 执行流区', async () => {
    const { wrapper } = await mountRuntime()
    expect(wrapper.find('[data-section="llm"]').exists()).toBe(true)
    expect(wrapper.find('[data-section="roles"]').exists()).toBe(true)
    expect(wrapper.find('[data-section="flow"]').exists()).toBe(true)
  })

  it('LLM 配置卡：Base URL / Model / 凭据来源 + connected 徽章', async () => {
    const { wrapper } = await mountRuntime()
    const llm = wrapper.find('[data-section="llm"]')
    expect(llm.text()).toContain('https://api.example.com/v1')
    expect(llm.text()).toContain('gpt-4o-mini')
    expect(llm.text()).toContain('环境变量 VH_LLM_*')
    expect(llm.find('.badge.bg-green').text()).toContain('已连接')
  })

  it('LLM 未配置时显示降级徽章，角色行显示「降级中」', async () => {
    const { wrapper } = await mountRuntime({
      llm: { connected: false, base_url: null, model: null },
      roles: [{ name: 'recon', phase: 'recon', budget: { max_turns: 8, max_tokens: 20000 }, degraded: true }],
    })
    expect(wrapper.find('[data-section="llm"] .badge.bg-amber').text()).toContain('未配置 · 降级')
    const recon = wrapper.find('[data-role="recon"]')
    expect(recon.text()).toContain('降级中')
    expect(recon.text()).not.toContain('全部标记可测')
  })

  it('角色表：四角色 · 阶段 · 预算 · 降级策略', async () => {
    const { wrapper } = await mountRuntime()
    const roles = wrapper.find('[data-section="roles"]')
    const rows = roles.findAll('tbody tr')
    expect(rows).toHaveLength(4)

    const recon = wrapper.find('[data-role="recon"]')
    expect(recon.text()).toContain('Recon')
    expect(recon.text()).toContain('recon')
    expect(recon.text()).toContain('8 turns')
    expect(recon.text()).toContain('20k tok')
    expect(recon.text()).toContain('全部标记可测')
    expect(recon.find('td:nth-child(5)').text()).toBe('—') // 最近调用（端点暂无聚合）
  })

  it('绑定优先级：正在执行的扫描优先于最新完成件（切走回来不丢现场）', async () => {
    const routes: Record<string, unknown> = {
      '/scans': [
        { scan_id: 'old1', target: 'http://t/', state: 'completed' },
        { scan_id: 'run9', target: 'http://t/', state: 'running' },
        { scan_id: 'done2', target: 'http://t/', state: 'completed' },
      ],
      '/scans/run9': { scan_id: 'run9', state: 'running' },
      '/scans/run9/agent-events': [],
      '/runtime/status': RUNTIME_STATUS,
    }
    const fetchMock = vi.fn((input: RequestInfo | URL) => {
      const u = String(input)
      const hit = Object.keys(routes).find((k) => u === k || u.startsWith(k + '?'))
      return Promise.resolve(hit ? jsonResponse(routes[hit]) : jsonResponse({ detail: `unexpected ${u}` }, 404))
    })
    vi.stubGlobal('fetch', fetchMock)
    const router = createAppRouter()
    router.push('/runtime')
    await router.isReady()
    const wrapper = mount(Runtime, { global: { plugins: [router] } })
    await flushPromises()
    expect(wrapper.find('.flow-bind').text()).toContain('run9') // 正在执行的，而非 completed
  })

  it('执行状态条：执行中显示角色/进度/跟随开关；门控暂停显示暂停语义', async () => {
    const evs: AgentEvent[] = [
      ev({ id: 'a1', seq: 1, scan_id: 'g1', role: 'attack', event_type: 'task_start', payload: {} }),
      ev({ id: 'a2', seq: 2, scan_id: 'g1', role: 'attack', event_type: 'done', payload: {} }),
      ev({ id: 'a3', seq: 3, scan_id: 'g1', role: 'attack', event_type: 'task_start', payload: {} }),
    ]
    const make = (state: string) => {
      const routes: Record<string, unknown> = {
        '/scans': [{ scan_id: 'g1', target: 'http://t/', state }],
        '/scans/g1': { scan_id: 'g1', state },
        '/scans/g1/agent-events': evs,
        '/runtime/status': RUNTIME_STATUS,
      }
      const fn = vi.fn((input: RequestInfo | URL) => {
        const u = String(input)
        const hit = Object.keys(routes).find((k) => u === k || u.startsWith(k + '?'))
        return Promise.resolve(hit ? jsonResponse(routes[hit]) : jsonResponse({ detail: 'x' }, 404))
      })
      vi.stubGlobal('fetch', fn)
      const router = createAppRouter()
      router.push('/runtime')
      return { router, state }
    }
    // 执行中
    {
      const { router } = make('running')
      await router.isReady()
      const wrapper = mount(Runtime, { global: { plugins: [router] } })
      await flushPromises()
      const bar = wrapper.find('[data-section="exec-bar"]')
      expect(bar.text()).toContain('执行中')
      expect(bar.text()).toContain('attack')
      expect(bar.text()).toContain('第 2 个发现') // 两个 task_start
      expect(bar.text()).toContain('最新事件')
      expect(wrapper.find('[data-action="follow"]').exists()).toBe(true)
      expect(wrapper.find('[data-action="follow"]').text()).toContain('跟随最新')
    }
    // 门控暂停
    {
      const { router } = make('paused')
      await router.isReady()
      const wrapper = mount(Runtime, { global: { plugins: [router] } })
      await flushPromises()
      expect(wrapper.find('[data-section="exec-bar"]').text()).toContain('门控暂停')
    }
  })

  it('Agent 执行流区：自动绑定最新扫描，事件按 role 分卡渲染', async () => {
    // 多端点 stub：/scans 取最新、/scans/{id}/agent-events 取事件、/runtime/status 取状态
    const reconEvents: AgentEvent[] = [
      ev({ id: 'r1', seq: 1, scan_id: 'a3f8c2', event_type: 'task_start', payload: { task_json: {} } }),
      ev({ id: 'r2', seq: 2, scan_id: 'a3f8c2', event_type: 'llm_call', payload: { turn: 1, tokens_in: 890, tokens_out: 156 } }),
      ev({ id: 'r3', seq: 3, scan_id: 'a3f8c2', event_type: 'tool_call', payload: { tool_name: 'load_skill' } }),
      ev({ id: 'r4', seq: 4, scan_id: 'a3f8c2', event_type: 'done', payload: { total_turns: 1 } }),
    ]
    const triageEvents: AgentEvent[] = [
      ev({ id: 't1', seq: 1, scan_id: 'a3f8c2', role: 'triage', event_type: 'task_start', payload: {} }),
      ev({ id: 't2', seq: 2, scan_id: 'a3f8c2', role: 'triage', event_type: 'done', payload: { total_turns: 1 } }),
    ]
    const routes: Record<string, unknown> = {
      '/scans': [{ scan_id: 'a3f8c2', target: 'http://t/', state: 'completed' }],
      '/scans/a3f8c2/agent-events': [...reconEvents, ...triageEvents],
      '/runtime/status': RUNTIME_STATUS,
    }
    const fetchMock = vi.fn((input: RequestInfo | URL) => {
      const u = String(input)
      const hit = Object.keys(routes).find((k) => u === k || u.startsWith(k + '?'))
      return Promise.resolve(hit ? jsonResponse(routes[hit]) : jsonResponse({ detail: `unexpected ${u}` }, 404))
    })
    vi.stubGlobal('fetch', fetchMock)
    const router = createAppRouter()
    router.push('/runtime')
    await router.isReady()
    const wrapper = mount(Runtime, { global: { plugins: [router] } })
    await flushPromises()

    const flow = wrapper.find('[data-section="flow"]')
    expect(flow.find('.flow-bind').text()).toContain('a3f8c2')

    const reconBlock = flow.find('[data-flow-role="recon"]')
    expect(reconBlock.exists()).toBe(true)
    expect(reconBlock.text()).toContain('a3f8c2')
    expect(reconBlock.findAll('.tl-ev')).toHaveLength(4)
    const names = reconBlock.findAll('.nm').map((n) => n.text())
    expect(names).toContain('任务下发')
    expect(names.some((n) => n.startsWith('LLM 轮'))).toBe(true)
    expect(names.some((n) => n.startsWith('工具调用 ·'))).toBe(true)
    expect(names).toContain('Recon 完成')

    expect(flow.find('[data-flow-role="triage"]').findAll('.tl-ev')).toHaveLength(2)
    // 手动选择扫描的下拉已移除——绑定信息由 flow-bind 承载
    expect(wrapper.find('#flow-scan').exists()).toBe(false)
  })
})

/* ---------------- AgentFlow 组件（排序 / 展开 / 徽章） ---------------- */

const FLOW_EVENTS: AgentEvent[] = [
  ev({ id: 'a', seq: 3, event_type: 'tool_call', payload: { tool_name: 'http_request', permission: 'network', args_json: { url: '/login.php' }, result_json: '200', trace_id: 'tr-1' } }),
  ev({ id: 'b', seq: 1, event_type: 'task_start', payload: { task_json: { scan_id: 's1', target_hint: 'http://t/' } } }),
  ev({ id: 'c', seq: 2, event_type: 'llm_call', payload: { turn: 1, tokens_in: 890, tokens_out: 156, decision: '调用工具 load_skill(name="web-recon-patterns")' } }),
  ev({ id: 'd', seq: 4, event_type: 'done', payload: { total_turns: 3, total_tokens: 500, total_tools: 2 } }),
]

function mountFlow(events: AgentEvent[] = FLOW_EVENTS, role?: string) {
  return mount(AgentFlow, { props: role === undefined ? { events } : { events, role } })
}

describe('AgentFlow 执行流时间线', () => {
  it('事件按 seq 升序渲染（乱序传入）', () => {
    const wrapper = mountFlow()
    const seqs = wrapper.findAll('.tl-ev').map((el) => el.attributes('data-seq'))
    expect(seqs).toEqual(['1', '2', '3', '4'])
    expect(wrapper.findAll('.nm').map((n) => n.text())).toEqual([
      '任务下发',
      'LLM 轮 1',
      '工具调用 · http_request',
      'Recon 完成',
    ])
  })

  it('llm_call 头行含轮次决策与 token ↑↓；tool_call 含权限徽章；done 为 ok 态并带总计', () => {
    const wrapper = mountFlow()
    const llm = wrapper.find('[data-event-type="llm_call"]')
    expect(llm.find('.tag.dec').text()).toContain('调用工具 load_skill')
    expect(llm.find('.tag.tok').text()).toBe('↑890 ↓156 tok')

    const perm = wrapper.find('.badge.perm')
    expect(perm.text()).toContain('network')
    expect(perm.classes()).toContain('bg-amber')

    const done = wrapper.find('.tl-ev.ok')
    expect(done.attributes('data-event-type')).toBe('done')
    expect(done.text()).toContain('3 轮 · 2 次工具调用')
    expect(done.text()).toContain('总 500 tok')
  })

  it('点击头行展开等宽详情块，再点收起；done 无详情', async () => {
    const wrapper = mountFlow()
    expect(wrapper.find('.bd').exists()).toBe(false)

    await wrapper.findAll('.row1')[0].trigger('click')
    const bd = wrapper.find('.bd')
    expect(bd.exists()).toBe(true)
    expect(bd.text()).toContain('"task_json"')
    expect(bd.find('pre').exists()).toBe(true)

    await wrapper.findAll('.row1')[0].trigger('click')
    expect(wrapper.find('.bd').exists()).toBe(false)

    // done 事件点击无详情块
    await wrapper.findAll('.row1')[3].trigger('click')
    expect(wrapper.findAll('.bd')).toHaveLength(0)
  })

  it('role 过滤：只渲染该角色的事件', () => {
    const mixed: AgentEvent[] = [
      ...FLOW_EVENTS,
      ev({ id: 't1', seq: 1, role: 'triage', event_type: 'task_start', payload: { task_json: {} } }),
      ev({ id: 't2', seq: 2, role: 'triage', event_type: 'done', payload: { total_turns: 1, total_tokens: 100, total_tools: 1 } }),
    ]
    const wrapper = mountFlow(mixed, 'triage')
    expect(wrapper.findAll('.tl-ev')).toHaveLength(2)
    expect(wrapper.find('.nm').text()).toBe('任务下发')

    const all = mountFlow(mixed)
    expect(all.findAll('.tl-ev')).toHaveLength(6)
  })

  it('空事件渲染空态提示', () => {
    const wrapper = mountFlow([])
    expect(wrapper.find('.empty').text()).toBe('暂无执行流事件')
  })
})

/* ---------------- agent-events API（mock 期契约） ---------------- */

describe('agent-events API 模块', () => {
  it('真实端点 URL 契约：/scans/{id}/agent-events', () => {
    expect(agentEventsUrl('a3f8c2')).toBe('/scans/a3f8c2/agent-events')
  })

  it('getAgentEvents 走真实端点并透传事件（按 role 分组、组内 seq 递增）', async () => {
    const events: AgentEvent[] = [
      ev({ id: 'r1', seq: 1, scan_id: 'a3f8c2', event_type: 'task_start', payload: {} }),
      ev({ id: 'r2', seq: 2, scan_id: 'a3f8c2', event_type: 'llm_call', payload: {} }),
      ev({ id: 't1', seq: 1, scan_id: 'a3f8c2', role: 'triage', event_type: 'done', payload: {} }),
    ]
    const fetchMock = vi.fn((input: RequestInfo | URL) => {
      const u = String(input)
      return Promise.resolve(u === '/scans/a3f8c2/agent-events' ? jsonResponse(events) : jsonResponse({ detail: `unexpected ${u}` }, 404))
    })
    vi.stubGlobal('fetch', fetchMock)

    const got = await getAgentEvents('a3f8c2')
    expect(fetchMock).toHaveBeenCalledTimes(1)
    expect(String(fetchMock.mock.calls[0][0])).toBe('/scans/a3f8c2/agent-events')
    expect(got).toHaveLength(3)
    expect(new Set(got.map((e) => e.role))).toEqual(new Set(['recon', 'triage']))

    const seqs = got.filter((e) => e.role === 'recon').map((e) => e.seq)
    expect(seqs).toEqual([...seqs].sort((a, b) => a - b))
  })
})
