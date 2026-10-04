import { flushPromises, mount } from '@vue/test-utils'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { ref } from 'vue'
import { useScanStream, type ScanEvent, type ScanSnapshot } from '../src/api/sse'
import PhaseBar from '../src/components/PhaseBar.vue'
import Timeline from '../src/components/Timeline.vue'
import FindingsTable, { type FindingView } from '../src/components/FindingsTable.vue'
import TraceTable, { type HttpTraceView } from '../src/components/TraceTable.vue'
import Scans from '../src/pages/Scans.vue'
import ScanDetail from '../src/pages/ScanDetail.vue'
import { createAppRouter } from '../src/router'

/* ============ 测试基建：mock EventSource + fetch ============ */

type Listener = (ev: { data?: string }) => void

/** 伪 EventSource：记录 URL/close，emit() 手工派发 SSE 事件（data JSON 编码） */
class FakeEventSource {
  static instances: FakeEventSource[] = []
  static CONNECTING = 0
  static OPEN = 1
  static CLOSED = 2
  readonly url: string
  closed = false
  readyState = 0
  onerror: (() => void) | null = null
  private listeners = new Map<string, Listener[]>()

  constructor(url: string) {
    this.url = url
    FakeEventSource.instances.push(this)
  }

  addEventListener(type: string, listener: Listener) {
    this.listeners.set(type, [...(this.listeners.get(type) ?? []), listener])
  }

  close() {
    this.closed = true
    this.readyState = 2
  }

  emit(type: string, data?: unknown) {
    for (const cb of this.listeners.get(type) ?? []) {
      cb({ data: data === undefined ? undefined : JSON.stringify(data) })
    }
  }
}

const asES = FakeEventSource as unknown as typeof EventSource

function jsonResponse(data: unknown, status = 200) {
  return new Response(JSON.stringify(data), { status, headers: { 'Content-Type': 'application/json' } })
}

/** 按路径分发的 fetch stub */
function stubFetch(routes: Record<string, unknown | (() => Response)>) {
  const calls: Array<[string, RequestInit | undefined]> = []
  const fn = vi.fn((input: string | URL | Request, init?: RequestInit) => {
    const path = typeof input === 'string' ? input : new URL(String(input)).pathname
    calls.push([path, init])
    const hit = routes[path]
    if (hit === undefined) return Promise.resolve(jsonResponse({ detail: 'not found' }, 404))
    if (typeof hit === 'function') return Promise.resolve(hit())
    return Promise.resolve(jsonResponse(hit))
  })
  vi.stubGlobal('fetch', fn)
  return { fn, calls }
}

function scanSnapshot(partial: Partial<ScanSnapshot>): ScanSnapshot {
  return {
    scan_id: 'a3f8c2',
    target: 'http://localhost:8080/',
    state: 'running',
    phase: null,
    findings_summary: {},
    progress: {},
    created_at: undefined,
    ...partial,
  }
}

const EVENT = (over: Partial<ScanEvent> = {}): ScanEvent => ({
  scan_id: 'a3f8c2',
  from_state: 'created',
  to_state: 'awaiting_approval',
  phase: null,
  trigger: 'submit',
  reason: null,
  ts: '2026-10-01T14:02:11', // 无时区后缀=本地时间（clock() 断言不受运行环境时区影响）
  ...over,
})

beforeEach(() => {
  FakeEventSource.instances = []
})

afterEach(() => {
  vi.unstubAllGlobals()
  vi.useRealTimers()
})

/* ============ 1. sse.ts composable（mock EventSource） ============ */

describe('useScanStream（SSE 契约：snapshot → update* → done 主动关流）', () => {
  it('连接 /scans/{id}/events，snapshot 首帧填充 state/phase/findings_summary/progress', () => {
    const stream = useScanStream('a3f8c2', { EventSource: asES })
    expect(FakeEventSource.instances).toHaveLength(1)
    expect(FakeEventSource.instances[0].url).toBe('/scans/a3f8c2/events')
    expect(stream.status.value).toBe('connecting')

    FakeEventSource.instances[0].emit('snapshot', scanSnapshot({ phase: 'detect', findings_summary: { verified: 2 } }))
    expect(stream.status.value).toBe('open')
    expect(stream.state.value).toBe('running')
    expect(stream.phase.value).toBe('detect')
    expect(stream.findingsSummary.value).toEqual({ verified: 2 })
  })

  it('update 增量：快照刷新 + new_events 累积', () => {
    const stream = useScanStream('a3f8c2', { EventSource: asES })
    const es = FakeEventSource.instances[0]
    es.emit('snapshot', scanSnapshot({}))
    es.emit('update', {
      ...scanSnapshot({ phase: 'verify', progress: { requests_sent: 41, phases_done: 4 } }),
      new_events: [EVENT({ from_state: 'running', to_state: 'running', phase: 'verify', trigger: 'phase_done' })],
    })
    expect(stream.progress.value).toEqual({ requests_sent: 41, phases_done: 4 })
    expect(stream.newEvents.value).toHaveLength(1)
    expect(stream.newEvents.value[0].phase).toBe('verify')

    es.emit('update', {
      ...scanSnapshot({ phase: 'triage' }),
      new_events: [EVENT({ to_state: 'running', phase: 'triage', trigger: 'phase_done' })],
    })
    expect(stream.newEvents.value).toHaveLength(2) // 追加而非覆盖
  })

  it('done 事件后主动 close()：流标记 done 且后续事件被忽略', () => {
    const stream = useScanStream('a3f8c2', { EventSource: asES })
    const es = FakeEventSource.instances[0]
    es.emit('snapshot', scanSnapshot({}))
    es.emit('update', { ...scanSnapshot({}), new_events: [EVENT()] })
    es.emit('done', { state: 'completed' })

    expect(stream.status.value).toBe('done')
    expect(es.closed).toBe(true) // 主动关流

    es.emit('update', { ...scanSnapshot({ state: 'completed' }), new_events: [EVENT({ trigger: 'complete' })] })
    expect(stream.newEvents.value).toHaveLength(1) // 关流后事件不再进入
    expect(stream.state.value).toBe('running') // 快照不被关流后事件污染
  })

  it('snapshot 携带终态（服务端对已终态 scan 直接 snapshot+done）：同样收口', () => {
    const stream = useScanStream('done1', { EventSource: asES })
    const es = FakeEventSource.instances[0]
    es.emit('snapshot', scanSnapshot({ scan_id: 'done1', state: 'completed', phase: 'report' }))
    expect(stream.status.value).toBe('done')
    expect(es.closed).toBe(true)
  })

  it('scanId 变化（路由换扫描）：关闭旧流并连新流', () => {
    const id = ref('one')
    useScanStream(id, { EventSource: asES })
    const first = FakeEventSource.instances[0]
    id.value = 'two'
    expect(first.closed).toBe(true)
    expect(FakeEventSource.instances[1].url).toBe('/scans/two/events')
  })

  it('致命错误（readyState=CLOSED，如 404）：status=error 供页面降级轮询', () => {
    const stream = useScanStream('a3f8c2', { EventSource: asES })
    const es = FakeEventSource.instances[0]
    es.readyState = 2
    es.onerror?.()
    expect(stream.status.value).toBe('error')
  })
})

/* ============ 2. PhaseBar 三态 ============ */

describe('PhaseBar（7 段 done/now/pending）', () => {
  const segs = (wrapper: ReturnType<typeof mount>) =>
    wrapper.findAll('.phasebar .p').map((p) => p.attributes('data-seg'))

  it('running + phase=detect：3 done · 1 now · 3 pending', () => {
    const w = mount(PhaseBar, { props: { phase: 'detect', state: 'running', phasesDone: 3 } })
    expect(segs(w)).toEqual(['done', 'done', 'done', 'now', 'pending', 'pending', 'pending'])
    expect(w.findAll('.phasebar .p')).toHaveLength(7)
  })

  it('completed：7 段全 done（无 now）', () => {
    const w = mount(PhaseBar, { props: { phase: 'report', state: 'completed', phasesDone: 6 } })
    expect(segs(w)).toEqual(Array(7).fill('done'))
  })

  it('无 phase（awaiting/created 等）：全 pending；phasesDone 计数兜底为 done', () => {
    const none = mount(PhaseBar, { props: { state: 'awaiting_approval' } })
    expect(segs(none)).toEqual(Array(7).fill('pending'))

    // failed 等非活跃态：phase 已清空，用 phasesDone 展示历史进度
    const failed = mount(PhaseBar, { props: { state: 'failed', phasesDone: 2 } })
    expect(segs(failed)).toEqual(['done', 'done', 'pending', 'pending', 'pending', 'pending', 'pending'])
  })
})

/* ============ 3. Timeline 富时间线 ============ */

describe('Timeline（时间→事件→内容三列 + 可展开详情块）', () => {
  const EVENTS: ScanEvent[] = [
    EVENT({ to_state: 'awaiting_approval', trigger: 'submit', ts: '2026-10-01T14:02:11' }),
    EVENT({
      from_state: 'awaiting_approval', to_state: 'authorized', trigger: 'approve',
      reason: '人工批准 5 检测项', ts: '2026-10-01T14:02:30',
    }),
    EVENT({
      from_state: 'running', to_state: 'running', phase: 'crawl', trigger: 'phase_done',
      ts: '2026-10-01T14:02:41',
    }),
    EVENT({ from_state: 'running', to_state: 'failed', trigger: 'fail', reason: '目标不可达', ts: '2026-10-01T14:03:02' }),
  ]

  it('渲染每个事件：时间 + 事件名 + 触发说明；phase 推进以 phase 为名', () => {
    const w = mount(Timeline, { props: { events: EVENTS } })
    const rows = w.findAll('.tl-ev')
    expect(rows).toHaveLength(4)

    expect(rows[0].find('.ts').text()).toBe('14:02:11')
    expect(rows[0].find('.nm').text()).toBe('awaiting_approval')
    expect(rows[1].find('.nm').text()).toBe('authorized')
    expect(rows[1].find('.tag.dim').text()).toContain('人工批准')
    expect(rows[2].find('.nm').text()).toBe('crawl') // running→running 让位 phase
    expect(rows[2].find('.cnt .badge').text()).toContain('crawl')
  })

  it('节点配色：正向 ok · 负向 err · 执行中 now · 中性无色', () => {
    const w = mount(Timeline, { props: { events: EVENTS } })
    const cls = w.findAll('.tl-ev').map((r) => r.classes())
    expect(cls[1]).toContain('ok') // authorized
    expect(cls[2]).toContain('now') // running
    expect(cls[3]).toContain('err') // failed
    expect(cls[0]).not.toContain('ok')
  })

  it('点击行展开代码级详情块（from→to / phase / trigger / reason），再点收起', async () => {
    const w = mount(Timeline, { props: { events: EVENTS } })
    expect(w.find('.bd').exists()).toBe(false)
    await w.findAll('.tl-ev')[1].find('.row1').trigger('click')
    const bd = w.find('.bd')
    expect(bd.exists()).toBe(true)
    expect(bd.text()).toContain('awaiting_approval → authorized')
    expect(bd.text()).toContain('approve')
    expect(bd.text()).toContain('人工批准 5 检测项')
    await w.findAll('.tl-ev')[1].find('.row1').trigger('click')
    expect(w.find('.bd').exists()).toBe(false)
  })

  it('空事件：显示空态提示', () => {
    const w = mount(Timeline, { props: { events: [] } })
    expect(w.find('.tl-empty').exists()).toBe(true)
  })
})

/* ============ 4. FindingsTable / TraceTable ============ */

describe('FindingsTable', () => {
  const FINDINGS: FindingView[] = [
    { id: 'f-001', check_id: 'sensitive-files', entry_id: 'e9', severity: 'medium', status: 'needs_review', signal: 'GET /.git/HEAD → 200', triage_reason: 'LLM 未配置·降级' },
    { id: 'f-002', check_id: 'sqli-error', entry_id: 'e0', severity: 'high', status: 'verified', signal: 'MySQL 报错正则 #3' },
    { id: 'f-003', check_id: 'xss-reflected', entry_id: 'e1', severity: 'high', status: 'false_positive', triage_reason: '疑 WAF 拦截页' },
  ]

  it('五列渲染：检测项/严重度/状态徽章/信号/判定理由', () => {
    const w = mount(FindingsTable, { props: { findings: FINDINGS } })
    expect(w.findAll('thead th').map((t) => t.text())).toEqual(['检测项', '严重度', '状态', '信号', '判定'])
    expect(w.findAll('tbody tr')).toHaveLength(3)
    expect(w.find('[data-finding="f-001"]').text()).toContain('sensitive-files')
    expect(w.find('[data-finding="f-001"]').find('.badge').text()).toContain('needs_review')
    expect(w.find('[data-finding="f-002"]').find('.sev-high').text()).toBe('high')
    expect(w.find('[data-finding="f-003"]').text()).toContain('疑 WAF 拦截页')
  })

  it('空态提示', () => {
    const w = mount(FindingsTable, { props: { findings: [] } })
    expect(w.find('.empty').exists()).toBe(true)
  })
})

describe('TraceTable', () => {
  const TRACES: HttpTraceView[] = [
    { id: 't1', ts: '2026-10-01T14:02:31', method: 'GET', url: '/', status: 200, latency_ms: 38, initiator: 'probe' },
    { id: 't2', ts: '2026-10-01T14:02:46', method: 'GET', url: '/vulnerabilities/sqli/?id=1%27', status: 500, latency_ms: 61, initiator: 'detector:sqli-error', finding_id: 'f-002' },
    { id: 't3', ts: '2026-10-01T14:03:00', method: 'GET', url: '/pending', status: null, latency_ms: null, initiator: 'verifier:sqli-error' },
  ]

  it('行渲染：时间/发起者/请求→状态码/耗时；状态码按区间着色', () => {
    const w = mount(TraceTable, { props: { traces: TRACES } })
    const lines = w.findAll('.trace-line')
    expect(lines).toHaveLength(3)
    expect(lines[0].find('.ts').text()).toBe('14:02:31')
    expect(lines[0].find('.ini').text()).toBe('probe')
    expect(lines[0].text()).toContain('GET /')
    expect(lines[0].find('.ok').text()).toBe('200')
    expect(lines[0].find('.lat').text()).toBe('38.0ms')
    expect(lines[1].find('.err').text()).toBe('500')
    expect(lines[2].find('.pending').text()).toBe('…') // 先留痕后发包窗口
  })

  it('空态提示', () => {
    const w = mount(TraceTable, { props: { traces: [] } })
    expect(w.find('.trace-empty').exists()).toBe(true)
  })

  it('payload 可见性：POST body 中的注入参数以摘要 chip 显示（同 URL 多发可区分）', () => {
    const rows: HttpTraceView[] = [
      { id: 'p1', ts: '2026-10-01T14:44:48', method: 'POST', url: 'http://t/vulnerabilities/upload/', status: 200, latency_ms: 17.1, initiator: 'detector:sqli-blind-time',
        body: 'MAX_FILE_SIZE=1000000&filename=1%27+AND+SLEEP%285%29--+-&Submit=Submit' },
      { id: 'p2', ts: '2026-10-01T14:44:48', method: 'POST', url: 'http://t/vulnerabilities/upload/', status: 200, latency_ms: 18.1, initiator: 'detector:sqli-blind-time',
        body: 'MAX_FILE_SIZE=1000000&filename=1%27+AND+BENCHMARK%285000000%29--+-&Submit=Submit' },
      { id: 'p3', ts: '2026-10-01T14:44:48', method: 'GET', url: 'http://t/?id=1%27', status: 200, latency_ms: 9, initiator: 'detector:sqli-error' },
    ]
    const w = mount(TraceTable, { props: { traces: rows } })
    const lines = w.findAll('.trace-line')
    // 两发同 URL：payload chip 不同 → 一眼可区分
    expect(lines[0].find('.pl').text()).toContain("filename=1' AND SLEEP(5)")
    expect(lines[1].find('.pl').text()).toContain("filename=1' AND BENCHMARK")
    // GET 的 payload 在 URL 里，无 body → 不出 chip
    expect(lines[2].find('.pl').exists()).toBe(false)
  })

  it('长扫描截断：>100 条只渲染最近 100 条 + 省略提示；点「显示全部」放开', async () => {
    const many: HttpTraceView[] = Array.from({ length: 230 }, (_, i) => ({
      id: `t${i}`, ts: '2026-10-01T14:02:31', method: 'GET', url: `/p${i}`, status: 200, latency_ms: 10, initiator: 'crawler',
    }))
    const w = mount(TraceTable, { props: { traces: many } })
    expect(w.findAll('.trace-line')).toHaveLength(100)
    expect(w.find('.trace-more').text()).toContain('已省略较早的 130 条')
    // 截断的是头部：首行是 t130
    expect(w.find('.trace-line').text()).toContain('/p130')
    expect(w.find('.trace-line').text()).not.toContain('/p0')

    await w.find('.trace-more button').trigger('click')
    expect(w.findAll('.trace-line')).toHaveLength(230)
    expect(w.find('.trace-more').exists()).toBe(false)
  })
})

/* ============ 5. Scans 列表页（5s 轮询 + 条件操作列） ============ */

describe('Scans 列表页', () => {
  const SCANS: ScanSnapshot[] = [
    scanSnapshot({ scan_id: 'run1', state: 'running', phase: 'detect', progress: { requests_sent: 37, phases_done: 3 } }),
    scanSnapshot({ scan_id: 'wait1', state: 'awaiting_approval' }),
    scanSnapshot({ scan_id: 'done1', state: 'completed', phase: null, progress: { requests_sent: 12 } }),
    scanSnapshot({ scan_id: 'rej1', state: 'rejected' }),
  ]

  async function mountScans(scans: ScanSnapshot[] = SCANS) {
    const { fn } = stubFetch({ '/scans': scans })
    const router = createAppRouter()
    router.push('/scans')
    await router.isReady()
    const wrapper = mount(Scans, { global: { plugins: [router] } })
    await flushPromises()
    return { wrapper, fn }
  }

  it('表格渲染：目标/状态徽章/阶段(n/7)/出站请求数', async () => {
    const { wrapper } = await mountScans()
    expect(wrapper.find('[data-page="scans"]').exists()).toBe(true)
    expect(wrapper.findAll('tbody tr')).toHaveLength(4)

    const running = wrapper.find('[data-scan="run1"]')
    expect(running.find('.badge').text()).toContain('running')
    expect(running.find('.badge .dot.pulse').exists()).toBe(true)
    // 列序：扫描 ID · 目标 · 状态 · 阶段 · 出站请求 · 时间 · 操作
    expect(running.find('td.scan-id').text()).toBe('run1')
    expect(running.findAll('td')[3].text()).toBe('detect（4/7）')
    expect(running.findAll('td')[4].text()).toBe('37')

    const waiting = wrapper.find('[data-scan="wait1"]')
    expect(waiting.find('.badge.bg-amber').text()).toContain('awaiting_approval')
    expect(waiting.findAll('td')[3].text()).toBe('—')

    const rejected = wrapper.find('[data-scan="rej1"]')
    expect(rejected.find('.badge.bg-red').text()).toContain('rejected')
  })

  it('操作列分列并排：详情恒有 · awaiting 显示去审批 · completed 显示报告 · 终态才有删除', async () => {
    const { wrapper } = await mountScans()
    // 详情独立列：4 行都有
    expect(wrapper.findAll('tbody td.act a').filter((a) => a.text() === '详情')).toHaveLength(4)
    expect(wrapper.find('[data-scan="wait1"]').find('.btn-primary').text()).toBe('去审批')
    expect(wrapper.find('[data-scan="done1"]').text()).toContain('报告')
    expect(wrapper.find('[data-scan="run1"]').find('.btn-primary').exists()).toBe(false)
    expect(wrapper.find('[data-scan="rej1"]').text()).not.toContain('报告')
    // 删除独立列：终态（done1/rej1）有，活跃态（run1/wait1）无
    expect(wrapper.find('[data-scan="done1"] [data-del]')).toBeTruthy()
    expect(wrapper.find('[data-scan="rej1"] [data-del]')).toBeTruthy()
    expect(wrapper.find('[data-scan="run1"] [data-del]').exists()).toBe(false)
    expect(wrapper.find('[data-scan="wait1"] [data-del]').exists()).toBe(false)
    // 三个动作列各自独立成 td（不叠放）
    expect(wrapper.find('[data-scan="done1"]').findAll('td.act')).toHaveLength(3)
  })

  it('GET /scans 每 5s 轮询一次', async () => {
    vi.useFakeTimers()
    const { wrapper, fn } = await mountScans()
    expect(fn).toHaveBeenCalledTimes(1)
    await vi.advanceTimersByTimeAsync(5000)
    expect(fn).toHaveBeenCalledTimes(2)
    await vi.advanceTimersByTimeAsync(5000)
    expect(fn).toHaveBeenCalledTimes(3)
    wrapper.unmount() // 卸载清 interval：防恢复真实计时器后 fetch 泄漏
  })

  it('时间列渲染 created_at（MM-dd HH:mm:ss）；终态行有删除按钮且走 DELETE', async () => {
    const scans: ScanSnapshot[] = [
      scanSnapshot({ scan_id: 'done1', state: 'completed', created_at: '2026-10-01T16:55:13+00:00' }),
      scanSnapshot({ scan_id: 'run1', state: 'running', phase: 'detect' }),
    ]
    const { fn } = stubFetch({
      '/scans': scans,
      '/scans/done1': () => jsonResponse({ status: 'deleted' }),
    })
    vi.stubGlobal('confirm', () => true)
    const router = createAppRouter()
    router.push('/scans')
    await router.isReady()
    const wrapper = mount(Scans, { global: { plugins: [router] } })
    await flushPromises()

    // 时间列：UTC 16:55:13 → 本地时区换算后格式 MM-dd HH:mm:ss
    const tsCell = wrapper.find('[data-scan="done1"] td.ts').text()
    expect(tsCell).toMatch(/^\d{2}-\d{2} \d{2}:\d{2}:\d{2}$/)
    expect(wrapper.find('[data-scan="run1"] td.ts').text()).toBe('—') // 历史行无时间

    // 删除按钮：终态有、运行态无
    expect(wrapper.find('[data-del="done1"]').exists()).toBe(true)
    expect(wrapper.find('[data-del="run1"]').exists()).toBe(false)

    await wrapper.find('[data-del="done1"]').trigger('click')
    await flushPromises()
    const delCall = fn.mock.calls.find((c) => c[0] === '/scans/done1')
    expect(delCall?.[1].method).toBe('DELETE')
  })

  it('空列表显示引导空态', async () => {
    const { wrapper } = await mountScans([])
    expect(wrapper.find('tbody .empty').text()).toContain('目标与授权')
  })
})

/* ============ 6. ScanDetail 组合页（SSE + 审批卡 + 四子组件） ============ */

describe('ScanDetail 组合页', () => {
  const TRACE = {
    scan_id: 'wait1',
    events: [
      EVENT({ scan_id: 'wait1', to_state: 'awaiting_approval', trigger: 'submit', ts: '2026-10-01T14:05:00' }),
    ],
    http_traces: [
      { id: 't1', scan_id: 'wait1', ts: '2026-10-01T14:04:59', method: 'GET', url: '/', status: 200, latency_ms: 12, initiator: 'panel:probe', finding_id: null },
    ],
    agent_traces: [],
  }
  const APPROVAL = {
    request: {
      target: 'http://localhost:8080/',
      scope: { exclude_paths: [], max_rate: 5 },
      requested_check_ids: ['sensitive-files', 'file-upload'],
      expires_options: [7, 30, 90],
    },
  }

  async function mountDetail() {
    const { fn } = stubFetch({
      '/scans/wait1': scanSnapshot({ scan_id: 'wait1', state: 'awaiting_approval', findings_summary: { needs_review: 1 } }),
      '/scans/wait1/trace': TRACE,
      '/scans/wait1/approval': APPROVAL,
      '/scans/wait1/findings': () => jsonResponse({ detail: 'not found' }, 404),
    })
    vi.stubGlobal('EventSource', FakeEventSource)
    const router = createAppRouter()
    router.push('/scans/wait1')
    await router.isReady()
    const wrapper = mount(ScanDetail, { global: { plugins: [router] } })
    await flushPromises()
    return { wrapper, fetchMock: fn }
  }

  it('组合渲染：头部徽章 + PhaseBar + TraceTable(上) + FindingsTable(下)，时间线已移除', async () => {
    const { wrapper } = await mountDetail()
    expect(wrapper.find('[data-page="scan-detail"]').exists()).toBe(true)

    // 头部：awaiting 徽章 + scanId + SSE 状态
    expect(wrapper.find('.detail-head .badge.bg-amber').text()).toContain('awaiting_approval')
    expect(wrapper.find('.detail-head').text()).toContain('wait1')
    expect(wrapper.find('.detail-head').text()).toContain('SSE')

    // SSE 连接的是当前扫描
    expect(FakeEventSource.instances[0].url).toBe('/scans/wait1/events')

    // 三个子组件；执行时间线已删除
    expect(wrapper.findComponent(PhaseBar).exists()).toBe(true)
    expect(wrapper.find('.phasebar .p[data-seg="pending"]').exists()).toBe(true)
    expect(wrapper.findComponent(Timeline).exists()).toBe(false)
    expect(wrapper.findComponent(FindingsTable).exists()).toBe(true)
    expect(wrapper.findComponent(TraceTable).exists()).toBe(true)
    expect(wrapper.find('.trace-line').text()).toContain('panel:probe')

    // 布局顺序：HTTP Trace 卡在 Findings 卡上方
    const cards = [...wrapper.findAll('main .card, section .card')].map(c => c.find('h3')?.text() ?? '')
    const traceIdx = cards.findIndex(t => t.includes('HTTP Trace'))
    const findingsIdx = cards.findIndex(t => t.includes('Findings'))
    expect(traceIdx).toBeGreaterThanOrEqual(0)
    expect(findingsIdx).toBeGreaterThan(traceIdx)
  })

  it('findings 列表端点 404：降级显示 summary 徽章 + 空表', async () => {
    const { wrapper } = await mountDetail()
    expect(wrapper.find('.summary-chip').text()).toContain('needs_review')
    expect(wrapper.find('.empty').exists()).toBe(true)
  })

  it('审批卡片：awaiting 时渲染，勾选/ttl/批准走 POST /scans/{id}/approve', async () => {
    const { wrapper, fetchMock } = await mountDetail()
    const card = wrapper.find('[data-approval-card]')
    expect(card.exists()).toBe(true)
    expect(card.findAll('.check input[type="checkbox"]')).toHaveLength(2)
    expect(card.find('select').findAll('option')).toHaveLength(3)

    // 取消勾选 destructive 项后提交：只批剩余检测项，ttl 取审批单首个有效期
    // （select 的 value 交互 happy-dom 未实现，ttl 断言走默认值路径）
    await card.findAll('.check input[type="checkbox"]')[1].setValue(false)
    await card.find('.btn-primary').trigger('click')
    await flushPromises()

    const approveCall = fetchMock.mock.calls.find((c) => c[0] === '/scans/wait1/approve')
    expect(approveCall).toBeTruthy()
    expect(approveCall![1].method).toBe('POST')
    expect(JSON.parse(approveCall![1].body as string)).toEqual({
      approved: true,
      approved_check_ids: ['sensitive-files'],
      ttl_days: 7, // expires_options[0] 兜底默认
    })
  })

  it('running 扫描：无审批卡片，SSE update 推进 phase 与时间线增量', async () => {
    stubFetch({
      '/scans/run1': scanSnapshot({ scan_id: 'run1', state: 'running', phase: 'crawl', progress: { requests_sent: 5, phases_done: 1 } }),
      '/scans/run1/trace': { scan_id: 'run1', events: [], http_traces: [], agent_traces: [] },
      '/scans/run1/findings': () => jsonResponse({ detail: 'not found' }, 404),
    })
    vi.stubGlobal('EventSource', FakeEventSource)
    const router = createAppRouter()
    router.push('/scans/run1')
    await router.isReady()
    const wrapper = mount(ScanDetail, { global: { plugins: [router] } })
    await flushPromises()

    expect(wrapper.find('[data-approval-card]').exists()).toBe(false)
    expect(wrapper.find('.detail-head .badge.bg-blue').text()).toContain('running')

    // SSE snapshot + update（新 phase + 新事件）驱动 UI
    const es = FakeEventSource.instances[0]
    es.emit('snapshot', scanSnapshot({ scan_id: 'run1', state: 'running', phase: 'crawl', progress: { requests_sent: 5, phases_done: 1 } }))
    es.emit('update', {
      ...scanSnapshot({ scan_id: 'run1', state: 'running', phase: 'detect', progress: { requests_sent: 23, phases_done: 3 } }),
      new_events: [EVENT({ scan_id: 'run1', from_state: 'running', to_state: 'running', phase: 'detect', trigger: 'phase_done', ts: '2026-10-01T14:03:00' })],
    })
    await flushPromises()

    expect(wrapper.find('.detail-head').text()).toContain('23 reqs')
    const segs = wrapper.findAll('.phasebar .p').map((p) => p.attributes('data-seg'))
    expect(segs).toEqual(['done', 'done', 'done', 'now', 'pending', 'pending', 'pending'])
    expect(wrapper.find('[data-page="scan-detail"] .tl-ev').exists()).toBe(false) // 时间线已移除
  })

  it('SSE done → 终帧对齐 + 主动关流', async () => {
    stubFetch({
      '/scans/fin1': scanSnapshot({ scan_id: 'fin1', state: 'completed', phase: 'report', findings_summary: { verified: 1 } }),
      '/scans/fin1/trace': { scan_id: 'fin1', events: [EVENT({ scan_id: 'fin1', to_state: 'completed', trigger: 'complete' })], http_traces: [], agent_traces: [] },
      '/scans/fin1/findings': [{ id: 'f-1', check_id: 'sqli-error', severity: 'high', status: 'verified' }],
    })
    vi.stubGlobal('EventSource', FakeEventSource)
    const router = createAppRouter()
    router.push('/scans/fin1')
    await router.isReady()
    const wrapper = mount(ScanDetail, { global: { plugins: [router] } })
    await flushPromises()

    const es = FakeEventSource.instances[0]
    es.emit('snapshot', scanSnapshot({ scan_id: 'fin1', state: 'completed', phase: 'report', findings_summary: { verified: 1 } }))
    expect(es.closed).toBe(true) // snapshot 即终态 → 主动关流
    expect(wrapper.find('.detail-head .badge.bg-green').text()).toContain('completed')
    expect(wrapper.find('[data-finding="f-1"]').exists()).toBe(true) // findings 列表就绪即渲染

    // 打开时即终态 → 不自动跳 Agent Runtime（历史扫描详情可正常查看）
    await new Promise((r) => setTimeout(r, 950))
    expect(router.currentRoute.value.path).toBe('/scans/fin1')
  })

  it('门控暂停（引擎扫完）→ 显示 LLM 测试按钮 → resume 后跳 Agent Runtime', async () => {
    stubFetch({
      '/scans/gate1': scanSnapshot({ scan_id: 'gate1', state: 'paused', phase: 'triage', findings_summary: { verified: 2 } }),
      '/scans/gate1/trace': { scan_id: 'gate1', events: [], http_traces: [], agent_traces: [] },
      '/scans/gate1/findings': () => jsonResponse({ detail: 'not found' }, 404),
      '/scans/gate1/resume': () => jsonResponse({ scan_id: 'gate1', state: 'running' }),
    })
    vi.stubGlobal('EventSource', FakeEventSource)
    const router = createAppRouter()
    router.push('/scans/gate1')
    await router.isReady()
    const wrapper = mount(ScanDetail, { global: { plugins: [router] } })
    await flushPromises()

    const gate = wrapper.find('[data-section="agent-gate"]')
    expect(gate.exists()).toBe(true)
    expect(gate.text()).toContain('引擎扫描完成')
    const btn = gate.find('[data-action="llm-test"]')
    expect(btn.text()).toContain('通过 LLM 进行测试')

    await btn.trigger('click')
    await vi.waitFor(() => expect(router.currentRoute.value.fullPath).toBe('/runtime?scan=gate1'), { timeout: 3000 })
  })

  it('running → completed（页面观察期间完成）→ 自动跳 Agent Runtime', async () => {
    stubFetch({
      '/scans/jmp1': scanSnapshot({ scan_id: 'jmp1', state: 'running', phase: 'triage' }),
      '/scans/jmp1/trace': { scan_id: 'jmp1', events: [], http_traces: [], agent_traces: [] },
      '/scans/jmp1/findings': () => jsonResponse({ detail: 'not found' }, 404),
    })
    vi.stubGlobal('EventSource', FakeEventSource)
    const router = createAppRouter()
    router.push('/scans/jmp1')
    await router.isReady()
    mount(ScanDetail, { global: { plugins: [router] } })
    await flushPromises()

    const es = FakeEventSource.instances[0]
    es.emit('snapshot', scanSnapshot({ scan_id: 'jmp1', state: 'running', phase: 'triage' }))
    es.emit('update', scanSnapshot({ scan_id: 'jmp1', state: 'completed', phase: 'report' }))
    await flushPromises()

    // 终帧落库的短暂等待后跳转执行流页
    await vi.waitFor(() => expect(router.currentRoute.value.fullPath).toBe('/runtime?scan=jmp1'), { timeout: 3000 })
  })
})
