/**
 * SSE composable：`GET /scans/{id}/events`（spec §7 契约）的 EventSource 封装。
 *
 * 事件序列：snapshot（首帧全量）→ update（快照字段 + new_events 增量）
 * → done（终态）→ 前端**主动 close()**（服务端关流即到此为止，不再重连）。
 * 测试注入：`opts.EventSource` 允许用 mock EventSource 替换全局实现。
 */

import { computed, getCurrentScope, onScopeDispose, ref, watch, type Ref } from 'vue'

/** GET /scans/{id} 与 SSE snapshot/update 共用的快照形状（ScanSnapshot 契约） */
export interface ScanSnapshot {
  scan_id: string
  target: string
  state: string
  phase: string | null
  findings_summary: Record<string, number>
  progress: Record<string, number>
  created_at?: string
  updated_at?: string
}

/** scan_events 表行（SSE update 的 new_events[] / GET /scans/{id}/trace 的 events[]） */
export interface ScanEvent {
  scan_id: string
  from_state: string
  to_state: string
  phase: string | null
  trigger: string
  reason: string | null
  ts: string
}

export type StreamStatus = 'connecting' | 'open' | 'done' | 'error'

export interface UseScanStreamOptions {
  /** 依赖注入点：vitest 用 mock EventSource 验证 done-close 逻辑 */
  EventSource?: typeof EventSource
}

export interface ScanStream {
  /** 最近一次 snapshot/update 的完整快照（null=尚未收到首帧） */
  snapshot: Ref<ScanSnapshot | null>
  state: Ref<string | null>
  phase: Ref<string | null>
  findingsSummary: Ref<Record<string, number>>
  progress: Ref<Record<string, number>>
  /** update 增量累积的状态迁移事件（时间线实时追加段） */
  newEvents: Ref<ScanEvent[]>
  status: Ref<StreamStatus>
  /** 手动关流（组件卸载时由 onScopeDispose 自动调用） */
  close: () => void
}

const TERMINAL_STATES = new Set(['rejected', 'failed', 'cancelled', 'completed'])

/** 终态判定：done 事件与快照 state 双通道都可能先到 */
export function isTerminalState(state: string | null | undefined): boolean {
  return state !== null && state !== undefined && TERMINAL_STATES.has(state)
}

/**
 * 订阅一条扫描的 SSE 流。scanId 支持响应式 Ref（路由参数变化时自动重连新流）。
 */
export function useScanStream(
  scanId: Ref<string> | string,
  opts: UseScanStreamOptions = {},
): ScanStream {
  const ES = opts.EventSource ?? globalThis.EventSource

  const snapshot = ref<ScanSnapshot | null>(null) as Ref<ScanSnapshot | null>
  const newEvents = ref<ScanEvent[]>([]) as Ref<ScanEvent[]>
  const status = ref<StreamStatus>('connecting') as Ref<StreamStatus>

  let es: EventSource | null = null
  let stopped = false // done/重连后旧流的事件一律忽略

  function close() {
    es?.close()
    es = null
  }

  function connect(id: string) {
    close()
    stopped = true // 旧流（若有）事件作废
    snapshot.value = null
    newEvents.value = []
    status.value = 'connecting'
    if (!id) return
    if (typeof ES !== 'function') {
      // 环境无 EventSource（旧 SSR 环境）：标记错误，页面回落到轮询
      status.value = 'error'
      return
    }
    stopped = false
    es = new ES(`/scans/${encodeURIComponent(id)}/events`)
    es.addEventListener('snapshot', (ev: MessageEvent) => {
      if (stopped) return
      snapshot.value = normalizeSnapshot((ev as MessageEvent).data)
      // 服务端对流已终态的情形：snapshot 后紧跟 done；这里先行短路
      if (isTerminalState(snapshot.value.state)) finish()
      else status.value = 'open'
    })
    es.addEventListener('update', (ev: MessageEvent) => {
      if (stopped) return
      const payload = parseData((ev as MessageEvent).data) as Record<string, unknown>
      snapshot.value = normalizeSnapshot(payload)
      const incoming = Array.isArray(payload['new_events']) ? payload['new_events'] : []
      newEvents.value = [...newEvents.value, ...(incoming as ScanEvent[])]
      status.value = 'open'
    })
    es.addEventListener('done', () => {
      if (stopped) return
      finish()
    })
    es.onerror = () => {
      // readyState=CLOSED 为致命失败（如 404）；CONNECTING 时浏览器自动重连，保持 connecting
      if (es && es.readyState === 2) status.value = 'error'
    }
  }

  function finish() {
    stopped = true
    status.value = 'done'
    close() // 收到 done 后主动关流：不再重连、不再收事件
  }

  function normalizeSnapshot(raw: unknown): ScanSnapshot {
    const d = (parseData(raw) ?? {}) as Record<string, unknown>
    return {
      scan_id: typeof d['scan_id'] === 'string' ? d['scan_id'] : '',
      target: typeof d['target'] === 'string' ? d['target'] : '',
      state: typeof d['state'] === 'string' ? d['state'] : '',
      phase: typeof d['phase'] === 'string' ? d['phase'] : null,
      findings_summary: plainRecord(d['findings_summary']),
      progress: plainRecord(d['progress']),
    }
  }

  if (typeof scanId === 'string') connect(scanId)
  else {
    connect(scanId.value)
    // sync：路由参数变化即刻换流（不等组件重渲染批次）
    watch(scanId, (id) => connect(id), { flush: 'sync' })
  }

  // 组件作用域内自动清理（composable 场景）
  if (getCurrentScope()) onScopeDispose(close)

  const state = computed(() => snapshot.value?.state ?? null)
  const phase = computed(() => snapshot.value?.phase ?? null)
  const findingsSummary = computed(() => snapshot.value?.findings_summary ?? {})
  const progress = computed(() => snapshot.value?.progress ?? {})

  return { snapshot, state, phase, findingsSummary, progress, newEvents, status, close }
}

function parseData(raw: unknown): unknown {
  if (typeof raw !== 'string') return raw ?? null
  try {
    return JSON.parse(raw)
  } catch {
    return null
  }
}

function plainRecord(raw: unknown): Record<string, number> {
  if (raw === null || typeof raw !== 'object') return {}
  const out: Record<string, number> = {}
  for (const [k, v] of Object.entries(raw as Record<string, unknown>)) {
    if (typeof v === 'number') out[k] = v
  }
  return out
}
