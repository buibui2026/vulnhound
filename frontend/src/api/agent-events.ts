/**
 * Agent 执行流事件（spec §6）：GET /scans/{id}/agent-events。
 *
 * B 线（SSE + agent_events 表）合入前端可用前，先以 mock 数据驱动
 * AgentFlow 组件开发；端点就绪后把 USE_MOCK 置为 false 即切换真实数据，
 * URL 已按契约硬编码为 /scans/{id}/agent-events。
 */
import { api } from './client'

/** TODO(B 线合入后): 置为 false 走真实端点 */
const USE_MOCK = false

export type AgentEventType = 'task_start' | 'llm_call' | 'tool_call' | 'output' | 'done'

/** spec §6 agent_events 行结构（payload_json 已展开为 payload 对象） */
export interface AgentEvent {
  id: string
  scan_id: string
  role: string
  seq: number
  event_type: AgentEventType
  ts: string
  payload: Record<string, unknown>
}

/** 真实端点 URL（B 线契约，勿改） */
export function agentEventsUrl(scanId: string): string {
  return `/scans/${scanId}/agent-events`
}

/** 取一个扫描的结构化 Agent 执行流事件（按 role 分组、组内 seq 递增） */
export async function getAgentEvents(scanId: string): Promise<AgentEvent[]> {
  if (USE_MOCK) return mockAgentEvents(scanId)
  return api.get<AgentEvent[]>(agentEventsUrl(scanId))
}

/* ------------------------------------------------------------------ */
/* mock：照 prototype Runtime 页的 recon/triage 执行流构造示例事件 */
/* ------------------------------------------------------------------ */

function mockAgentEvents(scanId: string): AgentEvent[] {
  const base = { scan_id: scanId } as const
  return [
    // ---- recon：3 轮 LLM · 3 次工具调用（原型完整回放） ----
    { ...base, id: `${scanId}-recon-001`, role: 'recon', seq: 1, event_type: 'task_start', ts: '2026-10-01T14:02:41+08:00',
      payload: { task_json: { scan_id: scanId, sitemap_digest: '6 entries · url×4 · login×1 · upload×1', target_hint: 'http://localhost:8080/' } } },
    { ...base, id: `${scanId}-recon-002`, role: 'recon', seq: 2, event_type: 'llm_call', ts: '2026-10-01T14:02:42+08:00',
      payload: { turn: 1, tokens_in: 890, tokens_out: 156, message_digest: 'sha256:9f21c0',
        decision: '调用工具 load_skill(name="web-recon-patterns")' } },
    { ...base, id: `${scanId}-recon-003`, role: 'recon', seq: 3, event_type: 'tool_call', ts: '2026-10-01T14:02:42+08:00',
      payload: { tool_name: 'load_skill', permission: 'safe', args_json: { name: 'web-recon-patterns' },
        result_json: 'SKILL.md 全文加载（1.8k 字）· 注入下一轮 system prompt', trace_id: null } },
    { ...base, id: `${scanId}-recon-004`, role: 'recon', seq: 4, event_type: 'llm_call', ts: '2026-10-01T14:02:43+08:00',
      payload: { turn: 2, tokens_in: 2400, tokens_out: 312, message_digest: 'sha256:4bd7aa',
        decision: '调用工具 get_sitemap(scan_id="' + scanId + '")' } },
    { ...base, id: `${scanId}-recon-005`, role: 'recon', seq: 5, event_type: 'tool_call', ts: '2026-10-01T14:02:43+08:00',
      payload: { tool_name: 'get_sitemap', permission: 'safe', args_json: { scan_id: scanId },
        result_json: '6 entries · url×4 · login×1 · upload×1 · pages_crawled=3', trace_id: null } },
    { ...base, id: `${scanId}-recon-006`, role: 'recon', seq: 6, event_type: 'llm_call', ts: '2026-10-01T14:02:44+08:00',
      payload: { turn: 3, tokens_in: 2100, tokens_out: 489, message_digest: 'sha256:e08f31',
        decision: '产出最终输出（ReconOutput），不再调用工具' } },
    { ...base, id: `${scanId}-recon-007`, role: 'recon', seq: 7, event_type: 'output', ts: '2026-10-01T14:02:44+08:00',
      payload: { schema_valid: true, output_json: {
        decisions: [
          { entry_id: 'e0', testable: true, reason: '登录后表单，参数 id 数字型', priority: 'high' },
          { entry_id: 'e1', testable: true, reason: '反射上下文，文本参数', priority: 'high' },
          { entry_id: 'e4', testable: false, reason: '安装向导，无输入面', priority: 'low' },
        ],
        login_plan: { login_url: '/login.php', credentials_ref: 'VH_LAB_USER', verify_selector: 'Logout' },
      } } },
    { ...base, id: `${scanId}-recon-008`, role: 'recon', seq: 8, event_type: 'tool_call', ts: '2026-10-01T14:02:44+08:00',
      payload: { tool_name: 'http_request', permission: 'network',
        args_json: { method: 'POST', url: '/login.php', body: 'username=admin&password=***' },
        result_json: '200 · PHPSESSID=abc… · 页面含 "Logout" → 会话建立 ✓', trace_id: 'tr-013' } },
    { ...base, id: `${scanId}-recon-009`, role: 'recon', seq: 9, event_type: 'done', ts: '2026-10-01T14:02:44+08:00',
      payload: { total_turns: 3, total_tokens: 6357, total_tools: 3 } },

    // ---- triage：1 轮 LLM（原型 f-002 误报研判） ----
    { ...base, id: `${scanId}-triage-001`, role: 'triage', seq: 1, event_type: 'task_start', ts: '2026-10-01T14:03:02+08:00',
      payload: { task_json: { finding: 'sqli-error · e0 · verified', baseline: '200 · 52ms',
        trace_digest: 'GET 200 52ms; GET 500 61ms; GET 500 58ms' } } },
    { ...base, id: `${scanId}-triage-002`, role: 'triage', seq: 2, event_type: 'llm_call', ts: '2026-10-01T14:03:03+08:00',
      payload: { turn: 1, tokens_in: 1200, tokens_out: 89, message_digest: 'sha256:77aa02',
        decision: '调用工具 submit_triage("f-002", "confirmed", reason)' } },
    { ...base, id: `${scanId}-triage-003`, role: 'triage', seq: 3, event_type: 'output', ts: '2026-10-01T14:03:03+08:00',
      payload: { schema_valid: true, output_json: {
        verdict: 'confirmed',
        reason: '500 响应稳定重放两次，与基线 200 差异显著，报错内容含 SQL 语法提示——真阳性，建议优先修复',
      } } },
    { ...base, id: `${scanId}-triage-004`, role: 'triage', seq: 4, event_type: 'done', ts: '2026-10-01T14:03:04+08:00',
      payload: { total_turns: 1, total_tokens: 1289, total_tools: 1 } },
  ]
}
