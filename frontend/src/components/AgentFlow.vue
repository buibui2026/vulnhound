<script setup lang="ts">
/**
 * Agent 执行流时间线（照 prototype Runtime 页 .tl/.tl-ev 结构）。
 *
 * 逐事件渲染 task_start → llm_call → tool_call → output → done：
 * 头行 = 图标 + 时间 + 事件名 + 摘要（轮次/token↑↓/决策、工具权限徽章、总计），
 * 点击头行展开等宽字体详情块（payload 完整 JSON）。
 * 事件按 seq 排序（spec §6：seq 在同一 scan+role 内递增，故组件一次渲染一个 role）。
 */
import { computed, ref } from 'vue'
import type { AgentEvent, AgentEventType } from '../api/agent-events'

const props = defineProps<{
  events: AgentEvent[]
  /** 只渲染该角色的事件（缺省渲染全部，按 seq 排序） */
  role?: string
}>()

const shown = computed<AgentEvent[]>(() =>
  props.events
    .filter((e) => props.role === undefined || e.role === props.role)
    .slice()
    .sort((a, b) => a.seq - b.seq),
)

/* ---- 展开/收起（默认收起，done 无详情块） ---- */
const open = ref<Record<string, boolean>>({})
function hasDetail(e: AgentEvent): boolean {
  return e.event_type !== 'done'
}
function toggle(e: AgentEvent): void {
  if (!hasDetail(e)) return
  open.value = { ...open.value, [e.id]: !open.value[e.id] }
}

/* ---- 事件类型元数据 ---- */
const ICONS: Record<AgentEventType, string> = {
  task_start: '📋',
  llm_call: '🧠',
  tool_call: '🔧',
  output: '📤',
  done: '✅',
}

function num(p: Record<string, unknown>, k: string): number | undefined {
  const v = p[k]
  return typeof v === 'number' ? v : undefined
}
function str(p: Record<string, unknown>, k: string): string | undefined {
  const v = p[k]
  return typeof v === 'string' ? v : undefined
}

const cap = (r: string): string => r.charAt(0).toUpperCase() + r.slice(1)

function fmtTs(ts: string): string {
  const d = new Date(ts)
  if (Number.isNaN(d.getTime())) return ts
  const p = (n: number) => String(n).padStart(2, '0')
  return `${p(d.getHours())}:${p(d.getMinutes())}:${p(d.getSeconds())}`
}

/** 头行事件名 */
function title(e: AgentEvent): string {
  switch (e.event_type) {
    case 'task_start':
      return '任务下发'
    case 'llm_call': {
      const turn = num(e.payload, 'turn')
      return turn === undefined ? 'LLM 调用' : `LLM 轮 ${turn}`
    }
    case 'tool_call':
      return `工具调用 · ${str(e.payload, 'tool_name') ?? '?'}`
    case 'output':
      return `输出 · ${cap(e.role)}Output`
    case 'done':
      return `${cap(e.role)} 完成`
  }
}

/** 头行摘要 tag（决策内容 / schema 校验 / 完成统计） */
function summary(e: AgentEvent): string | undefined {
  switch (e.event_type) {
    case 'task_start':
      return `${cap(e.role)}Task → ${cap(e.role)}Agent`
    case 'llm_call':
      return str(e.payload, 'decision')
    case 'output':
      return e.payload.schema_valid === true ? 'schema 校验 ✓' : e.payload.schema_valid === false ? 'schema 校验 ✗' : undefined
    case 'done': {
      const turns = num(e.payload, 'total_turns')
      const tools = num(e.payload, 'total_tools')
      if (turns === undefined && tools === undefined) return undefined
      return `${turns ?? 0} 轮 · ${tools ?? 0} 次工具调用`
    }
    default:
      return undefined
  }
}

/** 头行右侧 token 统计 */
function tokens(e: AgentEvent): string | undefined {
  if (e.event_type === 'llm_call') {
    const inn = num(e.payload, 'tokens_in')
    const out = num(e.payload, 'tokens_out')
    if (inn === undefined && out === undefined) return undefined
    return `↑${inn ?? 0} ↓${out ?? 0} tok`
  }
  if (e.event_type === 'done') {
    const total = num(e.payload, 'total_tokens')
    return total === undefined ? undefined : `总 ${total.toLocaleString()} tok`
  }
  return undefined
}

/** 工具调用权限徽章色（safe=本地只读 · network=出站过门卫） */
function permClass(e: AgentEvent): string | undefined {
  const perm = str(e.payload, 'permission')
  if (perm === 'safe') return 'bg-blue'
  if (perm === 'network') return 'bg-amber'
  return perm === undefined ? undefined : 'bg-gray'
}

function detailJson(e: AgentEvent): string {
  return JSON.stringify(e.payload, null, 2)
}
</script>

<template>
  <div class="tl">
    <div v-if="shown.length === 0" class="empty">暂无执行流事件</div>
    <div
      v-for="e in shown"
      :key="e.id"
      class="tl-ev"
      :class="{ ok: e.event_type === 'done', tog: hasDetail(e), open: open[e.id] }"
      :data-event-type="e.event_type"
      :data-seq="e.seq"
    >
      <div class="row1" @click="toggle(e)">
        <span class="ts">{{ fmtTs(e.ts) }}</span>
        <span class="ev-ic" aria-hidden="true">{{ ICONS[e.event_type] }}</span>
        <span class="nm">{{ title(e) }}</span>
        <span
          v-if="e.event_type === 'tool_call' && str(e.payload, 'permission')"
          class="badge perm"
          :class="permClass(e)"
        >
          <span class="dot"></span>{{ str(e.payload, 'permission') }}
        </span>
        <span v-if="summary(e)" class="tag dec" :title="summary(e)">{{ summary(e) }}</span>
        <span v-if="tokens(e)" class="tag tok">{{ tokens(e) }}</span>
        <span v-if="hasDetail(e)" class="exp" aria-hidden="true">{{ open[e.id] ? '▾' : '▸' }}</span>
      </div>
      <div v-if="hasDetail(e) && open[e.id]" class="bd"><pre>{{ detailJson(e) }}</pre></div>
    </div>
  </div>
</template>

<style scoped>
/* 照 prototype「详情页 · 富时间线」的 .tl/.tl-ev 结构 */
.tl {
  border-left: 2px solid var(--border);
  margin-left: 8px;
  padding-left: 0;
}
.empty {
  font-size: 12px;
  color: var(--text-3);
  padding: var(--sp-2) 0 var(--sp-2) var(--sp-5);
}
.tl-ev {
  position: relative;
  padding: 0 0 var(--sp-2) var(--sp-5);
}
.tl-ev::before {
  content: '';
  position: absolute;
  left: -7px;
  top: 6px;
  width: 12px;
  height: 12px;
  border-radius: 50%;
  background: var(--surface);
  border: 2px solid var(--gray-300);
  z-index: 1;
}
.tl-ev.ok::before {
  border-color: var(--green-600);
  background: var(--green-50);
}
.tl-ev.tog .row1 {
  cursor: pointer;
}
.tl-ev.tog .row1:hover .nm {
  color: var(--action);
}
.row1 {
  display: flex;
  align-items: baseline;
  gap: 10px;
  min-width: 0;
}
.ts {
  font-family: var(--font-mono);
  font-size: 11px;
  color: var(--text-3);
  min-width: 58px;
}
.ev-ic {
  font-size: 13px;
  line-height: 1;
}
.nm {
  font-weight: 600;
  font-size: 13px;
  color: var(--text-1);
  white-space: nowrap;
}
.tag {
  font-size: 11px;
  color: var(--text-3);
  min-width: 0;
}
.tag.dec {
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
  max-width: 340px;
}
.tag.tok {
  font-family: var(--font-mono);
  font-size: 10px;
  margin-left: auto;
  white-space: nowrap;
}
.badge.perm {
  font-size: 10px;
  padding: 0 8px;
}
.exp {
  font-size: 10px;
  color: var(--text-3);
}
.bd {
  margin-top: 4px;
  background: var(--surface-subtle);
  border: 1px solid var(--border-subtle);
  border-radius: var(--r-sm);
  padding: 8px 12px;
  font-family: var(--font-mono);
  font-size: 11px;
  line-height: 1.7;
  color: var(--text-2);
  overflow-x: auto;
}
.bd pre {
  margin: 0;
  white-space: pre-wrap;
  word-break: break-all;
  font-family: inherit;
}
</style>
