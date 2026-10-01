<script setup lang="ts">
import { ref } from 'vue'
import type { ScanEvent } from '../api/sse'

/**
 * 富时间线（照原型 .tl-ev 三列格式：时间 → 事件 → 内容）。
 * 数据来源：GET /scans/{id}/trace 的 events[] 与 SSE update 的 new_events[]
 * （ScanDetail 合并去重后传入）。每事件：彩色节点 + 时间 + 事件名 + 触发说明，
 * 点击行展开代码级详情块（状态迁移/phase/trigger/reason 原文）。
 */
const props = defineProps<{ events: ScanEvent[] }>()

const expanded = ref(new Set<number>())
function toggle(i: number) {
  const next = new Set(expanded.value)
  if (next.has(i)) next.delete(i)
  else next.add(i)
  expanded.value = next
}

/** 节点配色：ok=正向迁移（授权/完成）· now=执行中 · err=负向终态 · ''=中性 */
const OK_STATES = new Set(['authorized', 'completed'])
const ERR_STATES = new Set(['rejected', 'failed', 'cancelled'])
const NOW_STATES = new Set(['running', 'retesting'])

function dotClass(e: ScanEvent): string {
  if (OK_STATES.has(e.to_state) || e.trigger === 'approve') return 'ok'
  if (ERR_STATES.has(e.to_state)) return 'err'
  if (NOW_STATES.has(e.to_state)) return 'now'
  return ''
}

/** running→running 的迁移是 phase 推进（状态不变），事件名让位给 phase */
function isPhaseAdvance(e: ScanEvent): boolean {
  return e.from_state === 'running' && e.to_state === 'running' && !!e.phase
}

function eventName(e: ScanEvent): string {
  return isPhaseAdvance(e) ? e.phase! : e.to_state
}

function eventTag(e: ScanEvent): string {
  if (isPhaseAdvance(e)) return `${e.trigger} · phase 推进`
  return e.trigger
}

/** ISO 时间 → HH:MM:SS（本地时区）；不可解析回退原文 */
function clock(ts: string): string {
  const d = new Date(ts)
  if (Number.isNaN(d.getTime())) return ts || '—'
  const pad = (n: number) => String(n).padStart(2, '0')
  return `${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`
}
</script>

<template>
  <div class="tl">
    <div v-if="events.length === 0" class="tl-empty">暂无事件——扫描尚未产生状态迁移。</div>
    <div
      v-for="(e, i) in props.events"
      :key="`${e.ts}|${e.to_state}|${e.trigger}|${i}`"
      class="tl-ev"
      :class="dotClass(e)"
    >
      <div class="row1" role="button" tabindex="0" :aria-expanded="expanded.has(i)" @click="toggle(i)" @keydown.enter="toggle(i)">
        <span class="ts">{{ clock(e.ts) }}</span>
        <span class="nm">{{ eventName(e) }}</span>
        <span class="tag">{{ eventTag(e) }}</span>
        <span v-if="e.reason" class="tag dim">{{ e.reason }}</span>
        <span v-if="isPhaseAdvance(e)" class="cnt"><span class="badge bg-blue"><span class="dot" />{{ e.phase }}</span></span>
        <span class="chev" aria-hidden="true">{{ expanded.has(i) ? '▾' : '▸' }}</span>
      </div>
      <div v-if="expanded.has(i)" class="bd"><pre><span class="k">state</span>: <span class="hl">{{ e.from_state }}</span> → <span class="hl">{{ e.to_state }}</span>
<span class="k">phase</span>: {{ e.phase ?? '—' }}
<span class="k">trigger</span>: {{ e.trigger }}
<span class="k">reason</span>: {{ e.reason ?? '—' }}
<span class="k">ts</span>: {{ e.ts }}</pre></div>
    </div>
  </div>
</template>

<style scoped>
/* 照搬原型 .tl/.tl-ev：左侧竖线 + 彩色节点 + mono 详情块 */
.tl {
  border-left: 2px solid var(--border);
  margin-left: 8px;
}
.tl-empty {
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
.tl-ev.now::before {
  border-color: var(--action);
  background: var(--brand-50);
}
.tl-ev.err::before {
  border-color: var(--red-600);
  background: var(--red-50);
}
.row1 {
  display: flex;
  align-items: baseline;
  gap: 10px;
  cursor: pointer;
  user-select: none;
}
.row1:focus-visible {
  outline: none;
  box-shadow: 0 0 0 2px var(--surface), 0 0 0 4px var(--action);
  border-radius: var(--r-sm);
}
.ts {
  font-family: var(--font-mono);
  font-size: 11px;
  color: var(--text-3);
  min-width: 58px;
}
.nm {
  font-weight: 600;
  font-size: 13px;
  color: var(--text-1);
}
.tag {
  font-size: 11px;
  color: var(--text-3);
}
.tag.dim {
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
  max-width: 260px;
}
.cnt {
  display: inline-flex;
  gap: 6px;
  vertical-align: 1px;
}
.cnt .badge {
  font-size: 10px;
  padding: 1px 8px;
}
.chev {
  margin-left: auto;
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
.bd .hl {
  color: var(--text-1);
  font-weight: 500;
}
.bd .k {
  color: var(--action);
}
</style>
