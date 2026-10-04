<script lang="ts">
/**
 * HTTP trace 流（照原型 .trace-line）：时间 / 发起者 / 请求→状态码 / 耗时。
 * 数据：GET /scans/{id}/trace 的 http_traces[]（全部先留痕后发包的取证链），
 * 扫描进行期由详情页随 SSE update 增量重取、尾部追加。
 */
export interface HttpTraceView {
  id: string
  ts: string
  method: string
  url: string
  status: number | null
  latency_ms: number | null
  initiator: string
  body?: string | null
  finding_id?: string | null
}
</script>

<script setup lang="ts">
import { computed, ref } from 'vue'

const props = defineProps<{ traces: HttpTraceView[] }>()

/** 展示上限：进行期实时追加只保留最近 N 条，防长扫描把页面拖垮 */
const MAX_SHOWN = 100
const showAll = ref(false)

const shown = computed<HttpTraceView[]>(() =>
  showAll.value || props.traces.length <= MAX_SHOWN
    ? props.traces
    : props.traces.slice(-MAX_SHOWN),
)
const hiddenCount = computed(() => props.traces.length - shown.value.length)

function clock(ts: string): string {
  const d = new Date(ts)
  if (Number.isNaN(d.getTime())) return ts || '—'
  const pad = (n: number) => String(n).padStart(2, '0')
  return `${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`
}

/** payload 摘要：POST body 是表单编码，取非空且非常规值的字段展示（≤60 字符） */
function payloadOf(t: { method: string; url: string; body?: string | null }): string {
  if (!t.body) return ''
  try {
    const params = new URLSearchParams(t.body)
    for (const [k, v] of params) {
      if (v && (v.includes("'") || v.includes('"') || v.includes('<') || v.includes(';')
        || v.toUpperCase().includes('SLEEP') || v.toUpperCase().includes('SELECT')
        || v.toUpperCase().includes('WAITFOR') || v.toUpperCase().includes('BENCHMARK'))) {
        return `${k}=${v.length > 48 ? v.slice(0, 48) + '…' : v}`
      }
    }
    // 无明显注入特征：显示首个非空字段（登录/表单提交等）
    for (const [k, v] of params) {
      if (v) return `${k}=${v.length > 32 ? v.slice(0, 32) + '…' : v}`
    }
  } catch { /* 非 urlencoded（multipart 等）：截断展示 */ 
    return t.body.slice(0, 48) + (t.body.length > 48 ? '…' : '')
  }
  return ''
}

/** 状态码着色：≥400 红 · 其余绿 · 未回包（先留痕后发包窗口）灰 */
function statusClass(status: number | null): string {
  if (status === null) return 'pending'
  return status >= 400 ? 'err' : 'ok'
}
</script>

<template>
  <div class="trace-table">
    <div v-if="traces.length === 0" class="trace-empty">暂无出站请求——扫描尚未发包。</div>
    <template v-else>
      <div v-if="hiddenCount > 0" class="trace-more">
        已省略较早的 {{ hiddenCount }} 条，
        <button type="button" class="link" @click="showAll = true">显示全部 {{ traces.length }} 条</button>
      </div>
      <div v-for="t in shown" :key="t.id" class="trace-line" :data-trace="t.id">
        <span class="ts">{{ clock(t.ts) }}</span>
        <span class="ini">{{ t.initiator }}</span>
        <span class="req mono">
          {{ t.method }} {{ t.url }} →
          <b :class="statusClass(t.status)">{{ t.status === null ? '…' : t.status }}</b>
          <i v-if="t.latency_ms !== null && t.latency_ms !== undefined" class="lat">{{ t.latency_ms.toFixed(1) }}ms</i>
          <em v-if="payloadOf(t)" class="pl" :title="t.body ?? ''">{{ payloadOf(t) }}</em>
        </span>
      </div>
    </template>
  </div>
</template>

<style scoped>
/* 照搬原型 .trace-line */
.trace-line {
  display: flex;
  gap: 10px;
  font-family: var(--font-mono);
  font-size: 11.5px;
  padding: 2px 0;
}
.ts {
  color: var(--text-3);
}
.ini {
  min-width: 130px;
  color: var(--text-2);
}
.req {
  color: var(--text-1);
  overflow-wrap: anywhere;
}
.lat {
  font-style: normal;
  color: var(--text-3);
  margin-left: 6px;
}
.pl {
  font-style: normal;
  color: var(--brand-500, #2563eb);
  background: var(--surface-subtle, #f1f5f9);
  border: 1px solid var(--border-subtle, #e2e8f0);
  border-radius: 4px;
  padding: 0 5px;
  margin-left: 8px;
  font-size: 10.5px;
  overflow-wrap: anywhere;
}
.ok {
  color: var(--green-600);
}
.err {
  color: var(--red-600);
}
.pending {
  color: var(--text-3);
}
.trace-empty {
  font-size: 12px;
  color: var(--text-3);
  padding: var(--sp-2) 0;
}
.trace-more {
  font-size: 12px;
  color: var(--text-3);
  padding: var(--sp-1) 0 var(--sp-2);
}
.trace-more .link {
  border: 0;
  background: none;
  color: var(--brand-500, #2563eb);
  cursor: pointer;
  padding: 0;
  font-size: 12px;
  text-decoration: underline;
}
</style>
