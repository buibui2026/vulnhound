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
  finding_id?: string | null
}
</script>

<script setup lang="ts">
defineProps<{ traces: HttpTraceView[] }>()

function clock(ts: string): string {
  const d = new Date(ts)
  if (Number.isNaN(d.getTime())) return ts || '—'
  const pad = (n: number) => String(n).padStart(2, '0')
  return `${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`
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
    <div v-for="t in traces" :key="t.id" class="trace-line" :data-trace="t.id">
      <span class="ts">{{ clock(t.ts) }}</span>
      <span class="ini">{{ t.initiator }}</span>
      <span class="req mono">
        {{ t.method }} {{ t.url }} →
        <b :class="statusClass(t.status)">{{ t.status === null ? '…' : t.status }}</b>
        <i v-if="t.latency_ms !== null && t.latency_ms !== undefined" class="lat">{{ t.latency_ms.toFixed(1) }}ms</i>
      </span>
    </div>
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
</style>
