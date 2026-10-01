<script lang="ts">
/**
 * findings 表（照原型详情页 Findings 卡）：检测项/严重度/状态徽章/信号/判定理由。
 * 数据：GET /scans/{id}/findings（列表端点）；signal 列来自检测信号摘要（可缺省）。
 */
export interface FindingView {
  id: string
  check_id: string
  entry_id?: string | null
  severity: 'critical' | 'high' | 'medium' | 'low'
  cwe?: string | null
  status: 'candidate' | 'verified' | 'confirmed' | 'false_positive' | 'needs_review'
  signal?: string | null
  triage_reason?: string | null
}
</script>

<script setup lang="ts">
defineProps<{ findings: FindingView[] }>()

const SEVERITY_CLASS: Record<string, string> = {
  critical: 'sev-high',
  high: 'sev-high',
  medium: 'sev-medium',
  low: 'sev-low',
}
const SEVERITY_LABEL: Record<string, string> = {
  critical: 'critical',
  high: 'high',
  medium: 'medium',
  low: 'low',
}
/** 状态徽章（文字+点双编码）：阳性绿 · 待定黄 · 误报灰 */
const STATUS_BADGE: Record<string, string> = {
  verified: 'bg-green',
  confirmed: 'bg-green',
  candidate: 'bg-amber',
  needs_review: 'bg-amber',
  false_positive: 'bg-gray',
}
</script>

<template>
  <table class="tbl findings-table">
    <thead>
      <tr>
        <th>检测项</th>
        <th>严重度</th>
        <th>状态</th>
        <th>信号</th>
        <th>判定</th>
      </tr>
    </thead>
    <tbody>
      <tr v-if="findings.length === 0">
        <td colspan="5" class="empty">暂无 findings——扫描推进中或未发现漏洞。</td>
      </tr>
      <tr v-for="f in findings" :key="f.id" :data-finding="f.id">
        <td class="mono">{{ f.check_id }}<span v-if="f.entry_id" class="dim"> · {{ f.entry_id }}</span></td>
        <td :class="SEVERITY_CLASS[f.severity] ?? 'sev-low'">{{ SEVERITY_LABEL[f.severity] ?? f.severity }}</td>
        <td><span class="badge" :class="STATUS_BADGE[f.status] ?? 'bg-gray'"><span class="dot" />{{ f.status }}</span></td>
        <td class="signal">{{ f.signal ?? '—' }}</td>
        <td class="reason">{{ f.triage_reason ?? '—' }}</td>
      </tr>
    </tbody>
  </table>
</template>

<style scoped>
.dim {
  color: var(--text-3);
  font-size: 11px;
}
.signal,
.reason {
  color: var(--text-2);
  font-size: 12px;
}
.empty {
  color: var(--text-3);
  font-size: 12px;
  text-align: center;
  padding: var(--sp-4);
}
/* 照原型：high=critical 红 · medium 琥珀 · low 灰 */
.sev-high {
  color: var(--red-600);
  font-weight: 600;
}
.sev-medium {
  color: var(--amber-600);
  font-weight: 600;
}
.sev-low {
  color: var(--text-2);
  font-weight: 600;
}
</style>
