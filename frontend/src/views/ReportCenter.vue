<script setup lang="ts">
/**
 * 报告中心：所有可出报告的扫描（completed/failed）一览，按目标过滤后
 * 点选要看的那份报告。侧栏「报告」入口；/report/latest 仍直达最新。
 */
import { computed, onMounted, ref } from 'vue'
import { api, ApiError } from '../api/client'
import type { ScanSnapshot } from '../api/sse'

const scans = ref<ScanSnapshot[]>([])
const loading = ref(true)
const error = ref('')
const targetFilter = ref('') // 空=全部目标
const onlyCompleted = ref(true) // 默认只列已完成的报告
const deleting = ref('')

/** 运行时长：updated_at − created_at → "1分23秒" / "58秒"；缺时间显示 — */
function fmtDuration(s: ScanSnapshot): string {
  if (!s.created_at || !s.updated_at) return '—'
  const ms = new Date(s.updated_at).getTime() - new Date(s.created_at).getTime()
  if (!Number.isFinite(ms) || ms < 0) return '—'
  const sec = Math.round(ms / 1000)
  if (sec < 60) return `${sec}秒`
  const min = Math.floor(sec / 60)
  if (min < 60) return `${min}分${sec % 60}秒`
  return `${Math.floor(min / 60)}时${min % 60}分`
}

async function remove(s: ScanSnapshot): Promise<void> {
  if (!confirm(`确认删除扫描 ${s.scan_id} 的报告？其 findings/trace/事件将一并删除。`)) return
  deleting.value = s.scan_id
  try {
    await api.del(`/scans/${s.scan_id}`)
    await load()
  } catch (e) {
    alert(`删除失败：${e instanceof ApiError ? e.message : e}`)
  } finally {
    deleting.value = ''
  }
}

/** 可出报告的扫描：completed 恒有；failed 半程也有部分 findings 可看（开关放开） */
const reportable = computed<ScanSnapshot[]>(() =>
  scans.value.filter((s) =>
    onlyCompleted.value ? s.state === 'completed'
      : s.state === 'completed' || s.state === 'failed'),
)

const targets = computed<string[]>(() =>
  [...new Set(reportable.value.map((s) => s.target))].sort(),
)

const shown = computed<ScanSnapshot[]>(() =>
  targetFilter.value
    ? reportable.value.filter((s) => s.target === targetFilter.value)
    : reportable.value,
)

async function load(): Promise<void> {
  loading.value = true
  try {
    scans.value = await api.get<ScanSnapshot[]>('/scans')
    error.value = ''
  } catch (e) {
    if (e instanceof ApiError) error.value = e.message
  } finally {
    loading.value = false
  }
}

/** findings 徽章串：confirmed × N · needs_review × N（只显示非零） */
function summaryChips(s: ScanSnapshot): string[] {
  return Object.entries(s.findings_summary ?? {})
    .filter(([, n]) => n > 0)
    .map(([st, n]) => `${st} × ${n}`)
}

function fmtTime(iso?: string): string {
  if (!iso) return '—'
  const d = new Date(iso)
  if (Number.isNaN(d.getTime())) return '—'
  const pad = (n: number) => String(n).padStart(2, '0')
  return `${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`
}

onMounted(load)
</script>

<template>
  <section data-page="reports">
    <h2 class="page-title">报告</h2>
    <p class="page-sub">选择一份扫描报告查看——可按目标过滤，只看自己想要的。</p>

    <div v-if="error" class="load-error">加载失败：{{ error }}</div>

    <!-- 过滤行：目标下拉 + 完成开关 -->
    <div class="filter-row">
      <select v-model="targetFilter" class="pick" data-filter="target">
        <option value="">全部目标（{{ reportable.length }}）</option>
        <option v-for="t in targets" :key="t" :value="t">{{ t }}</option>
      </select>
      <label class="switch">
        <input v-model="onlyCompleted" type="checkbox" data-filter="completed-only">
        <span>仅已完成</span>
      </label>
    </div>

    <table v-if="shown.length" class="tbl">
      <thead>
        <tr>
          <th>扫描 ID</th>
          <th>目标</th>
          <th>状态</th>
          <th>Findings</th>
          <th>出站请求</th>
          <th>运行时长</th>
          <th>时间</th>
          <th>查看报告</th>
          <th>删除</th>
        </tr>
      </thead>
      <tbody>
        <tr v-for="s in shown" :key="s.scan_id" :data-report="s.scan_id" class="clickable"
            @click="$router.push(`/scans/${s.scan_id}/report`)">
          <td class="mono scan-id">{{ s.scan_id }}</td>
          <td class="mono">{{ s.target }}</td>
          <td>
            <span class="badge" :class="s.state === 'completed' ? 'bg-green' : 'bg-red'">
              <span class="dot" />{{ s.state }}
            </span>
          </td>
          <td class="mono chips">
            <span v-for="c in summaryChips(s)" :key="c" class="chip">{{ c }}</span>
            <span v-if="!summaryChips(s).length" class="chip zero">无发现</span>
          </td>
          <td class="mono">{{ s.progress['requests_sent'] ?? 0 }}</td>
          <td class="mono dur">{{ fmtDuration(s) }}</td>
          <td class="mono ts">{{ fmtTime(s.created_at) }}</td>
          <td class="act">
            <router-link :to="`/scans/${s.scan_id}/report`" class="btn btn-primary btn-sm"
                         @click.stop>查看报告</router-link>
          </td>
          <td class="act">
            <button
              class="btn btn-danger btn-sm"
              :disabled="deleting === s.scan_id"
              :data-del="s.scan_id"
              @click.stop="remove(s)"
            >{{ deleting === s.scan_id ? '删除中…' : '删除' }}</button>
          </td>
        </tr>
      </tbody>
    </table>
    <div v-else-if="!loading" class="empty">
      {{ reportable.length === 0 ? '暂无已完成的扫描——先从「目标与授权」发起一次。' : '该目标暂无报告。' }}
    </div>
    <div v-else class="empty">加载中…</div>

    <div class="pagefoot">
      <b>本页接口：</b>GET /scans（created_at + findings_summary）· 报告正文 GET /scans/{id}/report
    </div>
  </section>
</template>

<style scoped>
.page-title { font-size: 18px; font-weight: 600; margin-bottom: 4px; }
.page-sub { font-size: 12px; color: var(--text-2); margin-bottom: 16px; }
.load-error {
  background: var(--red-50); color: var(--red-600); border: 1px solid var(--red-100);
  border-radius: var(--r-md); font-size: 12px; padding: 8px 12px; margin-bottom: var(--sp-3);
}
.filter-row { display: flex; gap: 12px; align-items: center; margin-bottom: var(--sp-3); }
.pick {
  background: var(--surface); color: var(--text-1); border: 1px solid var(--border);
  border-radius: var(--r-md); padding: 5px 10px; font-size: 12px; min-width: 240px;
}
.switch { display: flex; align-items: center; gap: 6px; font-size: 12px; color: var(--text-2); }
.clickable { cursor: pointer; }
.clickable:hover { background: var(--surface-subtle); }
.scan-id { font-size: 11px; color: var(--brand-500); font-weight: 600; }
.ts { font-size: 11px; color: var(--text-3); white-space: nowrap; }
.dur { font-size: 11px; color: var(--text-2); white-space: nowrap; }
.act { white-space: nowrap; text-align: center; }
.chips { font-size: 11px; }
.chip {
  display: inline-block; background: var(--surface-subtle); border: 1px solid var(--border-subtle);
  border-radius: var(--r-sm); padding: 1px 6px; margin-right: 4px; white-space: nowrap;
}
.chip.zero { color: var(--text-3); }
.empty { color: var(--text-3); font-size: 12px; text-align: center; padding: var(--sp-4); }
</style>
