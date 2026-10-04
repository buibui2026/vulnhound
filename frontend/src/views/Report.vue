<script setup lang="ts">
/**
 * 扫描报告页：md/html 切换 + ReportViewer 渲染 + 任务执行记录（scan_events + findings + trace）。
 */
import { computed, onMounted, ref, watch } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { api, apiScans, ApiError } from '../api/client'
import ReportViewer from '../components/ReportViewer.vue'

type ReportFormat = 'md' | 'html'

interface ScanEventRow {
  scan_id: string; from_state: string; to_state: string
  phase: string | null; trigger: string; reason: string | null; ts: string
}
interface HttpTraceRow {
  id: string; scan_id: string; method: string; url: string
  status: number | null; latency_ms: number | null
  initiator: string; finding_id: string | null; ts: string
}
interface TraceView { scan_id: string; events: ScanEventRow[]; http_traces: HttpTraceRow[] }
interface FindingRow {
  id: string; scan_id: string; check_id: string; entry_id: string
  severity: string; status: string; triage_reason: string | null
}

const route = useRoute()
const scanId = computed(() => String(route.params.id ?? ''))

const format = ref<ReportFormat>('md')
const content = ref('')
const loading = ref(false)
const error = ref('')

// 任务执行记录
const traceView = ref<TraceView | null>(null)
const findings = ref<FindingRow[]>([])

// —— 定向复测：勾选要二次确认的 findings → POST /scans/{id}/retest ——
const router = useRouter()
const retestChecked = ref<Set<string>>(new Set())
const retesting = ref(false)
const retestError = ref('')
/** 待确认态默认勾选；confirmed/false_positive 默认不勾（已定性） */
const PENDING = ['candidate', 'verified', 'needs_review']

watch(findings, (list) => {
  retestChecked.value = new Set(
    list.filter((f) => PENDING.includes(f.status)).map((f) => f.id),
  )
}, { immediate: true })

function toggleRetest(id: string) {
  const next = new Set(retestChecked.value)
  if (next.has(id)) next.delete(id)
  else next.add(id)
  retestChecked.value = next
}

async function startRetest() {
  if (retestChecked.value.size === 0 || retesting.value) return
  retesting.value = true
  retestError.value = ''
  try {
    await apiScans.retest(scanId.value, { finding_ids: [...retestChecked.value] })
    await router.push(`/scans/${scanId.value}`)
  } catch (e) {
    retestError.value = e instanceof ApiError ? e.message : '复测提交失败'
  } finally {
    retesting.value = false
  }
}

async function load(): Promise<void> {
  if (!scanId.value) return
  loading.value = true
  error.value = ''
  content.value = ''
  try {
    content.value = await api.get<string>(`/scans/${scanId.value}/report`, {
      query: { format: format.value },
    })
  } catch (e) {
    error.value = e instanceof Error ? e.message : '报告加载失败'
  } finally {
    loading.value = false
  }
}

async function loadTrace(): Promise<void> {
  if (!scanId.value) return
  try {
    traceView.value = await api.get<TraceView>(`/scans/${scanId.value}/trace`)
  } catch { /* 静默 */ }
}

async function loadFindings(): Promise<void> {
  if (!scanId.value) return
  try {
    findings.value = await api.get<FindingRow[]>(`/scans/${scanId.value}/findings`)
  } catch { findings.value = [] }
}

function switchFormat(f: ReportFormat): void {
  if (format.value === f) return
  format.value = f
  void load()
}

async function download(): Promise<void> {
  if (!content.value) return
  const mime = format.value === 'md' ? 'text/markdown' : 'text/html'
  const blob = new Blob([content.value], { type: mime })
  const url = URL.createObjectURL(blob)
  const a = document.createElement('a')
  a.href = url
  a.download = `vulnhound-report-${scanId.value}.${format.value}`
  a.click()
  URL.revokeObjectURL(url)
}

// 时间格式化：取 HH:MM:SS
function fmtTime(ts: string): string {
  if (!ts) return '—'
  try { return new Date(ts).toLocaleTimeString('zh-CN', { hour12: false }) } catch { return ts.slice(11, 19) }
}
// 日期格式化
function fmtDate(ts: string): string {
  if (!ts) return '—'
  try { return new Date(ts).toLocaleDateString('zh-CN') } catch { return ts.slice(0, 10) }
}

// 任务执行记录：scan_events + findings 合并按时间排序
interface TaskRecord {
  time: string; id: string; task: string; result: string
}
const taskRecords = computed<TaskRecord[]>(() => {
  const out: TaskRecord[] = []
  // 状态迁移事件
  if (traceView.value) {
    for (const e of traceView.value.events) {
      const phaseLabel = e.phase ? ` · ${e.phase}` : ''
      const reason = e.reason ? `（${e.reason}）` : ''
      out.push({
        time: e.ts, // 保留原始 ISO 用于排序
        id: `${e.from_state}→${e.to_state}`,
        task: `${e.to_state}${phaseLabel}`,
        result: `${e.trigger}${reason}`,
      })
    }
    // HTTP 请求（每个检测器的动作）
    for (const t of traceView.value.http_traces) {
      if (t.initiator.startsWith('detector:') || t.initiator.startsWith('verifier:') || t.initiator === 'baseline') {
        out.push({
          time: t.ts,
          id: t.id,
          task: `${t.initiator} ${t.method} ${t.url.replace(/^https?:\/\/[^/]+/, '')}`,
          result: `${t.status ?? '—'} · ${t.latency_ms?.toFixed(0) ?? '—'}ms`,
        })
      }
    }
  }
  // findings（无时间戳，放最后）
  for (const f of findings.value) {
    out.push({
      time: '',
      id: f.id,
      task: `finding · ${f.check_id}`,
      result: `${f.severity} · ${f.status}${f.triage_reason ? ` · ${f.triage_reason}` : ''}`,
    })
  }
  // 按时间排序（有时间戳的在前；无时间戳的 finding 在后）
  out.sort((a, b) => {
    if (!a.time && !b.time) return 0
    if (!a.time) return 1
    if (!b.time) return -1
    return a.time.localeCompare(b.time)
  })
  return out.map(r => ({ ...r, time: r.time ? fmtTime(r.time) : '—' }))
})

watch(scanId, () => { void load(); void loadTrace(); void loadFindings() })
onMounted(() => { void load(); void loadTrace(); void loadFindings() })
</script>

<template>
  <section data-page="scan-report">
    <div class="rep-head">
      <h2 class="page-title">
        扫描报告 · <span class="mono id">{{ scanId }}</span>
      </h2>
      <button
        class="btn btn-secondary btn-sm"
        type="button"
        :disabled="loading || content === ''"
        @click="download"
      >
        下载 {{ format === 'md' ? '.md' : '.html' }}
      </button>
    </div>

    <div class="rep-toolbar">
      <div class="vb-tabs" role="tablist" aria-label="报告格式">
        <button type="button" role="tab" :aria-selected="format === 'md'"
          :class="{ on: format === 'md' }" @click="switchFormat('md')">Markdown</button>
        <button type="button" role="tab" :aria-selected="format === 'html'"
          :class="{ on: format === 'html' }" @click="switchFormat('html')">HTML</button>
      </div>
    </div>

    <div v-if="error" class="rep-error" role="alert">{{ error }}</div>
    <ReportViewer v-else :format="format" :content="content" :loading="loading" />

    <!-- 定向复测：一次全面扫 → 勾选待确认项 → 二次扫描只测勾选范围 -->
    <div v-if="findings.length" class="card retest-card" data-section="retest">
      <h3>定向复测（勾选 {{ retestChecked.size }}/{{ findings.length }}）</h3>
      <div class="hint">
        二次扫描只重跑勾选发现对应的入口 × 检测项（含 LLM 深挖），未勾选的不发包——
        用于对候选/待复核项做确认。
      </div>
      <table class="tbl">
        <thead>
          <tr><th style="width:50px">复测</th><th>Finding</th><th>检测项</th><th>状态</th></tr>
        </thead>
        <tbody>
          <tr v-for="f in findings" :key="f.id" :data-retest-row="f.id">
            <td>
              <input
                type="checkbox"
                :checked="retestChecked.has(f.id)"
                :data-retest-check="f.id"
                @change="toggleRetest(f.id)"
              />
            </td>
            <td class="mono" style="font-size:11px">{{ f.id }}</td>
            <td class="mono">{{ f.check_id }}</td>
            <td><span class="badge" :class="f.status === 'confirmed' ? 'bg-green' : f.status === 'false_positive' ? 'bg-gray' : 'bg-amber'">{{ f.status }}</span></td>
          </tr>
        </tbody>
      </table>
      <div v-if="retestError" class="form-error">{{ retestError }}</div>
      <div style="margin-top:12px">
        <button
          class="btn btn-primary"
          :disabled="retestChecked.size === 0 || retesting"
          data-action="start-retest"
          @click="startRetest"
        >{{ retesting ? '提交中…' : `发起复测确认（${retestChecked.size} 项）` }}</button>
      </div>
    </div>

    <!-- 任务执行记录 -->
    <div v-if="taskRecords.length" class="card task-log" data-section="task-log">
      <h3>任务执行记录（{{ taskRecords.length }} 条）</h3>
      <div class="hint">扫描全过程的状态迁移、检测动作、发现结果——每条带时间与 ID。</div>
      <table class="tbl">
        <thead>
          <tr><th style="width:90px">时间</th><th style="width:260px">ID</th><th>任务</th><th>结果</th></tr>
        </thead>
        <tbody>
          <tr v-for="(r, i) in taskRecords" :key="i" :data-task-idx="i">
            <td class="mono ts">{{ r.time || '—' }}</td>
            <td class="mono">{{ r.id }}</td>
            <td>{{ r.task }}</td>
            <td class="result">{{ r.result }}</td>
          </tr>
        </tbody>
      </table>
    </div>

    <div class="pagefoot">
      <b>本页接口：</b>GET /scans/{id}/report · GET /scans/{id}/trace · GET /scans/{id}/findings
    </div>
  </section>
</template>

<style scoped>
.rep-head { display: flex; justify-content: space-between; align-items: center; margin-bottom: var(--sp-4); }
.page-title { font-size: 18px; font-weight: 600; }
.id { font-weight: 400; font-size: 14px; color: var(--text-2); }
.rep-toolbar { margin-bottom: var(--sp-4); }
.vb-tabs { display: flex; gap: 2px; background: var(--surface-subtle); border: 1px solid var(--border); border-radius: var(--r-md); padding: 3px; width: fit-content; }
.vb-tabs button { padding: 5px 14px; border-radius: var(--r-sm); font-size: 12px; color: var(--text-2); cursor: pointer; border: 0; background: none; }
.vb-tabs button.on { background: var(--surface); color: var(--text-1); box-shadow: var(--shadow-sm); font-weight: 500; }
.rep-error { background: var(--red-50); color: var(--red-600); border: 1px solid var(--red-100); border-radius: var(--r-md); padding: var(--sp-3) var(--sp-4); margin-bottom: var(--sp-4); }

.task-log { margin-top: var(--sp-6); }
.retest-card { margin-top: var(--sp-6); }
.task-log .ts { color: var(--text-3); font-size: 11px; white-space: nowrap; }
.task-log .result { color: var(--text-2); font-size: 12px; }
.task-log .mono { font-size: 11px; word-break: break-all; }
</style>
