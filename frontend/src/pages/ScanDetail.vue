<script setup lang="ts">
import { computed, onMounted, onUnmounted, ref, watch } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { api, ApiError } from '../api/client'
import { useScanStream, type ScanEvent, type ScanSnapshot } from '../api/sse'
import PhaseBar from '../components/PhaseBar.vue'
import FindingsTable, { type FindingView } from '../components/FindingsTable.vue'
import TraceTable, { type HttpTraceView } from '../components/TraceTable.vue'

/**
 * 扫描详情（照原型 ⑤/⑤b）：状态徽章 + phase 进度条 + 审批卡片（awaiting 时）
 * + 富时间线（trace events ∪ SSE new_events 去重合并）+ findings 表 + trace 流。
 * 实时性：SSE（GET /scans/{id}/events）；连接失败（B 线未合入/后端重启）时
 * 降级为 5s 轮询 GET /scans/{id} + trace，页面不空转。
 */
const POLL_FALLBACK_MS = 5000

const route = useRoute()
const scanId = computed(() => String(route.params.id ?? ''))
const stream = useScanStream(scanId)

// —— 基础数据（SSE 之外的补充拉取） ——
const initialSnapshot = ref<ScanSnapshot | null>(null)
const traceEvents = ref<ScanEvent[]>([])
const traces = ref<HttpTraceView[]>([])
const findings = ref<FindingView[]>([])
const pageError = ref('')

/** 展示快照：SSE 首帧优先，未连上时用 GET /scans/{id} 兜底 */
const snap = computed<ScanSnapshot | null>(() => stream.snapshot.value ?? initialSnapshot.value)
const state = computed(() => snap.value?.state ?? null)
const requestsSent = computed(() => snap.value?.progress['requests_sent'] ?? 0)
/** findings 计数徽章：读合并快照（SSE 未连上时 GET 快照的 summary 也要能显示） */
const findingsSummaryView = computed<Record<string, number>>(() => snap.value?.findings_summary ?? {})
const findingsTotal = computed(() => Object.values(findingsSummaryView.value).reduce((a, b) => a + b, 0))

async function loadScan() {
  try {
    initialSnapshot.value = await api.get<ScanSnapshot>(`/scans/${scanId.value}`)
    pageError.value = ''
  } catch (e) {
    if (e instanceof ApiError && e.status === 404) pageError.value = `扫描 ${scanId.value} 不存在`
    else if (e instanceof ApiError) pageError.value = e.message
  }
}

async function loadTrace() {
  try {
    const view = await api.get<{ events: ScanEvent[]; http_traces: HttpTraceView[] }>(
      `/scans/${scanId.value}/trace`,
    )
    traceEvents.value = view.events
    traces.value = view.http_traces
  } catch {
    /* trace 拉取失败不打断页面：SSE new_events 仍会推进时间线 */
  }
}

/** findings 列表：列表端点就绪前（404）静默降级为 summary 计数徽章 */
let findingsEndpointDead = false
async function loadFindings() {
  if (findingsEndpointDead) return
  try {
    findings.value = await api.get<FindingView[]>(`/scans/${scanId.value}/findings`)
  } catch {
    findingsEndpointDead = true // 首个 404 后不再重试（页面仍显示 summary）
  }
}

// —— SSE 驱动的增量刷新：出站请求数变化 → trace 追加；findings 计数变化 → findings 表 ——
watch(
  () => stream.progress.value['requests_sent'],
  (nv, ov) => {
    if (nv !== ov && nv !== undefined) void loadTrace()
  },
)
watch(findingsTotal, (nv, ov) => {
  if (nv !== ov && nv > 0) void loadFindings()
})
// 流结束：终帧全量对齐（trace/findings/snapshot 一次性刷新）
watch(stream.status, (s) => {
  if (s === 'done') {
    void loadTrace()
    void loadFindings()
    void loadScan()
  }
})

// —— SSE 失败降级：5s 轮询快照 + trace（B 线端点未就绪/断连时页面不空转） ——
let pollTimer: ReturnType<typeof setInterval> | null = null
watch(stream.status, (s) => {
  if (s === 'error' && pollTimer === null) {
    pollTimer = setInterval(() => {
      void loadScan()
      void loadTrace()
    }, POLL_FALLBACK_MS)
  } else if (s !== 'error' && pollTimer !== null) {
    clearInterval(pollTimer)
    pollTimer = null
  }
})

// —— 扫描完成 → 自动跳 Agent Runtime（Agent 开始研判；仅对页面上由活跃态转完成的扫描生效，
//    直接打开历史扫描详情不跳，否则永远看不了旧报告） ——
const router = useRouter()
const TERMINAL = ['completed', 'failed', 'rejected', 'cancelled']
const initialState = ref<string | null>(null)
let jumped = false
watch(state, (s) => {
  if (s === null) return
  if (initialState.value === null) {
    initialState.value = s
    return
  }
  if (s === 'completed' && !TERMINAL.includes(initialState.value) && !jumped) {
    jumped = true
    // 稍等终帧数据落库（trace/findings 对齐），再跳执行流
    setTimeout(() => { void router.push(`/runtime?scan=${scanId.value}`) }, 800)
  }
})

// —— 引擎段完成（门控暂停）→ 人工发起 LLM 逐项测试 ——
const startingAgents = ref(false)
const showAgentGate = computed(() => state.value === 'paused')

async function startAgents(): Promise<void> {
  if (startingAgents.value) return
  startingAgents.value = true
  try {
    await api.post(`/scans/${scanId.value}/resume`)
    await router.push(`/runtime?scan=${scanId.value}`)
  } catch (e) {
    alert(`启动 LLM 测试失败：${e instanceof ApiError ? e.message : e}`)
  } finally {
    startingAgents.value = false
  }
}

// —— 审批卡片（state=awaiting_approval 时渲染；决策走 POST /scans/{id}/approve） ——
interface ApprovalRequestView {
  target: string
  requested_check_ids: string[]
  expires_options: number[]
}
const approvalReq = ref<ApprovalRequestView | null>(null)
const checkedChecks = ref<Set<string>>(new Set())
const ttlDays = ref(30)
const submitting = ref(false)
const approvalError = ref('')

watch(
  state,
  async (s) => {
    if (s === 'awaiting_approval' && approvalReq.value === null) {
      try {
        const view = await api.get<{ request: ApprovalRequestView }>(`/scans/${scanId.value}/approval`)
        approvalReq.value = view.request
        checkedChecks.value = new Set(view.request.requested_check_ids)
        ttlDays.value = view.request.expires_options[0] ?? 30
      } catch {
        approvalError.value = '审批单拉取失败，请刷新重试'
      }
    } else if (s !== 'awaiting_approval') {
      approvalReq.value = null // 决策生效（SSE 推进 authorized/rejected）后卡片消失
    }
  },
  { immediate: true },
)

function toggleCheck(id: string) {
  const next = new Set(checkedChecks.value)
  if (next.has(id)) next.delete(id)
  else next.add(id)
  checkedChecks.value = next
}

async function decide(approved: boolean) {
  submitting.value = true
  approvalError.value = ''
  try {
    await api.post(`/scans/${scanId.value}/approve`, {
      approved,
      approved_check_ids: [...checkedChecks.value],
      ttl_days: ttlDays.value,
    })
    await loadScan() // SSE update 随后到达；这里先行刷新徽章
  } catch (e) {
    approvalError.value = e instanceof ApiError ? e.message : '决策提交失败'
  } finally {
    submitting.value = false
  }
}

// —— 头部状态徽章（与列表页同映射） ——
function stateBadge(s: string | null): { cls: string; pulse?: boolean } {
  switch (s) {
    case 'running':
    case 'retesting':
      return { cls: 'bg-blue', pulse: true }
    case 'awaiting_approval':
      return { cls: 'bg-amber' }
    case 'completed':
      return { cls: 'bg-green' }
    case 'failed':
    case 'rejected':
    case 'cancelled':
      return { cls: 'bg-red' }
    case 'paused':
      return { cls: 'bg-gray' }
    default:
      return { cls: 'bg-blue' }
  }
}

const SSE_STATUS_TEXT: Record<string, string> = {
  connecting: 'SSE 连接中',
  open: 'SSE 已连接',
  done: 'SSE 已结束',
  error: 'SSE 不可用·轮询降级',
}

onMounted(() => {
  void loadScan()
  void loadTrace()
  void loadFindings()
})
onUnmounted(() => {
  if (pollTimer !== null) clearInterval(pollTimer)
})

// —— Agent 执行流（自动加载本扫描的事件，不需要选择） ——
const agentEvents = ref<AgentEvent[]>([])
const agentFlowRoles = computed<string[]>(() => [...new Set(agentEvents.value.map((e) => e.role))])

async function loadAgentEvents(): Promise<void> {
  if (!scanId.value) return
  try {
    agentEvents.value = await getAgentEvents(scanId.value)
  } catch { agentEvents.value = [] }
}
</script>

<template>
  <section data-page="scan-detail">
    <div v-if="pageError" class="page-error">{{ pageError }}</div>

    <template v-else>
      <!-- 头部：徽章 + id + 目标 + 请求数 + SSE 状态 -->
      <div class="detail-head">
        <span class="badge" :class="stateBadge(state).cls">
          <span class="dot" :class="{ pulse: stateBadge(state).pulse }" />{{ state ?? '…' }}
        </span>
        <span class="mono meta">{{ scanId }}</span>
        <span class="mono meta">{{ snap?.target }}</span>
        <span class="meta-text">{{ requestsSent }} reqs · {{ SSE_STATUS_TEXT[stream.status.value] ?? stream.status.value }}</span>
      </div>

      <PhaseBar :phase="stream.phase.value" :phases-done="snap?.progress['phases_done'] ?? 0" :state="state" />

      <!-- 审批卡片：awaiting_approval 时渲染 -->
      <div v-if="state === 'awaiting_approval'" class="card approval-card" data-approval-card>
        <h3>⏳ 等待授权审批</h3>
        <div class="hint">
          该目标尚未授权，扫描已暂停。批准后立即开始执行；拒绝则结束。
        </div>
        <div v-if="approvalError" class="approval-error">{{ approvalError }}</div>
        <template v-if="approvalReq">
          <div v-for="id in approvalReq.requested_check_ids" :key="id" class="check">
            <input
              type="checkbox"
              :checked="checkedChecks.has(id)"
              @change="toggleCheck(id)"
            />
            <span class="mono">{{ id }}</span>
            <span v-if="id === 'file-upload'" class="destructive">⚠ destructive</span>
          </div>
          <div class="field ttl">
            <label>有效期</label>
            <select v-model.number="ttlDays">
              <option v-for="d in approvalReq.expires_options" :key="d" :value="d">{{ d }} 天</option>
            </select>
          </div>
        </template>
        <div v-else class="hint">审批单加载中…</div>
        <div class="ops">
          <button class="btn btn-primary" :disabled="submitting || checkedChecks.size === 0" @click="decide(true)">
            批准并开始
          </button>
          <button class="btn btn-danger" :disabled="submitting" @click="decide(false)">拒绝</button>
        </div>
      </div>

      <!-- ① HTTP Trace：全盘扫描（先留痕后发包，实时追加） -->
      <div class="card">
        <h3>HTTP Trace（{{ traces.length }} · 实时追加）</h3>
        <TraceTable :traces="traces" />
      </div>

      <!-- ② Findings：具体事项 · 严重度 · 判定（列表端点就绪前显示 summary 徽章） -->
      <div class="card">
        <h3>
          Findings（{{ findings.length > 0 ? findings.length : findingsTotal }})
          <span v-for="(count, st) in findingsSummaryView" :key="st" class="badge bg-gray summary-chip">
            <span class="dot" />{{ st }} × {{ count }}
          </span>
        </h3>
        <FindingsTable :findings="findings" />
      </div>

      <!-- ③ 引擎扫描完成（门控暂停）→ 人工发起 LLM 逐项测试 -->
      <div v-if="showAgentGate" class="card agent-gate" data-section="agent-gate">
        <h3>引擎扫描完成</h3>
        <p class="hint">
          上面的 Findings 是确定性引擎的全盘结果。点击下方按钮，Agent 将对每一个细项
          自行编写测试用例、发包验证、查看结果并判断是否继续深挖，全部跑完后生成报告。
        </p>
        <button
          class="btn btn-primary"
          style="display:inline-flex"
          data-action="llm-test"
          :disabled="startingAgents"
          @click="startAgents"
        >{{ startingAgents ? '启动中…' : '🧠 通过 LLM 进行测试（Agent 逐项复核）' }}</button>
      </div>

      <!-- ④ Agent 段已跑完：查看执行过程 / 报告 -->
      <div v-if="state === 'completed'" class="card" style="text-align:center;padding:32px">
        <p style="font-size:15px;margin-bottom:16px;color:var(--text-1)">
          扫描完成 — 查看 Agent 执行过程
          <router-link :to="`/scans/${scanId}/report`" class="btn btn-secondary" style="margin-left:12px">查看报告（右侧下载）</router-link>
        </p>
        <router-link :to="`/runtime?scan=${scanId}`" class="btn btn-primary" style="display:inline-flex">
          🧠 进入 Agent Runtime
        </router-link>
      </div>

      <div class="pagefoot">
        <b>本页接口：</b>GET /scans/{id} · GET /scans/{id}/events (SSE) · GET /scans/{id}/trace · GET /scans/{id}/approval ·
        POST /scans/{id}/approve · POST /scans/{id}/resume（发起 LLM 测试）· GET /scans/{id}/findings（列表端点就绪前以 findings_summary 徽章降级展示）
      </div>
    </template>
  </section>
</template>

<style scoped>
/* 照原型 .detail-head + 审批卡（琥珀警示色卡面） */
.detail-head {
  display: flex;
  align-items: center;
  gap: 12px;
  flex-wrap: wrap;
  margin-bottom: var(--sp-5);
}
.meta {
  color: var(--text-2);
  font-size: 13px;
}
.meta-text {
  font-size: 12px;
  color: var(--text-2);
}
.page-error {
  background: var(--red-50);
  color: var(--red-600);
  border: 1px solid var(--red-100);
  border-radius: var(--r-md);
  font-size: 13px;
  padding: 12px 16px;
}
.approval-card {
  border-color: var(--amber-100);
  background: var(--amber-50);
}
.approval-card h3 {
  color: var(--amber-600);
}
.approval-error {
  color: var(--red-600);
  font-size: 12px;
  margin-bottom: var(--sp-3);
}
.destructive {
  color: var(--red-600);
  font-size: 11px;
}
.ttl {
  margin-top: var(--sp-2);
  margin-bottom: var(--sp-3);
}
.ttl select {
  width: 200px;
}
.ops {
  display: flex;
  gap: 8px;
}
.summary-chip {
  font-size: 10px;
  margin-left: 8px;
  vertical-align: 1px;
  font-weight: 400;
}
.agent-gate { text-align: center; padding: 24px; }
.agent-gate .hint { font-size: 12.5px; color: var(--text-2); margin-bottom: 16px; max-width: 640px; margin-left: auto; margin-right: auto; }
</style>
