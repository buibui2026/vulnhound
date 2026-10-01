<script setup lang="ts">
/**
 * Agent Runtime 页（spec §3 /runtime）：
 * a) LLM 配置卡 —— GET /runtime/status 的 llm 字段（Base URL / Model / 凭据来源 / connected 徽章）
 * b) 角色表 —— 同端点 roles 字段（角色 / 阶段 / 预算 / 降级策略 / 最近调用）
 * c) Agent 执行流区 —— getAgentEvents(scanId)（当前 mock，B 线合入后自动走
 *    GET /scans/{id}/agent-events），按 role 分卡渲染 AgentFlow 时间线
 */
import { computed, onMounted, onUnmounted, ref } from 'vue'
import { useRoute } from 'vue-router'
import { api } from '../api/client'
import { getAgentEvents, type AgentEvent } from '../api/agent-events'
import AgentFlow from '../components/AgentFlow.vue'

/* ---- GET /runtime/status 响应类型（A 线契约） ---- */
interface RoleBudget {
  max_turns: number
  max_tokens: number
}
interface RoleStatus {
  name: string
  phase: string
  budget: RoleBudget
  degraded: boolean
}
interface LlmStatus {
  connected: boolean
  base_url: string | null
  model: string | null
}
interface RuntimeStatus {
  llm: LlmStatus
  roles: RoleStatus[]
}

const status = ref<RuntimeStatus | null>(null)
const loadError = ref('')
const editing = ref(false)
const saving = ref(false)
const formError = ref('')
const form = ref({ base_url: '', api_key: '', model: '' })

function startEdit(): void {
  formError.value = ''
  form.value = {
    base_url: status.value?.llm.base_url ?? '',
    api_key: '',
    model: status.value?.llm.model ?? '',
  }
  editing.value = true
}

async function saveLlm(): Promise<void> {
  formError.value = ''
  if (!form.value.base_url || !form.value.api_key || !form.value.model) {
    formError.value = '三字段均必填'
    return
  }
  saving.value = true
  try {
    const resp = await fetch('/runtime/llm-config', {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(form.value),
    })
    const data = await resp.json()
    if (data.status === 'rejected') {
      formError.value = data.reason ?? '保存失败'
      return
    }
    editing.value = false
    await load()
  } catch (e) {
    formError.value = `网络错误：${e}`
  } finally {
    saving.value = false
  }
}

async function clearLlm(): Promise<void> {
  saving.value = true
  try {
    await fetch('/runtime/llm-config', { method: 'DELETE' })
    await load()
  } finally {
    saving.value = false
  }
}

/* ---- 角色展示元数据（降级策略文案照原型；degraded 时改显降级徽章） ---- */
const ROLE_META: Record<string, { label: string; fallback: string; badge: string }> = {
  recon: { label: 'Recon', fallback: '全部标记可测', badge: 'bg-blue' },
  triage: { label: 'Triage', fallback: '全标 needs_review', badge: 'bg-amber' },
  report: { label: 'Report', fallback: '纯模板生成', badge: 'bg-green' },
  attack: { label: 'Attack', fallback: '不启用', badge: 'bg-red' },
}
const roleMeta = (name: string) => ROLE_META[name] ?? { label: name, fallback: '—', badge: 'bg-gray' }
const fmtTok = (n: number): string => `${n >= 1000 ? (n / 1000).toFixed(n % 1000 === 0 ? 0 : 1) + 'k' : n} tok`

const route = useRoute()

/* ---- Agent 执行流（支持 ?scan= 参数指定 + 自动绑定最新） ---- */
const scanId = ref('')
const events = ref<AgentEvent[]>([])
const flowError = ref('')
const scanLabel = ref('')

async function loadLatestFlow(): Promise<void> {
  try {
    // 优先用 URL 参数指定的 scan
    const urlScan = route.query.scan as string
    if (urlScan) {
      scanId.value = urlScan
      scanLabel.value = urlScan
    } else {
      const scans = await api.get<{ scan_id: string; target: string; state: string }[]>('/scans')
      const latest = scans.find((s) => s.state === 'completed') ?? scans[0]
      if (latest) {
        scanId.value = latest.scan_id
        scanLabel.value = `${latest.scan_id} · ${latest.target}`
      }
    }
    if (scanId.value) {
      flowError.value = ''
      events.value = []
      try {
        events.value = await getAgentEvents(scanId.value)
      } catch { events.value = [] }
    }
  } catch { /* 静默 */ }
}

/** 执行流按 role 分卡（spec §6：seq 只在 scan+role 内递增） */
const flowRoles = computed<string[]>(() => [...new Set(events.value.map((e) => e.role))])

async function load(): Promise<void> {
  try {
    status.value = await api.get<RuntimeStatus>('/runtime/status')
  } catch (err) {
    loadError.value = err instanceof Error ? err.message : String(err)
  }
}

onMounted(async () => {
  await loadLatestFlow()
  await load()
  // 扫描进行中自动刷新执行流（5s 轮询）
  autoRefresh = setInterval(async () => {
    await load()
    // 如果有 running 状态的扫描，刷新执行流
    if (scanId.value) {
      try { events.value = await getAgentEvents(scanId.value) } catch {}
    }
  }, 5000)
})

let autoRefresh: ReturnType<typeof setInterval> | null = null
onUnmounted(() => { if (autoRefresh) clearInterval(autoRefresh) })
</script>

<template>
  <section class="page" data-page="runtime">
    <h2 class="page-title">Agent Runtime</h2>
    <p class="page-sub">
      四角色 · OpenAI 兼容 LLM · 可拔（拔掉后扫描降级仍完成）· 每次 LLM 调用与工具调用全量落库
    </p>

    <div v-if="loadError" class="card err-card">加载失败：{{ loadError }}</div>

    <!-- a) LLM 配置卡 -->
    <div class="card" data-section="llm">
      <h3>
        LLM 配置
        <span v-if="status" class="badge" :class="status.llm.connected ? 'bg-green' : 'bg-amber'">
          <span class="dot"></span>{{ status.llm.connected ? '已连接' : '未配置 · 降级' }}
        </span>
        <span v-if="status?.llm.source === 'panel'" class="badge bg-blue"><span class="dot"></span>面板配置</span>
      </h3>
      <table v-if="status && !editing" class="tbl kv">
        <tr><td class="k">Base URL</td><td class="mono">{{ status.llm.base_url ?? '—' }}</td></tr>
        <tr><td class="k">Model</td><td class="mono">{{ status.llm.model ?? '—' }}</td></tr>
        <tr><td class="k">来源</td><td class="mono">{{ status.llm.source === 'panel' ? '面板配置（内存 · 重启回退 env）' : status.llm.source === 'env' ? '环境变量 VH_LLM_*' : '未配置' }}</td></tr>
      </table>
      <p v-else-if="!editing" class="hint">加载中…</p>

      <!-- 配置/编辑表单 -->
      <div v-if="editing" class="llm-form">
        <div class="field">
          <label>Base URL（OpenAI 兼容）</label>
          <input v-model.trim="form.base_url" type="text" class="mono" placeholder="https://api.openai.com/v1" data-field="base_url">
        </div>
        <div class="field">
          <label>API Key（仅存内存，永不入库/日志/报告）</label>
          <input v-model.trim="form.api_key" type="password" class="mono" placeholder="sk-…" data-field="api_key">
        </div>
        <div class="field">
          <label>Model</label>
          <input v-model.trim="form.model" type="text" class="mono" placeholder="gpt-4o-mini" data-field="model">
        </div>
        <div v-if="formError" class="form-error">{{ formError }}</div>
        <div style="display:flex;gap:8px;margin-top:12px">
          <button class="btn btn-primary" @click="saveLlm" data-action="save-llm" :disabled="saving">
            {{ saving ? '保存中…' : '保存并启用' }}
          </button>
          <button class="btn btn-secondary" @click="editing = false" :disabled="saving">取消</button>
        </div>
      </div>

      <div v-else style="display:flex;gap:8px;margin-top:12px">
        <button class="btn btn-primary btn-sm" @click="startEdit" data-action="edit-llm">
          {{ status?.llm.connected ? '修改配置' : '配置 LLM' }}
        </button>
        <button v-if="status?.llm.source === 'panel'" class="btn btn-danger btn-sm" @click="clearLlm" data-action="clear-llm">
          清除（回退 env）
        </button>
      </div>
    </div>

    <!-- b) 角色表 -->
    <div class="card" data-section="roles">
      <h3>角色</h3>
      <table v-if="status" class="tbl">
        <thead>
          <tr><th>角色</th><th>阶段</th><th>预算</th><th>降级策略</th><th>最近调用</th></tr>
        </thead>
        <tbody>
          <tr v-for="role in status.roles" :key="role.name" :data-role="role.name">
            <td><b>{{ roleMeta(role.name).label }}</b></td>
            <td class="mono cell-sub">{{ role.phase }}</td>
            <td class="mono">{{ role.budget.max_turns }} turns · {{ fmtTok(role.budget.max_tokens) }}</td>
            <td class="cell-sub">
              <span v-if="role.degraded" class="badge bg-amber"><span class="dot"></span>降级中</span>
              <template v-else>{{ roleMeta(role.name).fallback }}</template>
            </td>
            <td class="cell-sub">—</td>
          </tr>
        </tbody>
      </table>
      <p v-else class="hint">加载中…</p>
    </div>

    <!-- c) Agent 执行流区 -->
    <div class="card flow-card" data-section="flow">
      <h3>Agent 执行流</h3>
      <div class="hint">
        每轮 LLM 决策、工具调用参数与结果、最终输出，全事件流可回放。
        <span class="mono">GET /scans/{id}/agent-events</span>
      </div>
      <div v-if="scanLabel" class="flow-bind">
        <span class="mono">{{ scanLabel }}</span>
        <span style="font-size:11px;color:var(--text-3)">（自动绑定最新扫描）</span>
      </div>
      <div v-if="flowError" class="flow-err">执行流加载失败：{{ flowError }}</div>
      <div v-for="role in flowRoles" :key="role" class="flow-block" :data-flow-role="role">
        <h4>
          scan <span class="mono">{{ scanId }}</span> ·
          <span class="badge" :class="roleMeta(role).badge"><span class="dot"></span>{{ role }}</span>
        </h4>
        <AgentFlow :events="events" :role="role" />
      </div>
      <p v-if="events.length === 0 && !flowError" class="hint">暂无执行流事件</p>
    </div>

    <div class="pagefoot">
      <b>本页接口：</b>GET /runtime/status 新增 · GET /scans/{id}/agent-events 新增（B 线）
    </div>
  </section>
</template>

<style scoped>
.page-title {
  font-size: 18px;
  font-weight: 600;
  margin-bottom: 4px;
}
.page-sub {
  font-size: 12px;
  color: var(--text-2);
  margin-bottom: 16px;
}
.err-card {
  border-color: var(--red-100);
  color: var(--red-600);
  font-size: 13px;
}
.kv td {
  border-bottom: 1px solid var(--border-subtle);
}
.kv .k {
  color: var(--text-2);
  width: 140px;
}
.cell-sub {
  font-size: 12px;
  color: var(--text-2);
}
.flow-card h3 {
  margin-bottom: var(--sp-2);
}
.flow-pick {
  display: flex;
  align-items: center;
  gap: 8px;
  margin-bottom: var(--sp-3);
}
.pick-label {
  font-size: 12px;
  color: var(--text-2);
}
.pick-input {
  width: 180px;
  background: var(--surface);
  color: var(--text-1);
  border: 1px solid var(--border);
  border-radius: var(--r-md);
  padding: 4px 10px;
  font-size: 12px;
}
.flow-block {
  border-top: 1px solid var(--border-subtle);
  padding-top: var(--sp-3);
  margin-top: var(--sp-3);
}
.flow-block h4 {
  font-size: 13px;
  font-weight: 600;
  color: var(--text-2);
  margin-bottom: var(--sp-2);
}
.flow-err {
  font-size: 12px;
  color: var(--red-600);
  margin-bottom: var(--sp-2);
}
.llm-form { max-width: 480px; }
.llm-form .field { margin-bottom: 12px; }
.llm-form input { width: 100%; padding: 8px 12px; border: 1px solid var(--border);
  border-radius: var(--r-md); background: var(--surface); color: var(--text-1); font-size: 13px; }
.llm-form input:focus { outline: none; border-color: var(--action); }
.form-error { color: var(--red-600, #b91c1c); font-size: 12px; margin-top: 8px; }
</style>
