<script setup lang="ts">
/**
 * Agent Runtime 页（spec §3 /runtime）：
 * a) LLM 配置卡 —— GET /runtime/status 的 llm 字段（Base URL / Model / 凭据来源 / connected 徽章）
 * b) 角色表 —— 同端点 roles 字段（角色 / 阶段 / 预算 / 降级策略 / 最近调用）
 * c) Agent 执行流区 —— getAgentEvents(scanId)（当前 mock，B 线合入后自动走
 *    GET /scans/{id}/agent-events），按 role 分卡渲染 AgentFlow 时间线
 */
import { computed, onMounted, ref } from 'vue'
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

/* ---- 角色展示元数据（降级策略文案照原型；degraded 时改显降级徽章） ---- */
const ROLE_META: Record<string, { label: string; fallback: string; badge: string }> = {
  recon: { label: 'Recon', fallback: '全部标记可测', badge: 'bg-blue' },
  triage: { label: 'Triage', fallback: '全标 needs_review', badge: 'bg-amber' },
  report: { label: 'Report', fallback: '纯模板生成', badge: 'bg-green' },
  attack: { label: 'Attack', fallback: '不启用', badge: 'bg-red' },
}
const roleMeta = (name: string) => ROLE_META[name] ?? { label: name, fallback: '—', badge: 'bg-gray' }
const fmtTok = (n: number): string => `${n >= 1000 ? (n / 1000).toFixed(n % 1000 === 0 ? 0 : 1) + 'k' : n} tok`

/* ---- Agent 执行流（mock → B 线端点） ---- */
const scanId = ref('a3f8c2')
const events = ref<AgentEvent[]>([])
const flowError = ref('')

async function loadFlow(): Promise<void> {
  flowError.value = ''
  events.value = []
  try {
    events.value = await getAgentEvents(scanId.value)
  } catch (err) {
    flowError.value = err instanceof Error ? err.message : String(err)
  }
}

/** 执行流按 role 分卡（spec §6：seq 只在 scan+role 内递增） */
const flowRoles = computed<string[]>(() => [...new Set(events.value.map((e) => e.role))])

onMounted(async () => {
  await loadFlow()
  try {
    status.value = await api.get<RuntimeStatus>('/runtime/status')
  } catch (err) {
    loadError.value = err instanceof Error ? err.message : String(err)
  }
})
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
      </h3>
      <table v-if="status" class="tbl kv">
        <tr><td class="k">Base URL</td><td class="mono">{{ status.llm.base_url ?? '—' }}</td></tr>
        <tr><td class="k">Model</td><td class="mono">{{ status.llm.model ?? '—' }}</td></tr>
        <tr><td class="k">凭据来源</td><td class="mono">VH_LLM_API_KEY（env · 不入 git/报告/trace）</td></tr>
      </table>
      <p v-else class="hint">加载中…</p>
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
        <span class="mono">GET /scans/{id}/agent-events</span>（B 线合入前为 mock 数据）
      </div>
      <div class="flow-pick">
        <label class="pick-label" for="flow-scan">scan id</label>
        <input id="flow-scan" v-model="scanId" type="text" class="mono pick-input" @keyup.enter="loadFlow" />
        <button class="btn btn-secondary btn-sm" @click="loadFlow">查看</button>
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
</style>
