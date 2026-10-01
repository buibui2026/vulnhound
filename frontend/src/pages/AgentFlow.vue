<script setup lang="ts">
/**
 * Agent 执行流详情页（spec §3 /scans/:id/agent-flow）：
 * 从扫描时间线「查看执行流」下钻进来，按 role 分卡完整回放单 agent 执行流。
 * 数据同 Runtime 页：getAgentEvents(scanId)（B 线合入前为 mock）。
 */
import { computed, onMounted, ref } from 'vue'
import { useRoute } from 'vue-router'
import { getAgentEvents, type AgentEvent } from '../api/agent-events'
import AgentFlow from '../components/AgentFlow.vue'

const route = useRoute()
const scanId = computed(() => String(route.params.id ?? ''))

const events = ref<AgentEvent[]>([])
const loadError = ref('')

const ROLE_BADGE: Record<string, string> = { recon: 'bg-blue', triage: 'bg-amber', report: 'bg-green', attack: 'bg-red' }
const badgeClass = (role: string): string => ROLE_BADGE[role] ?? 'bg-gray'

const flowRoles = computed<string[]>(() => [...new Set(events.value.map((e) => e.role))])

onMounted(async () => {
  try {
    events.value = await getAgentEvents(scanId.value)
  } catch (err) {
    loadError.value = err instanceof Error ? err.message : String(err)
  }
})
</script>

<template>
  <section class="page" data-page="agent-flow">
    <h2 class="page-title">Agent 执行流 · <span class="mono scan">{{ scanId }}</span></h2>
    <p class="page-sub">完整单 agent 执行流回放：每轮 LLM 决策 / 工具调用参数与结果 / 输出 JSON</p>

    <div v-if="loadError" class="card err-card">加载失败：{{ loadError }}</div>

    <div v-for="role in flowRoles" :key="role" class="card">
      <h3>
        <span class="badge" :class="badgeClass(role)"><span class="dot"></span>{{ role }}</span>
      </h3>
      <AgentFlow :events="events" :role="role" />
    </div>

    <p v-if="events.length === 0 && !loadError" class="hint-empty">暂无执行流事件</p>

    <div class="pagefoot"><b>本页接口：</b>GET /scans/{id}/agent-events 新增（B 线）</div>
  </section>
</template>

<style scoped>
.page-title {
  font-size: 18px;
  font-weight: 600;
  margin-bottom: 4px;
}
.page-title .scan {
  font-weight: 400;
  color: var(--text-2);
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
.hint-empty {
  font-size: 13px;
  color: var(--text-3);
  padding: var(--sp-4) 0;
}
</style>
