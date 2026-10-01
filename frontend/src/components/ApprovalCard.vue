<script setup lang="ts">
/**
 * 可复用审批卡片（照原型 pgApprovals/pgApproval 的琥珀卡）：
 * 勾选检测项 + 有效期下拉 + 批准/拒绝。被 Approvals.vue（审批中心）与
 * ScanDetail.vue（详情页内嵌审批）消费——决策提交成功后 emit('decided')。
 */
import { computed, ref, watch } from 'vue'
import type { ApprovalView, CheckView } from '../api/client'
import { apiScans } from '../api/client'

const props = defineProps<{
  scanId: string
  approval: ApprovalView
  /** 检测项目录（GET /checks）：用于渲染名称/severity/destructive 标 */
  checks: CheckView[]
}>()

const emit = defineEmits<{ decided: [{ scanId: string; approved: boolean }] }>()

/** 审批单请求的检测项（保持后端 requested_check_ids 顺序），附带目录信息 */
const rows = computed(() =>
  props.approval.request.requested_check_ids.map((id) => {
    const meta = props.checks.find((c) => c.id === id)
    return {
      id,
      name: meta?.name ?? id,
      severity: meta?.severity,
      destructive: meta?.destructive ?? false,
    }
  }),
)

/** 默认全勾选（请求方既已提出，批准人可逐项收窄） */
const selected = ref<string[]>([])
const ttlDays = ref(30)
const busy = ref(false)
const error = ref('')
watch(
  () => props.approval,
  (a) => {
    selected.value = [...a.request.requested_check_ids]
    ttlDays.value = a.request.expires_options.includes(30)
      ? 30
      : (a.request.expires_options[0] ?? 30)
  },
  { immediate: true },
)

function toggle(id: string, on: boolean) {
  selected.value = on ? [...selected.value, id] : selected.value.filter((x) => x !== id)
}

async function decide(approved: boolean) {
  if (busy.value) return
  busy.value = true
  error.value = ''
  try {
    await apiScans.decide(props.scanId, {
      approved,
      approved_check_ids: approved ? selected.value : [],
      ttl_days: ttlDays.value,
    })
    emit('decided', { scanId: props.scanId, approved })
  } catch (e) {
    error.value = e instanceof Error ? e.message : '提交失败'
  } finally {
    busy.value = false
  }
}
</script>

<template>
  <div class="card approval-card" :data-scan="scanId">
    <h3 class="warn-head">⏳ {{ scanId }} · <span class="mono target">{{ approval.request.target }}</span></h3>
    <div class="hint">
      请求 {{ approval.request.requested_check_ids.length }} 个检测项{{
        rows.some((r) => r.destructive) ? '（含 destructive——批准后会对目标产生写入性动作）' : ''
      }}；批准后立即执行，拒绝则结束。
    </div>

    <div v-for="row in rows" :key="row.id" class="check" :data-check="row.id">
      <input
        type="checkbox"
        :checked="selected.includes(row.id)"
        @change="toggle(row.id, ($event.target as HTMLInputElement).checked)"
      />
      <span>{{ row.name }}</span>
      <span class="desc mono">{{ row.id }}</span>
      <span v-if="row.destructive" class="destructive">⚠ destructive</span>
      <span v-else-if="row.severity" :class="`sev-${row.severity}`">{{ row.severity }}</span>
    </div>

    <div class="field ttl-field">
      <label>有效期</label>
      <select v-model.number="ttlDays" data-ttl>
        <option v-for="d in approval.request.expires_options" :key="d" :value="d">{{ d }} 天</option>
      </select>
    </div>

    <div v-if="error" class="decide-error" role="alert">{{ error }}</div>

    <div class="actions">
      <button class="btn btn-primary" :disabled="busy || selected.length === 0" data-act="approve" @click="decide(true)">
        批准并开始
      </button>
      <button class="btn btn-danger" :disabled="busy" data-act="reject" @click="decide(false)">拒绝</button>
    </div>
  </div>
</template>

<style scoped>
/* 琥珀审批卡（照原型：border amber-100 / bg amber-50），语义令牌驱动 */
.approval-card {
  border-color: var(--amber-100);
  background: var(--amber-50);
}
.approval-card .warn-head {
  color: var(--amber-600);
}
.approval-card .warn-head .target {
  font-weight: 400;
}
.ttl-field {
  margin-top: 8px;
}
.ttl-field select {
  width: 200px;
}
.destructive {
  color: var(--red-600);
  font-size: 11px;
}
.sev-critical,
.sev-high {
  color: var(--red-600);
  font-weight: 600;
  font-size: 11px;
}
.sev-medium {
  color: var(--amber-600);
  font-weight: 600;
  font-size: 11px;
}
.sev-low {
  color: var(--text-3);
  font-weight: 600;
  font-size: 11px;
}
.decide-error {
  color: var(--red-600);
  font-size: 12px;
  margin-bottom: 8px;
}
.actions {
  display: flex;
  gap: 8px;
}
</style>
