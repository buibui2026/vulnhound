<script setup lang="ts">
/**
 * 审批中心（照原型 pgApprovals）：awaiting_approval 扫描集中处理。
 * GET /scans 后端暂无 states 过滤参数——awaiting 筛选在前端做；
 * 每个待审批扫描再取审批单（GET /scans/{id}/approval）交给 ApprovalCard。
 */
import { onMounted, ref } from 'vue'
import ApprovalCard from '../components/ApprovalCard.vue'
import {
  apiChecks,
  apiScans,
  type ApprovalView,
  type CheckView,
  type ScanSnapshot,
} from '../api/client'

interface Pending {
  scan: ScanSnapshot
  approval: ApprovalView
}

const pendings = ref<Pending[]>([])
const checks = ref<CheckView[]>([])
const loading = ref(true)
const error = ref('')

async function load() {
  loading.value = true
  error.value = ''
  try {
    const [scans, catalog] = await Promise.all([apiScans.list(), apiChecks.list()])
    checks.value = catalog
    const awaiting = scans.filter((s) => s.state === 'awaiting_approval')
    const views = await Promise.all(
      awaiting.map(async (scan) => ({ scan, approval: await apiScans.approval(scan.scan_id) })),
    )
    pendings.value = views
  } catch (e) {
    error.value = e instanceof Error ? e.message : '加载失败'
  } finally {
    loading.value = false
  }
}

onMounted(load)

/** 卡片决策完成（批准/拒绝）后从列表移除 */
function onDecided({ scanId }: { scanId: string }) {
  pendings.value = pendings.value.filter((p) => p.scan.scan_id !== scanId)
}
</script>

<template>
  <section data-page="approvals">
    <div class="head">
      <h2>审批中心</h2>
      <span v-if="pendings.length" class="badge bg-amber"><span class="dot pulse"></span>{{ pendings.length }} 待审批</span>
    </div>

    <div v-if="error" class="page-error" role="alert">{{ error }}</div>
    <div v-if="loading" class="card"><div class="hint">加载中…</div></div>

    <template v-else>
      <ApprovalCard
        v-for="p in pendings"
        :key="p.scan.scan_id"
        :scan-id="p.scan.scan_id"
        :approval="p.approval"
        :checks="checks"
        @decided="onDecided"
      />
      <div v-if="pendings.length === 0" class="card">
        <div class="hint">暂无待审批项——从未授权目标发起的扫描会停在这里等你批准。</div>
      </div>
    </template>

    <div class="pagefoot">
      <b>本页接口：</b>GET /scans（awaiting 前端筛选）· GET /scans/{id}/approval · POST /scans/{id}/approve
    </div>
  </section>
</template>

<style scoped>
.head {
  display: flex;
  align-items: center;
  gap: 12px;
  margin-bottom: 16px;
}
.head h2 {
  font-size: 18px;
  font-weight: 600;
}
.page-error {
  background: var(--red-50);
  color: var(--red-600);
  border: 1px solid var(--red-100);
  border-radius: var(--r-md);
  font-size: 12px;
  padding: 8px 12px;
  margin-bottom: var(--sp-4);
}
</style>
