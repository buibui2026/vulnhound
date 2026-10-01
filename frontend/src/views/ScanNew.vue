<script setup lang="ts">
/**
 * 发起扫描页（照原型 pgNew）：已授权目标预选 + 检测项（默认授权清单全量）+ CI 开关。
 * 提交 POST /scans（202）后跳转扫描详情；未授权目标发起会停在 awaiting_approval。
 */
import { computed, onMounted, ref } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import {
  apiChecks,
  apiScans,
  apiTargets,
  type CheckView,
  type TargetView,
} from '../api/client'

const route = useRoute()
const router = useRouter()

const targets = ref<TargetView[]>([])
const checks = ref<CheckView[]>([])
const selectedTargets = ref<string[]>([])
const selectedChecks = ref<string[]>([])
const allByAuthz = ref(true) // 按授权清单全量执行（checks=null）
const ci = ref(false)
const loading = ref(true)
const starting = ref(false)
const error = ref('')

onMounted(async () => {
  try {
    const [t, c] = await Promise.all([apiTargets.list(), apiChecks.list()])
    targets.value = t
    checks.value = c
    // 已授权目标预选；?url= 携入的目标强制选中（即便会触发审批）
    selectedTargets.value = t.filter((x) => x.auth_status === 'authorized').map((x) => x.url)
    const fromQuery = typeof route.query.target === 'string' ? route.query.target : ''
    if (fromQuery && !selectedTargets.value.includes(fromQuery)) selectedTargets.value.push(fromQuery)
    selectedChecks.value = c.map((x) => x.id)
  } catch (e) {
    error.value = e instanceof Error ? e.message : '加载失败'
  } finally {
    loading.value = false
  }
})

function toggleTarget(url: string, on: boolean) {
  selectedTargets.value = on ? [...selectedTargets.value, url] : selectedTargets.value.filter((x) => x !== url)
}

function toggleCheck(id: string, on: boolean) {
  selectedChecks.value = on ? [...selectedChecks.value, id] : selectedChecks.value.filter((x) => x !== id)
}

const authorizedCount = computed(() => targets.value.filter((t) => t.auth_status === 'authorized').length)

/** 开始扫描：POST /scans → 202 {scan_id} → 跳转详情 */
async function start() {
  if (starting.value) return
  if (selectedTargets.value.length === 0) {
    error.value = '请至少选择一个目标'
    return
  }
  if (!allByAuthz.value && selectedChecks.value.length === 0) {
    error.value = '请至少勾选一个检测项'
    return
  }
  starting.value = true
  error.value = ''
  try {
    const scanRef = await apiScans.start({
      targets: selectedTargets.value,
      checks: allByAuthz.value ? null : selectedChecks.value,
      ci: ci.value,
      max_concurrency: 3,
    })
    await router.push(`/scans/${scanRef.scan_id}`)
  } catch (e) {
    error.value = e instanceof Error ? e.message : '发起失败'
  } finally {
    starting.value = false
  }
}
</script>

<template>
  <section data-page="scan-new">
    <div class="steps">
      <span class="step done"><span class="n">✓</span>添加目标</span><span class="step-arrow">→</span>
      <span class="step done"><span class="n">✓</span>测试连接</span><span class="step-arrow">→</span>
      <span class="step done"><span class="n">✓</span>获得授权</span><span class="step-arrow">→</span>
      <span class="step now"><span class="n">4</span>发起扫描</span>
    </div>

    <div class="card">
      <h3>发起扫描</h3>
      <div class="hint">
        点击「开始扫描」后将跳转到扫描详情页——实时查看 phase 进度、findings 发现、HTTP trace 留痕、Agent 执行流。<br>
        未授权目标会先停在「待审批」等你批准（安全门），批准后自动开始。
        <span class="api-tag">POST /scans</span>
      </div>

      <div v-if="loading" class="hint">加载中…</div>
      <template v-else>
        <div class="field">
          <label>勾选要扫描的目标（已授权的会预选，未授权的发起后需审批）</label>
          <div v-if="targets.length">
            <div v-for="t in targets" :key="t.url" class="check" :data-target="t.url">
              <input
                type="checkbox"
                :checked="selectedTargets.includes(t.url)"
                @change="toggleTarget(t.url, ($event.target as HTMLInputElement).checked)"
              />
              <span class="mono">{{ t.url }}</span>
              <span v-if="t.auth_status === 'authorized'" class="badge bg-green"><span class="dot"></span>已授权</span>
              <span v-else class="badge bg-amber"><span class="dot"></span>将触发审批</span>
            </div>
          </div>
          <div v-else class="hint">尚无登记目标——先到「目标与授权」添加。</div>
        </div>

        <div class="field">
          <label>检测项（默认取授权范围）</label>
          <div class="check">
            <input type="checkbox" v-model="allByAuthz" data-all-checks />
            <span>按授权清单全量执行</span>
            <span class="desc">不指定 checks 即授权清单内全量</span>
          </div>
          <template v-if="!allByAuthz">
            <div v-for="c in checks" :key="c.id" class="check" :data-check="c.id">
              <input
                type="checkbox"
                :checked="selectedChecks.includes(c.id)"
                @change="toggleCheck(c.id, ($event.target as HTMLInputElement).checked)"
              />
              <span>{{ c.name }}</span>
              <span class="desc mono">{{ c.id }}</span>
              <span v-if="c.destructive" class="destructive">⚠ destructive</span>
              <span v-else :class="`sev-${c.severity}`">{{ c.severity }}</span>
            </div>
          </template>
        </div>

        <div class="check ci-check">
          <input type="checkbox" v-model="ci" data-ci />
          <span>CI 模式</span>
          <span class="desc">未预授权直接拒绝（fail-closed），适合自动化流水线</span>
        </div>

        <div v-if="error" class="page-error" role="alert">{{ error }}</div>

        <button class="btn btn-primary" :disabled="starting || loading" data-act="start" @click="start">
          {{ starting ? '发起中…' : '开始扫描 →' }}
        </button>
      </template>
    </div>
  </section>
</template>

<style scoped>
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
.ci-check {
  margin-bottom: 16px;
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
