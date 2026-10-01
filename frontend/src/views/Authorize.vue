<script setup lang="ts">
/**
 * 授权配置页（照原型 pgAuthorize）：检测项勾选（destructive 红色警标）+
 * 有效期下拉（7/30/90 天）+ 保存（POST /authorizations）/稍后。
 * human-in-loop 核心：未勾选的检测在扫描时被跳过并在报告中注明。
 */
import { computed, onMounted, ref } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { apiAuthz, apiChecks, type CheckView } from '../api/client'

const route = useRoute()
const router = useRouter()

const TTL_OPTIONS = [30, 7, 90]
const MAX_RATE = 5 // req/s，与后端 Scope 缺省一致

const queryUrl = computed(() => (typeof route.query.url === 'string' ? route.query.url : ''))
const manualUrl = ref('')
/** 生效目标：来自 /targets 携入，或本页手填（直进本页的场景） */
const targetUrl = computed(() => (queryUrl.value || manualUrl.value).trim())

const checks = ref<CheckView[]>([])
const selected = ref<string[]>([])
const ttlDays = ref(30)
const loading = ref(true)
const saving = ref(false)
const error = ref('')

onMounted(async () => {
  try {
    const list = await apiChecks.list()
    checks.value = list
    // 默认全选非 destructive（写入型检测须显式勾选）
    selected.value = list.filter((c) => !c.destructive).map((c) => c.id)
  } catch (e) {
    error.value = e instanceof Error ? e.message : '加载检测项失败'
  } finally {
    loading.value = false
  }
})

function toggle(id: string, on: boolean) {
  selected.value = on ? [...selected.value, id] : selected.value.filter((x) => x !== id)
}

/** 授权 pattern = origin + /*（如 http://localhost:8080/*），与 matcher 的 fnmatch 语义对齐 */
function originPattern(url: string): string {
  let u: URL
  try {
    u = new URL(url)
  } catch {
    throw new Error('目标 URL 不合法（需 http/https）')
  }
  if (!/^https?:$/.test(u.protocol)) throw new Error('仅支持 http/https URL')
  return `${u.protocol}//${u.host}/*`
}

/** 保存并继续：写入授权清单后进入发起扫描 */
async function save() {
  if (saving.value) return
  error.value = ''
  let pattern: string
  try {
    pattern = originPattern(targetUrl.value)
  } catch (e) {
    error.value = e instanceof Error ? e.message : 'URL 不合法'
    return
  }
  if (!targetUrl.value) {
    error.value = '请先填写目标 URL'
    return
  }
  if (selected.value.length === 0) {
    error.value = '至少勾选一个检测项'
    return
  }
  saving.value = true
  try {
    await apiAuthz.create({
      target_pattern: pattern,
      scope: { exclude_paths: [], max_rate: MAX_RATE },
      allowed_check_ids: selected.value,
      expires_at: new Date(Date.now() + ttlDays.value * 86_400_000).toISOString(),
      approved_by: 'panel:local',
      notes: null,
    })
    await router.push('/scans/new')
  } catch (e) {
    error.value = e instanceof Error ? e.message : '保存失败'
  } finally {
    saving.value = false
  }
}
</script>

<template>
  <section data-page="authorize">
    <div class="steps">
      <span class="step done"><span class="n">✓</span>添加目标</span><span class="step-arrow">→</span>
      <span class="step done"><span class="n">✓</span>测试连接</span><span class="step-arrow">→</span>
      <span class="step now"><span class="n">3</span>获得授权</span><span class="step-arrow">→</span>
      <span class="step"><span class="n">4</span>发起扫描</span>
    </div>

    <div class="card">
      <h3>
        授权配置 ·
        <span v-if="targetUrl" class="mono target">{{ targetUrl }}</span>
        <span v-else class="mono target">未指定目标</span>
      </h3>
      <div class="hint">
        勾选允许对该目标执行的检测项——这是 human-in-loop
        的核心：未勾选的检测在扫描时将被跳过并在报告中注明。带 ⚠ 的检测会对目标产生写入性动作。
      </div>

      <!-- 直进本页（无 ?url=）时手填目标 -->
      <div v-if="!queryUrl" class="field">
        <label for="vh-authz-url">目标 URL</label>
        <input id="vh-authz-url" v-model="manualUrl" type="text" class="mono" placeholder="http://192.168.1.20:8080/" />
      </div>

      <div v-if="loading" class="hint">检测项加载中…</div>
      <template v-else>
        <div v-for="c in checks" :key="c.id" class="check" :data-check="c.id">
          <input
            type="checkbox"
            :checked="selected.includes(c.id)"
            @change="toggle(c.id, ($event.target as HTMLInputElement).checked)"
          />
          <span>{{ c.name }}</span>
          <span class="desc mono">{{ c.id }}</span>
          <span v-if="c.destructive" class="destructive">⚠ destructive</span>
          <span v-else :class="`sev-${c.severity}`">{{ c.severity }}</span>
        </div>
      </template>

      <div class="field ttl-field">
        <label for="vh-authz-ttl">有效期</label>
        <select id="vh-authz-ttl" v-model.number="ttlDays" data-ttl>
          <option v-for="d in TTL_OPTIONS" :key="d" :value="d">{{ d }} 天</option>
        </select>
      </div>

      <div v-if="error" class="page-error" role="alert">{{ error }}</div>

      <div class="row">
        <button class="btn btn-primary" :disabled="saving || loading" data-act="save" @click="save">
          {{ saving ? '保存中…' : '保存并继续' }}
        </button>
        <button class="btn btn-secondary" data-act="later" @click="router.push('/targets')">稍后再说</button>
      </div>
      <div class="pagefoot" style="border: 0; padding-top: 8px">
        <span class="api-tag">POST /authorizations</span><span class="api-tag new">GET /checks 新增</span>
      </div>
    </div>
  </section>
</template>

<style scoped>
.target {
  font-weight: 400;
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
.row {
  display: flex;
  gap: 8px;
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
