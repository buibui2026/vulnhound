<script setup lang="ts">
/**
 * 目标与授权页：步骤条 + 添加表单（连接测试）+ 统一目标表（含授权信息）。
 */
import { onMounted, ref } from 'vue'
import { useRouter } from 'vue-router'
import { api } from '../api/client'

const router = useRouter()

interface TargetView { url: string; connection_status: string; auth_status: string; expires_at: string | null }
interface AuthzView { target_pattern: string; allowed_check_ids: string[] | 'all'; expires_at: string; approved_by: string; scope?: { max_rate?: number } }

const targets = ref<TargetView[]>([])
const authzs = ref<AuthzView[]>([])
const loading = ref(true)
const newUrl = ref('')
const probeResult = ref('')
const probing = ref(false)
const scanning = ref('')

const CONNECTION: Record<string, { cls: string; text: string }> = {
  connected: { cls: 'green', text: '可达' },
  error: { cls: 'red', text: '不可达' },
  unknown: { cls: 'gray', text: '未检测' },
}
const AUTH: Record<string, { cls: string; text: string }> = {
  authorized: { cls: 'green', text: '已授权' },
  expired: { cls: 'amber', text: '已过期' },
  unauthorized: { cls: 'gray', text: '未授权' },
}

function fmtDate(iso: string | null | undefined): string {
  if (!iso) return '—'
  try { return new Date(iso).toLocaleDateString('zh-CN') } catch { return iso.slice(0, 10) }
}

/** 找目标对应的授权记录（URL 前缀匹配 pattern） */
function authFor(url: string): AuthzView | null {
  const match = authzs.value.find(a => url.startsWith(a.target_pattern.replace('/*', '')))
  return match ?? null
}

function checkSummary(a: AuthzView): string {
  if (a.allowed_check_ids === 'all') return '全量'
  const ids = a.allowed_check_ids
  return ids.length >= 5 ? `${ids.length} 项` : ids.join(', ')
}

async function load(): Promise<void> {
  loading.value = true
  try {
    const [t, a] = await Promise.all([
      api.get<TargetView[]>('/targets'),
      api.get<AuthzView[]>('/authorizations'),
    ])
    targets.value = t
    authzs.value = a
  } finally { loading.value = false }
}

async function probe(): Promise<void> {
  if (!newUrl.value || probing.value) return
  probing.value = true
  probeResult.value = ''
  try {
    const r = await api.post<{ reachable: boolean; status: number; latency_ms: number; server: string }>('/targets/probe', { url: newUrl.value })
    probeResult.value = r.reachable
      ? `✓ 可达 · ${r.status} · ${r.latency_ms.toFixed(0)}ms · ${r.server || '—'}`
      : `✗ 不可达`
  } catch (e) {
    probeResult.value = `✗ ${e instanceof Error ? e.message : '探测失败'}`
  } finally { probing.value = false }
}

function toAuthorize(url: string): void {
  router.push({ path: '/targets/authorize', query: { url } })
}

async function toScanNew(t: TargetView): Promise<void> {
  scanning.value = t.url
  try {
    // 从当前授权记录取允许的检测项——只测授权范围内的
    const auth = authFor(t.url)
    const checks = auth && auth.allowed_check_ids !== 'all'
      ? auth.allowed_check_ids : null
    const ref = await api.post<{ scan_id: string; state: string }>('/scans', {
      targets: [t.url],
      checks,
      ci: false,
      max_concurrency: 3,
    })
    await router.push(`/scans/${ref.scan_id}`)
  } catch (e) {
    alert(`发起失败：${e instanceof Error ? e.message : e}`)
  } finally {
    scanning.value = ''
  }
}

async function revoke(a: AuthzView): Promise<void> {
  if (!confirm(`确认撤销对 ${a.target_pattern} 的授权？`)) return
  try {
    await api.del(`/authorizations/${encodeURIComponent(a.target_pattern)}`)
    await load()
  } catch (e) { alert(`撤销失败：${e instanceof Error ? e.message : e}`) }
}

onMounted(load)
</script>

<template>
  <section data-page="targets">
    <div class="steps">
      <span class="step now"><span class="n">1</span>添加目标</span><span class="step-arrow">→</span>
      <span class="step now"><span class="n">2</span>测试连接</span><span class="step-arrow">→</span>
      <span class="step now"><span class="n">3</span>获得授权</span><span class="step-arrow">→</span>
      <span class="step"><span class="n">4</span>发起扫描</span>
    </div>

    <!-- 添加 + 测试 -->
    <div class="card">
      <h3>添加目标系统</h3>
      <div class="hint">录入要扫描的 Web 站点；授权一次长期有效，同一目标可多次扫描。</div>
      <div class="field">
        <label>目标 URL</label>
        <input v-model.trim="newUrl" type="text" class="mono" placeholder="http://192.168.1.20:8080/" data-input="url">
      </div>
      <div v-if="probeResult" class="probe-result">{{ probeResult }}</div>
      <div class="row">
        <button class="btn btn-secondary" :disabled="probing || !newUrl" data-act="probe" @click="probe">
          {{ probing ? '探测中…' : '测试连接' }}
        </button>
        <button class="btn btn-primary" :disabled="!newUrl" data-act="add-authorize" @click="toAuthorize(newUrl)">
          添加并配置授权
        </button>
      </div>
    </div>

    <!-- 统一目标表（合并原"已登记目标"和"授权记录"） -->
    <div class="card">
      <h3>目标（{{ targets.length }}）</h3>
      <div v-if="loading" class="hint">加载中…</div>
      <table v-else-if="targets.length" class="tbl">
        <thead>
          <tr><th>目标</th><th>连接</th><th>授权</th><th>检测项</th><th>有效期</th><th></th></tr>
        </thead>
        <tbody>
          <tr v-for="t in targets" :key="t.url" :data-target="t.url">
            <td class="mono">{{ t.url }}</td>
            <td>
              <span class="badge" :class="`bg-${CONNECTION[t.connection_status]?.cls ?? 'gray'}`">
                <span class="dot"></span>{{ CONNECTION[t.connection_status]?.text ?? t.connection_status }}
              </span>
            </td>
            <td>
              <span class="badge" :class="`bg-${AUTH[t.auth_status]?.cls ?? 'gray'}`">
                <span class="dot"></span>{{ AUTH[t.auth_status]?.text ?? t.auth_status }}
              </span>
            </td>
            <td class="cell-sub">{{ authFor(t.url) ? checkSummary(authFor(t.url)!) : '—' }}</td>
            <td>{{ fmtDate(t.expires_at) }}</td>
            <td class="row-actions">
              <button v-if="t.auth_status === 'authorized'" class="btn btn-primary btn-sm"
                :disabled="scanning === t.url" @click="toScanNew(t)">
              {{ scanning === t.url ? '发起中…' : '发起扫描' }}
            </button>
              <button v-else class="btn btn-secondary btn-sm" @click="toAuthorize(t.url)">{{ t.auth_status === 'unauthorized' ? '配置授权' : '续期' }}</button>
              <button v-if="authFor(t.url)" class="btn btn-danger btn-sm" @click="revoke(authFor(t.url)!)">撤销</button>
            </td>
          </tr>
        </tbody>
      </table>
      <div v-else class="hint">尚无登记目标——在上方录入 URL 并配置授权。</div>
      <div class="pagefoot" style="border: 0; padding-top: 8px">
        <b>本页接口：</b>GET /targets · POST /targets/probe · GET /authorizations · DELETE /authorizations/{pattern}
      </div>
    </div>
  </section>
</template>

<style scoped>
.row { display: flex; gap: 8px; }
.probe-result { font-size: 13px; margin-bottom: 12px; font-family: var(--font-mono); }
.cell-sub { font-size: 12px; color: var(--text-2); }
.row-actions { white-space: nowrap; display: flex; gap: 4px; }
</style>
