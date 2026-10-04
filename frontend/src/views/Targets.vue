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
const probing = ref(false) // 行内「连接」进行中的目标 URL；false=空闲
const scanning = ref('')

/** 连接徽章：灰=未检测（默认）/ 绿=可达（点过「测试连接」且成功）/ 红=不可达。
 *  连接只认显式探测（后端 panel:probe 留痕），历史扫描不算。 */
const CONNECTION: Record<string, { cls: string; text: string }> = {
  connected: { cls: 'green', text: '可达' },
  error: { cls: 'red', text: '不可达' },
  unknown: { cls: 'gray', text: '未检测' },
}
function authDone(t: TargetView): boolean { return t.auth_status === 'authorized' }
function connDone(t: TargetView): boolean { return t.connection_status === 'connected' }

function fmtDate(iso: string | null | undefined): string {
  if (!iso) return '—'
  try { return new Date(iso).toLocaleDateString('zh-CN') } catch { return iso.slice(0, 10) }
}

/** 找目标对应的授权记录（URL 前缀匹配 pattern；host 归一 localhost≡127.0.0.1，同后端 _key） */
function authFor(url: string): AuthzView | null {
  const norm = (u: string) => u.replace('//localhost', '//127.0.0.1').replace(/:\d+(?=\/|$)/, (m, off, str) => (str.includes('127.0.0.1:8080') && m === ':8080' ? ':8080' : m))
  const target = norm(url)
  const match = authzs.value.find(a => {
    const p = norm(a.target_pattern.replace('/*', ''))
    return target.startsWith(p)
  })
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

/** 行内「连接」：探测连通性后刷新连接徽章（可达后右侧「发起扫描」解锁） */
async function probeRow(t: TargetView): Promise<void> {
  if (probing.value !== false) return
  probing.value = t.url
  try {
    await api.post('/targets/probe', { url: t.url })
    await load() // probe 落库后连接徽章刷新
  } catch (e) {
    alert(`测试失败：${e instanceof Error ? e.message : e}`)
  } finally {
    probing.value = false
  }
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
      agent_gate: true, // 引擎扫完自动暂停，详情页点「通过 LLM 测试」再跑 Agent 段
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
    <!-- 添加 + 授权 -->
    <div class="card">
      <h3>添加目标系统</h3>
      <div class="hint">录入要扫描的 Web 站点，配置授权后回到下表：点「连接」测试连通，可达后「发起扫描」解锁。</div>
      <div class="field">
        <label>目标 URL</label>
        <input v-model.trim="newUrl" type="text" class="mono" placeholder="http://192.168.1.20:8080/" data-input="url">
      </div>
      <div class="row">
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
          <tr><th>目标</th><th>连接</th><th>检测项</th><th>有效期</th><th></th></tr>
        </thead>
        <tbody>
          <tr v-for="t in targets" :key="t.url" :data-target="t.url">
            <td class="mono">{{ t.url }}</td>
            <td>
              <span class="badge" :class="`bg-${CONNECTION[t.connection_status]?.cls ?? 'gray'}`"
                    :data-conn="t.connection_status">
                <span class="dot"></span>{{ CONNECTION[t.connection_status]?.text ?? t.connection_status }}
              </span>
            </td>
            <td class="cell-sub">{{ authFor(t.url) ? checkSummary(authFor(t.url)!) : '—' }}</td>
            <td>{{ fmtDate(t.expires_at) }}</td>
            <td class="row-actions">
              <!-- 授权 → [连接][发起扫描] 并排；连接可达前发起扫描置灰 -->
              <button v-if="t.auth_status !== 'authorized'" class="btn btn-secondary btn-sm"
                @click="toAuthorize(t.url)">{{ t.auth_status === 'unauthorized' ? '配置授权' : '续期' }}</button>
              <template v-else>
                <button class="btn btn-secondary btn-sm"
                  :disabled="probing === t.url" data-act="connect" @click="probeRow(t)">
                  {{ probing === t.url ? '连接中…' : '连接' }}
                </button>
                <button class="btn btn-primary btn-sm"
                  :disabled="t.connection_status !== 'connected' || scanning === t.url"
                  :title="t.connection_status !== 'connected' ? '先点左侧「连接」并确认可达' : ''"
                  data-act="scan" @click="toScanNew(t)">
                  {{ scanning === t.url ? '发起中…' : '发起扫描' }}
                </button>
              </template>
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
.cell-sub { font-size: 12px; color: var(--text-2); }
.row-actions { white-space: nowrap; display: flex; gap: 4px; }
</style>
