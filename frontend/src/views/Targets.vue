<script setup lang="ts">
/**
 * 目标与授权页（照原型 pgTargets）：步骤条 + 添加表单（连接测试）+ 目标表 + 授权记录表。
 * 目标登记随扫描/授权动作派生（后端无 POST /targets）——「添加并配置授权」
 * 携 URL 进入授权配置页完成登记。
 */
import { onMounted, ref } from 'vue'
import { useRouter } from 'vue-router'
import { apiAuthz, apiTargets, type AuthorizationRecord, type TargetView } from '../api/client'

const router = useRouter()

const url = ref('')
const probing = ref(false)
const probeMsg = ref('') // 「✓ 可达 · 200 · 38ms · nginx」或「✗ 不可达」
const probeOk = ref<boolean | null>(null)

const targets = ref<TargetView[]>([])
const authzs = ref<AuthorizationRecord[]>([])
const loading = ref(true)
const error = ref('')

async function load() {
  loading.value = true
  error.value = ''
  try {
    const [t, a] = await Promise.all([apiTargets.list(), apiAuthz.list()])
    targets.value = t
    authzs.value = a
  } catch (e) {
    error.value = e instanceof Error ? e.message : '加载失败'
  } finally {
    loading.value = false
  }
}

onMounted(load)

/** 连接测试：POST /targets/probe（访客 GET·trace 留痕），结论就地展示 */
async function probe(target?: string) {
  const u = (target ?? url.value).trim()
  if (!u || probing.value) return
  probing.value = true
  probeMsg.value = ''
  probeOk.value = null
  try {
    const r = await apiTargets.probe(u)
    if (r.reachable) {
      probeOk.value = true
      probeMsg.value = `✓ 可达 · ${r.status} · ${Math.round(r.latency_ms)}ms${r.server ? ` · ${r.server}` : ''}`
    } else {
      probeOk.value = false
      probeMsg.value = `✗ 不可达 · ${Math.round(r.latency_ms)}ms`
    }
    if (target) await load()
  } catch (e) {
    probeOk.value = false
    probeMsg.value = e instanceof Error ? e.message : '测试失败'
  } finally {
    probing.value = false
  }
}

/** 添加并配置授权：进入 /targets/authorize?url=…（登记在授权保存时发生） */
function toAuthorize(target?: string) {
  const u = (target ?? url.value).trim()
  if (!u) {
    probeMsg.value = '请先填写目标 URL'
    probeOk.value = false
    return
  }
  void router.push({ path: '/targets/authorize', query: { url: u } })
}

function toScanNew(t: TargetView) {
  void router.push({ path: '/scans/new', query: { url: t.url } })
}

/** 撤销授权：DELETE /authorizations/{pattern}（pattern 为 origin+/* 含斜杠，走 :path 参数） */
async function revoke(rec: AuthorizationRecord) {
  try {
    await apiAuthz.revoke(rec.target_pattern)
    await load()
  } catch (e) {
    error.value = e instanceof Error ? e.message : '撤销失败'
  }
}

const CONNECTION: Record<string, { cls: string; text: string }> = {
  connected: { cls: 'green', text: '可达' },
  error: { cls: 'red', text: '不可达' },
  unknown: { cls: 'gray', text: '未测' },
}
const AUTH: Record<string, { cls: string; text: string }> = {
  authorized: { cls: 'green', text: '已授权' },
  expired: { cls: 'amber', text: '已过期' },
  unauthorized: { cls: 'gray', text: '未授权' },
}

function fmtDate(iso: string | null): string {
  return iso ? iso.slice(0, 10) : '—'
}

function checkSummary(rec: AuthorizationRecord): string {
  return rec.allowed_check_ids === 'all' ? '全部检测项' : `${rec.allowed_check_ids.length} 项`
}
</script>

<template>
  <section data-page="targets">
    <!-- 步骤条：添加→测试→授权→扫描 -->
    <div class="steps">
      <span class="step now"><span class="n">1</span>添加目标</span><span class="step-arrow">→</span>
      <span class="step now"><span class="n">2</span>测试连接</span><span class="step-arrow">→</span>
      <span class="step now"><span class="n">3</span>获得授权</span><span class="step-arrow">→</span>
      <span class="step"><span class="n">4</span>发起扫描</span>
    </div>

    <div v-if="error" class="page-error" role="alert">{{ error }}</div>

    <div class="card">
      <h3>添加目标系统</h3>
      <div class="hint">录入要扫描的 Web 站点；同一目标可多次扫描，授权一次长期有效。</div>
      <div class="field">
        <label for="vh-target-url">目标 URL</label>
        <input id="vh-target-url" v-model="url" type="text" class="mono" placeholder="http://192.168.1.20:8080/" />
      </div>
      <div class="probe-result" v-if="probeMsg" :class="{ ok: probeOk === true, bad: probeOk === false }">
        {{ probeMsg }}
      </div>
      <div class="row">
        <button class="btn btn-secondary" :disabled="probing || !url.trim()" data-act="probe" @click="probe()">
          {{ probing ? '测试中…' : '测试连接' }}
        </button>
        <button class="btn btn-primary" data-act="add" @click="toAuthorize()">添加并配置授权</button>
      </div>
      <div class="pagefoot" style="border: 0; padding-top: 8px">
        <span class="api-tag new">POST /targets/probe 新增</span>
      </div>
    </div>

    <div class="card">
      <h3>已登记目标（{{ targets.length }}）</h3>
      <div v-if="loading" class="hint">加载中…</div>
      <table v-else-if="targets.length" class="tbl">
        <thead>
          <tr><th>目标</th><th>连接</th><th>授权状态</th><th>有效期</th><th></th></tr>
        </thead>
        <tbody>
          <tr v-for="t in targets" :key="t.url" :data-target="t.url">
            <td class="mono">{{ t.url }}</td>
            <td><span class="badge" :class="`bg-${CONNECTION[t.connection_status]?.cls ?? 'gray'}`"><span class="dot"></span>{{ CONNECTION[t.connection_status]?.text ?? t.connection_status }}</span></td>
            <td><span class="badge" :class="`bg-${AUTH[t.auth_status]?.cls ?? 'gray'}`"><span class="dot"></span>{{ AUTH[t.auth_status]?.text ?? t.auth_status }}</span></td>
            <td>{{ fmtDate(t.expires_at) }}</td>
            <td class="row-actions">
              <button v-if="t.auth_status === 'authorized'" class="btn btn-secondary btn-sm" @click="toScanNew(t)">发起扫描</button>
              <button v-else class="btn btn-secondary btn-sm" @click="toAuthorize(t.url)">{{ t.auth_status === 'unauthorized' ? '配置授权' : '续期授权' }}</button>
              <button v-if="t.connection_status !== 'connected'" class="btn btn-secondary btn-sm" @click="probe(t.url)">重试连接</button>
            </td>
          </tr>
        </tbody>
      </table>
      <div v-else class="hint">尚无登记目标——在上方录入 URL 并配置授权。</div>
      <div class="pagefoot" style="border: 0; padding-top: 8px">
        <b>本页接口：</b><span class="api-tag new">GET /targets 新增</span><span class="api-tag">POST /targets/probe</span>
      </div>
    </div>

    <div class="card">
      <h3>授权记录（{{ authzs.length }}）</h3>
      <table v-if="authzs.length" class="tbl">
        <thead>
          <tr><th>授权范围</th><th>检测项</th><th>批准人</th><th>到期</th><th></th></tr>
        </thead>
        <tbody>
          <tr v-for="rec in authzs" :key="rec.target_pattern" :data-pattern="rec.target_pattern">
            <td class="mono">{{ rec.target_pattern }}</td>
            <td>{{ checkSummary(rec) }}</td>
            <td class="mono">{{ rec.approved_by }}</td>
            <td>{{ fmtDate(rec.expires_at) }}</td>
            <td>
              <button class="btn btn-danger btn-sm" data-act="revoke" @click="revoke(rec)">撤销</button>
            </td>
          </tr>
        </tbody>
      </table>
      <div v-else class="hint">暂无授权记录。</div>
      <div class="pagefoot" style="border: 0; padding-top: 8px">
        <b>本页接口：</b><span class="api-tag">GET /authorizations</span><span class="api-tag">DELETE /authorizations/{pattern}</span>
      </div>
    </div>
  </section>
</template>

<style scoped>
.row {
  display: flex;
  gap: 8px;
}
.probe-result {
  font-size: 13px;
  margin-bottom: 12px;
  font-family: var(--font-mono);
}
.probe-result.ok {
  color: var(--green-600);
}
.probe-result.bad {
  color: var(--red-600);
}
.row-actions {
  white-space: nowrap;
  display: flex;
  gap: 6px;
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
