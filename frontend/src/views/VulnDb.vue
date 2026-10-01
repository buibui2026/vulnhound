<script setup lang="ts">
/**
 * 漏洞库页（spec §3 /vulndb）：GET /checks 的 7 类检测项目录。
 * checkbox 启停当前为面板本地状态——持久化端点 PUT /checks/{id}/enabled
 * 属 store 扩展（spec §4 #5），接入后在此调用。
 */
import { onMounted, ref } from 'vue'
import { api } from '../api/client'

/** GET /checks 响应类型（A 线契约） */
interface CheckView {
  id: string
  name: string
  severity: 'critical' | 'high' | 'medium' | 'low'
  applies_to: string[]
  destructive: boolean
  enabled: boolean
}

const checks = ref<CheckView[]>([])
const loadError = ref('')
const loaded = ref(false)

/** 启停状态（本地）：id → enabled */
const enabledMap = ref<Record<string, boolean>>({})

/** 详情展开行：当前展开的 check id */
const expandedId = ref<string | null>(null)

/* 检测项展示元数据（照原型：验证器策略与一句话描述；目录端点未含，纯展示层文案） */
const CHECK_META: Record<string, { desc: string; verifier: string }> = {
  'sensitive-files': { desc: '.git/.env/备份文件字典', verifier: '状态码+指纹双判定' },
  'sqli-error': { desc: '方言正则×4', verifier: '永真永假差分' },
  'sqli-blind-time': { desc: '时间盲注', verifier: '重放≥2 多数决' },
  'xss-reflected': { desc: '反射型 XSS', verifier: 'canary 回显未编码' },
  'cmd-injection': { desc: '命令注入', verifier: 'echo canary 回显' },
  'file-inclusion': { desc: '本地文件包含', verifier: '已知文件特征' },
  'file-upload': { desc: '文件上传', verifier: '上传后访问验证' },
}
const meta = (id: string) => CHECK_META[id] ?? { desc: '', verifier: '—' }

function sevClass(sev: CheckView['severity']): string {
  if (sev === 'critical' || sev === 'high') return 'sev-high'
  if (sev === 'medium') return 'sev-medium'
  return 'sev-low'
}

function isEnabled(c: CheckView): boolean {
  return enabledMap.value[c.id] ?? c.enabled
}

/** 启停切换（本地状态；持久化端点待接入） */
function toggle(c: CheckView): void {
  enabledMap.value = { ...enabledMap.value, [c.id]: !isEnabled(c) }
}

function toggleDetail(c: CheckView): void {
  expandedId.value = expandedId.value === c.id ? null : c.id
}

/** 详情展开行内容（等宽 JSON） */
function detailJson(c: CheckView): string {
  return JSON.stringify(
    {
      id: c.id,
      name: c.name,
      severity: c.severity,
      applies_to: c.applies_to,
      destructive: c.destructive,
      enabled: isEnabled(c),
      verifier: meta(c.id).verifier,
    },
    null,
    2,
  )
}

onMounted(async () => {
  try {
    checks.value = await api.get<CheckView[]>('/checks')
  } catch (err) {
    loadError.value = err instanceof Error ? err.message : String(err)
  } finally {
    loaded.value = true
  }
})
</script>

<template>
  <section class="page" data-page="vulndb">
    <h2 class="page-title">漏洞库</h2>
    <p class="page-sub">7 类检测项（check YAML）· 加漏洞 = 加 YAML 不加代码 · 严重度与修复建议由此派生进报告</p>

    <div v-if="loadError" class="card err-card">加载失败：{{ loadError }}</div>

    <table v-if="checks.length" class="tbl">
      <thead>
        <tr>
          <th class="col-on"></th>
          <th>检测项</th>
          <th>严重度</th>
          <th>适用入口</th>
          <th>验证器</th>
          <th></th>
        </tr>
      </thead>
      <tbody>
        <template v-for="c in checks" :key="c.id">
          <tr :class="{ off: !isEnabled(c) }" :data-check="c.id">
            <td>
              <input
                type="checkbox"
                class="chk"
                :checked="isEnabled(c)"
                :aria-label="`启用 ${c.id}`"
                @change="toggle(c)"
              />
            </td>
            <td>
              <b>{{ c.name }}</b>
              <span v-if="c.destructive" class="destructive-tag">⚠ destructive</span>
              <div class="id-sub mono">{{ c.id }}<template v-if="meta(c.id).desc"> · {{ meta(c.id).desc }}</template></div>
            </td>
            <td :class="sevClass(c.severity)">{{ c.severity }}</td>
            <td class="mono applies">{{ c.applies_to.join(' / ') }}</td>
            <td class="verifier">{{ meta(c.id).verifier }}</td>
            <td class="col-act">
              <span v-if="!isEnabled(c)" class="badge bg-gray"><span class="dot"></span>已停用</span>
              <button class="btn btn-secondary btn-sm" @click="toggleDetail(c)">详情</button>
            </td>
          </tr>
          <tr v-if="expandedId === c.id" class="detail-row">
            <td colspan="6"><pre class="mono">{{ detailJson(c) }}</pre></td>
          </tr>
        </template>
      </tbody>
    </table>

    <p v-else-if="loaded && !loadError" class="hint-empty">检测项目录为空</p>

    <div class="pagefoot">
      <b>本页接口：</b>GET /checks 新增 · 启停持久化 PUT /checks/{id}/enabled 待接入（当前启停为面板本地状态，刷新后复位）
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
.col-on {
  width: 32px;
}
.chk {
  accent-color: var(--action);
  width: 15px;
  height: 15px;
}
tr.off td {
  opacity: 0.55;
}
.id-sub {
  font-size: 11px;
  color: var(--text-3);
}
.destructive-tag {
  color: var(--red-600);
  font-size: 11px;
  margin-left: 6px;
}
/* 严重度色标（照原型 sev-* 双编码） */
.sev-high {
  color: var(--red-600);
  font-weight: 600;
}
.sev-medium {
  color: var(--amber-600);
  font-weight: 600;
}
.sev-low {
  color: var(--text-2);
  font-weight: 600;
}
.applies {
  font-size: 12px;
}
.verifier {
  font-size: 12px;
  color: var(--text-2);
}
.col-act {
  white-space: nowrap;
  text-align: right;
}
.col-act .badge {
  margin-right: 8px;
  vertical-align: 1px;
}
.detail-row td {
  background: var(--surface-subtle);
}
.detail-row pre {
  margin: 0;
  font-size: 11px;
  line-height: 1.7;
  color: var(--text-2);
  white-space: pre-wrap;
  word-break: break-all;
}
.hint-empty {
  font-size: 13px;
  color: var(--text-3);
  padding: var(--sp-4) 0;
}
</style>
