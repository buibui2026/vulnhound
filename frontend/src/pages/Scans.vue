<script setup lang="ts">
import { onMounted, onUnmounted, ref } from 'vue'
import AppIcon from '../components/AppIcon.vue'
import { api, ApiError } from '../api/client'
import type { ScanSnapshot } from '../api/sse'

/**
 * 扫描列表（照原型 ④）：GET /scans 5s 轮询。
 * 目标 / 状态徽章 / 阶段 / 出站请求数 / 操作（详情 · 去审批 · 报告，按状态条件渲染）。
 */
const POLL_MS = 5000

const scans = ref<ScanSnapshot[]>([])
const error = ref('')
const loading = ref(true)
let timer: ReturnType<typeof setInterval> | null = null

/** 状态徽章映射（文字+点双编码；running/retesting 闪烁点表示活跃） */
function stateBadge(state: string): { cls: string; pulse?: boolean } {
  switch (state) {
    case 'running':
    case 'retesting':
      return { cls: 'bg-blue', pulse: true }
    case 'awaiting_approval':
      return { cls: 'bg-amber' }
    case 'completed':
      return { cls: 'bg-green' }
    case 'failed':
    case 'rejected':
    case 'cancelled':
      return { cls: 'bg-red' }
    case 'paused':
      return { cls: 'bg-gray' }
    default:
      return { cls: 'bg-blue' } // created / authorized：已受理未开跑
  }
}

/** 阶段列文案：`detect（4/7）`；非执行态显示 — */
function phaseText(s: ScanSnapshot): string {
  if (!s.phase) return '—'
  const done = s.progress['phases_done'] ?? 0
  return `${s.phase}（${done + 1}/7）`
}

const TERMINAL = ['completed', 'failed', 'rejected', 'cancelled']
const deleting = ref('')

/** 时间列：MM-dd HH:mm:ss（无时间戳的历史行显示 —） */
function fmtTime(iso?: string): string {
  if (!iso) return '—'
  const d = new Date(iso)
  if (Number.isNaN(d.getTime())) return '—'
  const pad = (n: number) => String(n).padStart(2, '0')
  return `${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`
}

async function load() {
  try {
    scans.value = await api.get<ScanSnapshot[]>('/scans')
    error.value = ''
  } catch (e) {
    if (e instanceof ApiError) error.value = e.message
  } finally {
    loading.value = false
  }
}

async function remove(s: ScanSnapshot) {
  if (!confirm(`确认删除扫描 ${s.scan_id}？其 findings/trace/事件将一并删除。`)) return
  deleting.value = s.scan_id
  try {
    await api.del(`/scans/${s.scan_id}`)
    await load()
  } catch (e) {
    alert(`删除失败：${e instanceof ApiError ? e.message : e}`)
  } finally {
    deleting.value = ''
  }
}

onMounted(() => {
  void load()
  timer = setInterval(() => void load(), POLL_MS)
})
onUnmounted(() => {
  if (timer !== null) clearInterval(timer)
})
</script>

<template>
  <section data-page="scans">
    <div class="head">
      <h2>扫描</h2>
      <router-link to="/scans/new" class="btn btn-primary"><AppIcon name="scan2" :size="14" /> 发起扫描</router-link>
    </div>

    <div v-if="error" class="load-error">刷新失败：{{ error }}（{{ POLL_MS / 1000 }}s 后自动重试）</div>

    <table class="tbl">
      <thead>
        <tr>
          <th>扫描 ID</th>
          <th>目标</th>
          <th>状态</th>
          <th>阶段</th>
          <th>出站请求</th>
          <th>时间</th>
          <th>详情</th>
          <th>删除</th>
          <th>报告</th>
        </tr>
      </thead>
      <tbody>
        <tr v-if="loading && scans.length === 0">
          <td colspan="9" class="empty">加载中…</td>
        </tr>
        <tr v-else-if="scans.length === 0">
          <td colspan="9" class="empty">尚无扫描——从「目标与授权」发起第一次漏扫。</td>
        </tr>
        <template v-else>
          <tr v-for="s in scans" :key="s.scan_id" :data-scan="s.scan_id">
          <td class="mono scan-id">{{ s.scan_id }}</td>
          <td class="mono">{{ s.target }}</td>
          <td>
            <span class="badge" :class="stateBadge(s.state).cls">
              <span class="dot" :class="{ pulse: stateBadge(s.state).pulse }" />{{ s.state }}
            </span>
          </td>
          <td class="mono">{{ phaseText(s) }}</td>
          <td>{{ s.progress['requests_sent'] ?? 0 }}</td>
          <td class="mono ts">{{ fmtTime(s.created_at) }}</td>
          <td class="act">
            <router-link :to="`/scans/${s.scan_id}`" class="btn btn-secondary btn-sm">详情</router-link>
          </td>
          <td class="act">
            <button
              v-if="TERMINAL.includes(s.state)"
              class="btn btn-danger btn-sm"
              :disabled="deleting === s.scan_id"
              :data-del="s.scan_id"
              @click="remove(s)"
            >{{ deleting === s.scan_id ? '删除中…' : '删除' }}</button>
          </td>
          <td class="act">
            <router-link
              v-if="s.state === 'awaiting_approval'"
              :to="`/scans/${s.scan_id}`"
              class="btn btn-primary btn-sm"
            >去审批</router-link>
            <router-link
              v-if="s.state === 'completed'"
              :to="`/scans/${s.scan_id}/report`"
              class="btn btn-secondary btn-sm"
            ><AppIcon name="doc" :size="13" /> 报告</router-link>
          </td>
          </tr>
        </template>
      </tbody>
    </table>

    <div class="pagefoot">
      <b>本页接口：</b>GET /scans（{{ POLL_MS / 1000 }}s 轮询）· 各行操作进入详情页
    </div>
  </section>
</template>

<style scoped>
.head {
  display: flex;
  justify-content: space-between;
  align-items: center;
  margin-bottom: 16px;
}
.head h2 {
  font-size: 18px;
  font-weight: 600;
}
.load-error {
  background: var(--red-50);
  color: var(--red-600);
  border: 1px solid var(--red-100);
  border-radius: var(--r-md);
  font-size: 12px;
  padding: 8px 12px;
  margin-bottom: var(--sp-3);
}
.empty {
  color: var(--text-3);
  font-size: 12px;
  text-align: center;
  padding: var(--sp-4);
}
.ops {
  display: flex;
  gap: 8px;
  justify-content: flex-end;
  align-items: center;
}
.act { white-space: nowrap; text-align: center; }
.scan-id { font-size: 11px; color: var(--brand-500); font-weight: 600; }
.ts { font-size: 11px; color: var(--text-3); white-space: nowrap; }
</style>
