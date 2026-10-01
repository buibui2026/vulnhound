<script setup lang="ts">
/**
 * 扫描报告页：md/html 切换（GET /scans/{id}/report?format=md|html）+
 * ReportViewer 渲染（md → marked+DOMPurify；html → iframe srcdoc）+ 下载当前格式。
 */
import { computed, onMounted, ref, watch } from 'vue'
import { useRoute } from 'vue-router'
import { api } from '../api/client'
import ReportViewer from '../components/ReportViewer.vue'
import Timeline from '../components/Timeline.vue'
import type { ScanEvent } from '../api/sse'

type ReportFormat = 'md' | 'html'

const route = useRoute()
const scanId = computed(() => String(route.params.id ?? ''))

const format = ref<ReportFormat>('md')
const content = ref('')
const loading = ref(false)
const error = ref('')
const timelineEvents = ref<ScanEvent[]>([])

async function loadTimeline(): Promise<void> {
  if (!scanId.value) return
  try {
    const view = await api.get<{ events: ScanEvent[] }>(`/scans/${scanId.value}/trace`)
    timelineEvents.value = view.events ?? []
  } catch { /* 静默降级：时间线可选 */ }
}

async function load() {
  if (!scanId.value) return
  loading.value = true
  error.value = ''
  content.value = ''
  try {
    // FileResponse：text/markdown | text/html → client 按纯文本返回
    content.value = await api.get<string>(`/scans/${scanId.value}/report`, {
      query: { format: format.value },
    })
  } catch (e) {
    error.value = e instanceof Error ? e.message : '报告加载失败'
  } finally {
    loading.value = false
  }
}

function switchFormat(f: ReportFormat) {
  if (format.value !== f && !loading.value) format.value = f
}

watch(format, () => void load())
watch(scanId, () => void load())
onMounted(() => { load(); loadTimeline() })

/** 下载当前格式（Blob 触发浏览器另存，文件名含 scan id） */
function download() {
  const mime = format.value === 'md' ? 'text/markdown' : 'text/html'
  const blob = new Blob([content.value], { type: mime })
  const url = URL.createObjectURL(blob)
  const a = document.createElement('a')
  a.href = url
  a.download = `vulnhound-report-${scanId.value}.${format.value}`
  a.click()
  URL.revokeObjectURL(url)
}
</script>

<template>
  <section data-page="scan-report">
    <div class="rep-head">
      <h2 class="page-title">
        扫描报告 · <span class="mono id">{{ scanId }}</span>
      </h2>
      <button
        class="btn btn-secondary btn-sm"
        type="button"
        :disabled="loading || content === ''"
        @click="download"
      >
        下载 {{ format === 'md' ? '.md' : '.html' }}
      </button>
    </div>

    <div class="rep-toolbar">
      <div class="vb-tabs" role="tablist" aria-label="报告格式">
        <button
          type="button"
          role="tab"
          :aria-selected="format === 'md'"
          :class="{ on: format === 'md' }"
          @click="switchFormat('md')"
        >
          Markdown
        </button>
        <button
          type="button"
          role="tab"
          :aria-selected="format === 'html'"
          :class="{ on: format === 'html' }"
          @click="switchFormat('html')"
        >
          HTML
        </button>
      </div>
    </div>

    <div v-if="error" class="rep-error" role="alert">{{ error }}</div>
    <ReportViewer v-else :format="format" :content="content" :loading="loading" />

    <!-- 执行时间线（任务记录 · 来自 scan_events 全量） -->
    <div v-if="timelineEvents.length" class="card" style="margin-top:24px" data-section="report-timeline">
      <h3>执行时间线（{{ timelineEvents.length }} 个事件 · 任务记录）</h3>
      <Timeline :events="timelineEvents" />
    </div>

    <div class="pagefoot">
      <b>本页接口：</b>GET /scans/{id}/report?format=md|html（已有）· 叙事段需 LLM
      配置（可降级纯模板）· HTML 以 sandbox iframe 呈现（禁脚本执行）
    </div>
  </section>
</template>

<style scoped>
.rep-head {
  display: flex;
  justify-content: space-between;
  align-items: center;
  margin-bottom: 16px;
  gap: var(--sp-3);
}
.page-title {
  font-size: 18px;
  font-weight: 600;
}
.page-title .id {
  font-weight: 400;
}
.rep-toolbar {
  display: flex;
  gap: var(--sp-2);
  margin-bottom: var(--sp-4);
  align-items: center;
}
/* 分段控件（照原型 rep-toolbar 内 tabs） */
.vb-tabs {
  display: flex;
  gap: 2px;
  background: var(--surface-subtle);
  border: 1px solid var(--border);
  border-radius: 6px;
  padding: 3px;
}
.vb-tabs button {
  padding: 4px 14px;
  border-radius: 4px;
  font-size: 12px;
  border: 0;
  background: transparent;
  color: var(--text-2);
  cursor: pointer;
  font-family: inherit;
}
.vb-tabs button.on {
  background: var(--surface);
  box-shadow: var(--shadow-sm);
  font-weight: 500;
  color: var(--text-1);
}
.rep-error {
  background: var(--red-50);
  color: var(--red-600);
  border: 1px solid var(--red-100);
  border-radius: var(--r-md);
  font-size: 12px;
  padding: 10px 14px;
}
</style>
