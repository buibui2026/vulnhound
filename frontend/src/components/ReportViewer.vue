<script setup lang="ts">
/**
 * 报告内容渲染器：format=md → marked 解析 + DOMPurify 消毒后 v-html；
 * format=html → iframe srcdoc + sandbox（禁脚本，报告 HTML 与面板同源隔离）。
 */
import { computed } from 'vue'
import { renderMarkdown } from '../lib/markdown'

const props = withDefaults(
  defineProps<{ format: 'md' | 'html'; content?: string; loading?: boolean }>(),
  { content: '', loading: false },
)

/** md 仅在内容就绪时渲染（避免空串闪一帧空卡片） */
const mdHtml = computed(() =>
  props.format === 'md' && props.content ? renderMarkdown(props.content) : '',
)
</script>

<template>
  <div class="report-viewer" :data-format="format">
    <div v-if="loading" class="rv-state">报告生成中…</div>
    <template v-else-if="content">
      <!-- eslint-disable-next-line vue/no-v-html —— DOMPurify 消毒后的受信 HTML -->
      <div v-if="format === 'md'" class="rep-body md" v-html="mdHtml" />
      <iframe
        v-else
        class="rep-frame"
        title="扫描报告（HTML）"
        sandbox=""
        :srcdoc="content"
      />
    </template>
    <div v-else class="rv-state rv-empty">暂无报告内容</div>
  </div>
</template>

<style scoped>
/* 报告主体（照原型 .rep-body） */
.rep-body {
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: var(--r-lg);
  padding: var(--sp-6);
  font-size: 13px;
  line-height: 1.8;
}
.rep-body :deep(h1),
.rep-body :deep(h2) {
  font-size: 16px;
  margin-bottom: var(--sp-2);
}
.rep-body :deep(h3) {
  font-size: 14px;
  margin: var(--sp-4) 0 var(--sp-2);
}
.rep-body :deep(h4) {
  font-size: 13px;
  margin: var(--sp-3) 0 var(--sp-2);
}
.rep-body :deep(p) {
  margin: var(--sp-2) 0;
}
.rep-body :deep(ul),
.rep-body :deep(ol) {
  padding-left: 22px;
  margin: var(--sp-2) 0;
}
.rep-body :deep(code) {
  background: var(--surface-subtle);
  padding: 1px 5px;
  border-radius: 3px;
  font-size: 12px;
  font-family: var(--font-mono);
}
.rep-body :deep(pre) {
  background: var(--surface-subtle);
  border: 1px solid var(--border-subtle);
  border-radius: var(--r-md);
  padding: var(--sp-3);
  overflow-x: auto;
  margin: var(--sp-3) 0;
}
.rep-body :deep(pre code) {
  background: none;
  padding: 0;
}
.rep-body :deep(table) {
  width: 100%;
  border-collapse: collapse;
  margin: var(--sp-3) 0;
  font-size: 12.5px;
}
.rep-body :deep(th),
.rep-body :deep(td) {
  border: 1px solid var(--border);
  padding: 6px 10px;
  text-align: left;
}
.rep-body :deep(th) {
  background: var(--surface-subtle);
  font-weight: 500;
}
.rep-body :deep(blockquote) {
  border-left: 3px solid var(--border);
  color: var(--text-2);
  padding-left: var(--sp-3);
  margin: var(--sp-2) 0;
}
.rep-body :deep(a) {
  color: var(--action);
}

/* HTML 格式：iframe 承载整页文档 */
.rep-frame {
  width: 100%;
  height: 640px;
  border: 1px solid var(--border);
  border-radius: var(--r-lg);
  background: var(--surface);
  display: block;
}

.rv-state {
  background: var(--surface);
  border: 1px dashed var(--border);
  border-radius: var(--r-lg);
  padding: var(--sp-8);
  text-align: center;
  color: var(--text-2);
  font-size: 13px;
}
</style>
