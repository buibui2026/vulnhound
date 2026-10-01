<script setup lang="ts">
/**
 * 占位页：M6 后续页面任务（Task 5-9）逐页替换实现。
 * data-page 供路由测试与导航空巡断言。
 */
defineProps<{ page: string; title: string; desc?: string; api?: string }>()
</script>

<template>
  <section class="page-stub" :data-page="page">
    <h2 class="page-title">{{ title }}</h2>
    <p v-if="desc" class="hint">{{ desc }}</p>
    <p v-if="api" class="pagefoot"><b>接口：</b><span class="mono">{{ api }}</span></p>
  </section>
</template>
