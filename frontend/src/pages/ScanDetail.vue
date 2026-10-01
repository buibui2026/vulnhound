<script setup lang="ts">
import PageStub from '../components/PageStub.vue'
</script>

<template>
  <PageStub page="scan-detail" title="扫描详情" desc="phase 进度条 + 富时间线（SSE）+ findings 表 + trace 流（Task 6 实现）" api="GET /scans/{id}/events SSE 新增 · GET /scans/{id} · /findings" />
</template>
