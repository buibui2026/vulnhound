<script setup lang="ts">
import PageStub from '../components/PageStub.vue'
</script>

<template>
  <PageStub page="agent-flow" title="Agent 执行流详情" desc="从扫描时间线下钻的完整单 agent 执行流：LLM 轮次 / 工具调用 / 输出 JSON（Task 8 实现）" api="GET /scans/{id}/agent-events 新增" />
</template>
