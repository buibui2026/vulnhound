<script setup lang="ts">
import PageStub from '../components/PageStub.vue'
</script>

<template>
  <PageStub page="approvals" title="审批中心" desc="awaiting_approval 集中处理：勾选 / ttl / 批准 / 拒绝（Task 7 实现）" api="GET /scans?states=awaiting_approval · POST /scans/{id}/approve" />
</template>
