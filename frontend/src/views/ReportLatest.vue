<script setup lang="ts">
/**
 * 报告直达页：自动跳到最新完成扫描的报告。无完成扫描时提示。
 */
import { onMounted, ref } from 'vue'
import { useRouter } from 'vue-router'
import { api } from '../api/client'

const router = useRouter()
const error = ref('')

onMounted(async () => {
  try {
    const scans = await api.get<{ scan_id: string; state: string }[]>('/scans')
    const latest = scans.find((s) => s.state === 'completed')
    if (latest) {
      await router.replace(`/scans/${latest.scan_id}/report`)
    } else {
      error.value = '暂无已完成的扫描——先从「目标与授权」发起一次扫描。'
    }
  } catch (e) {
    error.value = e instanceof Error ? e.message : '加载失败'
  }
})
</script>

<template>
  <section data-page="report-latest" style="padding:48px 24px;text-align:center">
    <div v-if="error" style="color:var(--text-2);font-size:14px">{{ error }}</div>
    <div v-else style="color:var(--text-3);font-size:14px">正在打开最新报告…</div>
    <button
      style="margin-top:16px"
      class="btn btn-secondary"
      @click="router.push('/reports')"
    >查看报告中心</button>
  </section>
</template>
