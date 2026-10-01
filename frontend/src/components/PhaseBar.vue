<script setup lang="ts">
import { computed } from 'vue'

/**
 * 7 段 phase 进度条（照原型 .phasebar）：done / now / pending 三态。
 * 优先级：state=completed → 全 done；phase 命中 → 其前 done + 自身 now（活跃态）；
 * 否则退回 progress.phases_done 计数（awaiting/failed 等无 phase 情形）。
 */
const props = defineProps<{
  phase?: string | null
  phasesDone?: number
  state?: string | null
}>()

const PHASES = ['recon', 'crawl', 'analyze', 'detect', 'verify', 'triage', 'report'] as const
/** phase 条只在执行态亮 now 段（running / retesting） */
const ACTIVE_STATES = new Set(['running', 'retesting'])

const doneCount = computed(() => {
  if (props.state === 'completed') return PHASES.length
  const idx = props.phase !== null && props.phase !== undefined ? PHASES.indexOf(props.phase as (typeof PHASES)[number]) : -1
  if (idx >= 0) return idx
  return props.phasesDone ?? 0
})

const active = computed(() => ACTIVE_STATES.has(props.state ?? '') && doneCount.value < PHASES.length)

/** 段态：done=已过 · now=进行中 · ''=pending */
function segmentClass(i: number): string {
  if (i < doneCount.value) return 'done'
  if (i === doneCount.value && active.value) return 'now'
  return ''
}
</script>

<template>
  <div class="phasebar" role="progressbar" :aria-valuenow="doneCount" :aria-valuemax="PHASES.length" aria-label="扫描阶段进度">
    <i
      v-for="(name, i) in PHASES"
      :key="name"
      class="p"
      :class="segmentClass(i)"
      :title="`${name}${segmentClass(i) === 'done' ? ' · 已完成' : segmentClass(i) === 'now' ? ' · 进行中' : ''}`"
      :data-phase="name"
      :data-seg="segmentClass(i) || 'pending'"
    />
  </div>
</template>

<style scoped>
/* 照搬原型：4px 高圆角条，done=绿 / now=品牌蓝 / pending=灰 */
.phasebar {
  display: flex;
  gap: 4px;
  margin: var(--sp-2) 0 var(--sp-5);
}
.phasebar .p {
  flex: 1;
  height: 4px;
  border-radius: 2px;
  background: var(--gray-200);
}
.phasebar .p.done {
  background: var(--green-600);
}
.phasebar .p.now {
  background: var(--action);
}
</style>
