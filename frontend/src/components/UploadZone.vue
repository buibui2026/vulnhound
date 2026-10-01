<script setup lang="ts">
/**
 * ZIP 拖拽/点击上传区（Skill 安装入口）。
 * multipart POST /skills（FormData + 裸 fetch，不走 JSON client——Content-Type
 * 由浏览器生成 boundary）；成功 emit('installed', SkillMeta)，失败展示服务端 detail。
 */
import { ref } from 'vue'
import { getToken } from '../api/client'

export interface UploadedSkill {
  name: string
  description: string
}

const props = withDefaults(defineProps<{ endpoint?: string; accept?: string }>(), {
  endpoint: '/skills',
  accept: '.zip',
})
const emit = defineEmits<{ (e: 'installed', skill: UploadedSkill): void }>()

const drag = ref(false)
const busy = ref(false)
const error = ref('')
const result = ref<UploadedSkill | null>(null)
const inputRef = ref<HTMLInputElement | null>(null)

function openPicker() {
  if (busy.value) return
  error.value = ''
  result.value = null
  inputRef.value?.click()
}

function hasFiles(e: DragEvent): boolean {
  return Array.from(e.dataTransfer?.types ?? []).includes('Files')
}

function onDragEnter(e: DragEvent) {
  if (!hasFiles(e)) return
  e.preventDefault()
  drag.value = true
}
function onDragOver(e: DragEvent) {
  if (!hasFiles(e)) return
  e.preventDefault() // 允许 drop（否则浏览器直接打开文件）
}
function onDragLeave() {
  drag.value = false
}
async function onDrop(e: DragEvent) {
  e.preventDefault()
  drag.value = false
  const file = e.dataTransfer?.files?.[0]
  if (file) await upload(file)
}
async function onChange(e: Event) {
  const input = e.target as HTMLInputElement
  const file = input.files?.[0]
  if (file) await upload(file)
  input.value = '' // 允许重复选择同一文件
}

function isZip(f: File): boolean {
  return f.name.toLowerCase().endsWith('.zip') || f.type === 'application/zip'
}

async function upload(file: File) {
  if (busy.value) return
  if (!isZip(file)) {
    error.value = `仅支持 .zip 文件（收到 ${file.name}）`
    result.value = null
    return
  }
  busy.value = true
  error.value = ''
  result.value = null
  try {
    const form = new FormData()
    form.append('file', file)
    const headers: Record<string, string> = {}
    const token = getToken()
    if (token) headers['Authorization'] = `Bearer ${token}`
    const res = await fetch(props.endpoint, { method: 'POST', headers, body: form })
    const data = (await res.json().catch(() => null)) as
      | { status?: string; skill?: UploadedSkill; detail?: unknown }
      | null
    if (!res.ok || !data?.skill) {
      const detail =
        data && typeof data.detail === 'string' ? data.detail : `上传失败（HTTP ${res.status}）`
      throw new Error(detail)
    }
    result.value = data.skill
    emit('installed', data.skill)
  } catch (e) {
    error.value = e instanceof Error ? e.message : '上传失败'
  } finally {
    busy.value = false
  }
}
</script>

<template>
  <div
    class="upload-zone"
    :class="{ drag, busy }"
    :data-busy="busy ? 'true' : undefined"
    role="button"
    tabindex="0"
    aria-label="上传 ZIP 安装 Skill"
    @click="openPicker"
    @keydown.enter.prevent="openPicker"
    @dragenter="onDragEnter"
    @dragover="onDragOver"
    @dragleave="onDragLeave"
    @drop="onDrop"
  >
    <svg
      class="up-ic"
      width="24"
      height="24"
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      stroke-width="2"
      stroke-linecap="round"
      stroke-linejoin="round"
    >
      <path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4M17 8l-5-5-5 5M12 3v12" />
    </svg>
    <div class="big">{{ busy ? '上传校验中…' : '拖拽 ZIP 到此处，或点击选择文件' }}</div>
    <div class="sub">支持含 SKILL.md 的目录结构打包 · 上传后自动校验 frontmatter 格式</div>

    <div v-if="busy" class="up-progress" aria-hidden="true"><i></i></div>

    <div v-if="error" class="upload-err" role="alert" @click.stop>
      <svg
        width="16"
        height="16"
        viewBox="0 0 24 24"
        fill="none"
        stroke="currentColor"
        stroke-width="2"
        stroke-linecap="round"
        stroke-linejoin="round"
      >
        <circle cx="12" cy="12" r="10" /><path d="M12 8v4M12 16h.01" />
      </svg>
      <span class="mono">{{ error }}</span>
    </div>

    <div v-else-if="result" class="upload-ok" @click.stop>
      <svg
        width="16"
        height="16"
        viewBox="0 0 24 24"
        fill="none"
        stroke="currentColor"
        stroke-width="2"
        stroke-linecap="round"
        stroke-linejoin="round"
      >
        <path d="M20 6 9 17l-5-5" />
      </svg>
      <span
        ><b class="mono">{{ result.name }}</b> 已安装 · {{ result.description }}</span
      >
    </div>

    <input
      ref="inputRef"
      type="file"
      :accept="accept"
      hidden
      data-testid="upload-input"
      @change="onChange"
    />
  </div>
</template>

<style scoped>
.upload-zone {
  border: 2px dashed var(--border);
  border-radius: var(--r-lg);
  padding: var(--sp-8);
  text-align: center;
  cursor: pointer;
  transition:
    border-color 0.12s,
    background 0.12s;
}
.upload-zone:hover,
.upload-zone.drag {
  border-color: var(--action);
  background: var(--brand-50);
}
body.dark .upload-zone:hover,
body.dark .upload-zone.drag {
  background: rgba(47, 102, 245, 0.08);
}
.upload-zone .up-ic {
  color: var(--text-3);
  margin-bottom: 8px;
}
.upload-zone .big {
  font-size: 13px;
  font-weight: 500;
  margin-bottom: 4px;
}
.upload-zone .sub {
  font-size: 12px;
  color: var(--text-2);
}
.upload-zone.busy {
  cursor: wait;
  opacity: 0.85;
}
.up-progress {
  margin: 14px auto 0;
  width: 220px;
  height: 4px;
  border-radius: 999px;
  background: var(--gray-100);
  overflow: hidden;
}
.up-progress i {
  display: block;
  width: 40%;
  height: 100%;
  border-radius: 999px;
  background: var(--action);
  animation: up-indet 1.1s ease-in-out infinite;
}
@keyframes up-indet {
  0% {
    transform: translateX(-100%);
  }
  100% {
    transform: translateX(350%);
  }
}
@media (prefers-reduced-motion: reduce) {
  .up-progress i {
    animation: none;
  }
}
.upload-ok {
  display: flex;
  align-items: center;
  justify-content: center;
  gap: 10px;
  border: 1px solid var(--green-100);
  background: var(--green-50);
  border-radius: var(--r-md);
  padding: 10px 14px;
  margin-top: 12px;
  font-size: 13px;
  color: var(--green-600);
}
.upload-ok svg {
  color: var(--green-600);
  flex-shrink: 0;
}
.upload-err {
  display: flex;
  align-items: center;
  justify-content: center;
  gap: 10px;
  border: 1px solid var(--red-100);
  background: var(--red-50);
  border-radius: var(--r-md);
  padding: 10px 14px;
  margin-top: 12px;
  font-size: 12px;
  color: var(--red-600);
}
.upload-err svg {
  flex-shrink: 0;
}
</style>
