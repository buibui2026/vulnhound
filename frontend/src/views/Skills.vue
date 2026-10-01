<script setup lang="ts">
/**
 * Skill 管理页：ZIP 拖拽/点击上传（UploadZone → multipart POST /skills）+ 已装列表。
 * 接口：POST /skills（multipart，spec §4 #8）· GET/DELETE /skills（已有）。
 */
import { onMounted, ref } from 'vue'
import { api } from '../api/client'
import UploadZone from '../components/UploadZone.vue'

/** SkillMeta 契约：运行时仅注入 name + description（防上下文爆炸） */
interface SkillEntry {
  name: string
  description: string
}

const skills = ref<SkillEntry[]>([])
const loading = ref(true)
const loadError = ref('')
const notice = ref('')

async function load() {
  loadError.value = ''
  try {
    skills.value = await api.get<SkillEntry[]>('/skills')
  } catch (e) {
    loadError.value = e instanceof Error ? e.message : '加载失败'
  } finally {
    loading.value = false
  }
}

function onInstalled(skill: SkillEntry) {
  notice.value = `已安装 ${skill.name}`
  void load()
}

async function remove(s: SkillEntry) {
  loadError.value = ''
  notice.value = ''
  try {
    await api.del(`/skills/${encodeURIComponent(s.name)}`)
    await load()
  } catch (e) {
    loadError.value = e instanceof Error ? e.message : '移除失败'
  }
}

onMounted(load)
</script>

<template>
  <section data-page="skills">
    <h2 class="page-title">Skill</h2>
    <p class="hint">SKILL.md 兼容 · 按需注入（只注索引不注全文）· 脚本永不自动执行</p>

    <div class="card">
      <h3>安装</h3>
      <div v-if="notice" class="form-ok" role="status">{{ notice }}</div>
      <UploadZone @installed="onInstalled" />
    </div>

    <div v-if="loadError" class="form-error" role="alert">{{ loadError }}</div>
    <p v-else-if="loading" class="hint">加载中…</p>

    <table v-else class="tbl">
      <thead>
        <tr>
          <th>Skill</th>
          <th>描述</th>
          <th>挂载</th>
          <th></th>
        </tr>
      </thead>
      <tbody>
        <tr v-if="skills.length === 0">
          <td colspan="4" class="empty">尚未安装任何 Skill</td>
        </tr>
        <template v-else>
          <tr v-for="s in skills" :key="s.name" :data-skill="s.name">
            <td class="mono">{{ s.name }}</td>
            <td class="desc">{{ s.description }}</td>
            <td>
              <span class="badge bg-blue"><span class="dot"></span>按需注入</span>
            </td>
            <td>
              <button class="btn btn-danger btn-sm" type="button" @click="remove(s)">
                移除 <span class="api-tag">DELETE /skills/{name}</span>
              </button>
            </td>
          </tr>
        </template>
      </tbody>
    </table>

    <div class="pagefoot">
      <b>本页接口：</b>POST /skills <b>改 multipart</b>（ZIP 上传 · 服务端解压校验 SKILL.md
      frontmatter）· GET/DELETE /skills（已有）· 角色强制挂载由 .vh/agents.yaml 的
      forced_skills 配置（服务端概念，/skills 契约不透出）
    </div>
  </section>
</template>

<style scoped>
.page-title {
  font-size: 18px;
  font-weight: 600;
  margin-bottom: 4px;
}
.hint {
  font-size: 12px;
  color: var(--text-2);
  margin-bottom: 16px;
}
.form-ok {
  background: var(--green-50);
  color: var(--green-600);
  border: 1px solid var(--green-100);
  border-radius: var(--r-md);
  font-size: 12px;
  padding: 8px 12px;
  margin-bottom: var(--sp-3);
}
.form-error {
  background: var(--red-50);
  color: var(--red-600);
  border: 1px solid var(--red-100);
  border-radius: var(--r-md);
  font-size: 12px;
  padding: 8px 12px;
  margin-bottom: var(--sp-3);
}
.desc {
  font-size: 12px;
  color: var(--text-2);
}
.empty {
  text-align: center;
  color: var(--text-3);
  padding: 24px 12px;
}
</style>
