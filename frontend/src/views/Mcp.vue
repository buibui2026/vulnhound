<script setup lang="ts">
/**
 * MCP Server 管理页：注册表单（信任确认硬门槛）+ 已挂列表（工具/权限/状态/移除）。
 * 接口：GET/POST/DELETE /mcps（M4 已有 · POST body {name, command[], trusted}）。
 */
import { computed, onMounted, ref } from 'vue'
import { api } from '../api/client'

/** GET /mcps 条目（契约 McpView） */
interface McpEntry {
  name: string
  command: string[]
  status: string // available / failed / unavailable
  tool_names: string[]
  trusted: boolean
}

const mcps = ref<McpEntry[]>([])
const loading = ref(true)
const loadError = ref('')
const name = ref('')
const command = ref('')
const trusted = ref(false)
const busy = ref(false)
const formError = ref('')
const notice = ref('')

const canSubmit = computed(
  () => name.value.trim() !== '' && command.value.trim() !== '' && trusted.value && !busy.value,
)

/** 状态徽章（文字+点双编码，照原型） */
function statusBadge(status: string): { cls: string; label: string } {
  if (status === 'available') return { cls: 'bg-green', label: '已连接' }
  if (status === 'failed') return { cls: 'bg-red', label: '失败' }
  return { cls: 'bg-gray', label: '不可用' }
}

async function load() {
  loadError.value = ''
  try {
    mcps.value = await api.get<McpEntry[]>('/mcps')
  } catch (e) {
    loadError.value = e instanceof Error ? e.message : '加载失败'
  } finally {
    loading.value = false
  }
}

async function submit() {
  if (!canSubmit.value) return
  busy.value = true
  formError.value = ''
  notice.value = ''
  try {
    const res = await api.post<{ tools: string[] }>('/mcps', {
      name: name.value.trim(),
      command: command.value.trim().split(/\s+/),
      trusted: true,
    })
    const tools = res.tools.length > 0 ? res.tools.join('、') : '（握手未发现工具）'
    notice.value = `已挂载 ${name.value.trim()} · 工具：${tools}`
    name.value = ''
    command.value = ''
    trusted.value = false
    await load()
  } catch (e) {
    formError.value = e instanceof Error ? e.message : '注册失败'
  } finally {
    busy.value = false
  }
}

async function remove(m: McpEntry) {
  loadError.value = ''
  notice.value = ''
  try {
    await api.del(`/mcps/${encodeURIComponent(m.name)}`)
    await load()
  } catch (e) {
    loadError.value = e instanceof Error ? e.message : '移除失败'
  }
}

onMounted(load)
</script>

<template>
  <section data-page="mcp">
    <h2 class="page-title">MCP Server</h2>
    <p class="hint">外部工具源（stdio）· 挂载需信任确认 · 拔掉后扫描照常</p>

    <div class="card">
      <h3>注册新 Server</h3>
      <div v-if="formError" class="form-error" role="alert">{{ formError }}</div>
      <div v-if="notice" class="form-ok" role="status">{{ notice }}</div>
      <div class="field">
        <label for="vh-mcp-name">名称</label>
        <input
          id="vh-mcp-name"
          v-model="name"
          type="text"
          class="mono"
          placeholder="nmap-mcp"
        />
      </div>
      <div class="field">
        <label for="vh-mcp-cmd">命令</label>
        <input
          id="vh-mcp-cmd"
          v-model="command"
          type="text"
          class="mono"
          placeholder="npx -y nmap-mcp-server"
        />
      </div>
      <label class="check" for="vh-mcp-trust">
        <input id="vh-mcp-trust" v-model="trusted" type="checkbox" />
        <span>我信任此 server 的出站行为</span>
        <span class="desc">MCP server 是黑盒进程，其出站无法逐包过门卫</span>
      </label>
      <div class="actions">
        <button class="btn btn-primary" type="button" :disabled="!canSubmit" @click="submit">
          {{ busy ? '握手中…' : '注册并握手' }}
          <span class="api-tag">POST /mcps</span>
        </button>
      </div>
    </div>

    <div v-if="loadError" class="form-error" role="alert">{{ loadError }}</div>
    <p v-else-if="loading" class="hint">加载中…</p>

    <table v-else class="tbl">
      <thead>
        <tr>
          <th>名称</th>
          <th>命令</th>
          <th>工具</th>
          <th>权限</th>
          <th>状态</th>
          <th></th>
        </tr>
      </thead>
      <tbody>
        <tr v-if="mcps.length === 0">
          <td colspan="6" class="empty">尚未挂载任何 MCP server</td>
        </tr>
        <template v-else>
          <tr v-for="m in mcps" :key="m.name" :data-mcp="m.name">
          <td class="mono">{{ m.name }}</td>
          <td class="mono cmd">{{ m.command.join(' ') }}</td>
          <td class="mono tools">{{ m.tool_names.length > 0 ? m.tool_names.join('、') : '—' }}</td>
          <td>
            <span class="badge" :class="m.trusted ? 'bg-green' : 'bg-amber'">
              <span class="dot"></span>{{ m.trusted ? '已信任' : '未信任' }}
            </span>
          </td>
          <td>
            <span class="badge" :class="statusBadge(m.status).cls">
              <span class="dot"></span>{{ statusBadge(m.status).label }}
            </span>
          </td>
          <td>
            <button class="btn btn-danger btn-sm" type="button" @click="remove(m)">
              移除 <span class="api-tag">DELETE /mcps/{name}</span>
            </button>
          </td>
          </tr>
        </template>
      </tbody>
    </table>

    <div class="pagefoot">
      <b>本页接口：</b>GET/POST/DELETE /mcps（均已有 · CRUD + 信任确认 + 注册持久化）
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
.form-error {
  background: var(--red-50);
  color: var(--red-600);
  border: 1px solid var(--red-100);
  border-radius: var(--r-md);
  font-size: 12px;
  padding: 8px 12px;
  margin-bottom: var(--sp-3);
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
.actions {
  margin-top: 12px;
}
.cmd {
  font-size: 12px;
  color: var(--text-2);
}
.tools {
  font-size: 12px;
}
.empty {
  text-align: center;
  color: var(--text-3);
  padding: 24px 12px;
}
</style>
