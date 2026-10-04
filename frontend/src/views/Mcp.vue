<script setup lang="ts">
/**
 * 工具管理页：全部工具（内置+MCP）统一展示 + 启停控制 + MCP server 注册。
 */
import { onMounted, ref } from 'vue'
import { api } from '../api/client'

interface ToolView {
  name: string; description: string; permission: string
  source: string; enabled: boolean
}
interface McpEntry {
  name: string; command: string | string[]; tool_names: string[]
  status: 'available' | 'failed' | 'unavailable'; trusted: boolean
}

const tools = ref<ToolView[]>([])
const mcps = ref<McpEntry[]>([])
const loading = ref(true)
const newMcp = ref({ name: '', command: '' })
const trusted = ref(false)

const PERM_CLS: Record<string, string> = {
  safe: 'bg-green', network: 'bg-blue', destructive: 'bg-red',
}

async function load(): Promise<void> {
  loading.value = true
  try {
    const [t, m] = await Promise.all([
      api.get<ToolView[]>('/tools'),
      api.get<McpEntry[]>('/mcps'),
    ])
    tools.value = Array.isArray(t) ? t : []
    mcps.value = Array.isArray(m) ? m : []
  } finally { loading.value = false }
}

async function toggle(tool: ToolView): Promise<void> {
  try {
    await api.put(`/tools/${tool.name}/toggle`, { enabled: !tool.enabled })
    await load()
  } catch (e) { alert(`切换失败：${e}`) }
}

async function registerMcp(): Promise<void> {
  if (!newMcp.value.name || !newMcp.value.command || !trusted.value) return
  try {
    await api.post('/mcps', {
      name: newMcp.value.name,
      command: newMcp.value.command.split(' '),
    })
    newMcp.value = { name: '', command: '' }
    trusted.value = false
    await load()
  } catch (e) { alert(`注册失败：${e}`) }
}

async function removeMcp(name: string): Promise<void> {
  try {
    await api.del(`/mcps/${name}`)
    await load()
  } catch (e) { alert(`移除失败：${e}`) }
}

onMounted(load)
</script>

<template>
  <section data-page="mcp">
    <h2 class="page-title">工具管理</h2>
    <p class="page-sub">全部工具统一展示与启停控制——Agent 只能使用已启用的工具</p>

    <!-- 工具清单 -->
    <div class="card">
      <h3>工具（{{ tools.length }}）</h3>
      <div v-if="loading" class="hint">加载中…</div>
      <table v-else-if="tools.length" class="tbl">
        <thead>
          <tr><th style="width:50px">启用</th><th>工具名</th><th>说明</th><th>权限</th><th>来源</th></tr>
        </thead>
        <tbody>
          <tr v-for="t in tools" :key="t.name" :data-tool="t.name">
            <td>
              <input
                type="checkbox"
                :checked="t.enabled"
                @change="toggle(t)"
                :data-toggle="t.name"
              />
            </td>
            <td class="mono">{{ t.name }}</td>
            <td style="font-size:12px;color:var(--text-2)">{{ t.description }}</td>
            <td>
              <span class="badge" :class="PERM_CLS[t.permission] || 'bg-gray'">
                <span class="dot"></span>{{ t.permission }}
              </span>
            </td>
            <td>
              <span class="badge" :class="t.source === 'mcp' ? 'bg-blue' : 'bg-gray'">
                {{ t.source === 'mcp' ? 'MCP' : '内置' }}
              </span>
            </td>
          </tr>
        </tbody>
      </table>
      <div v-else class="hint">无已注册工具。</div>
      <div class="pagefoot" style="border:0;padding-top:8px">
        <b>本页接口：</b>GET /tools <b>新增</b> · PUT /tools/{name}/toggle <b>新增</b> · GET/POST/DELETE /mcps
      </div>
    </div>

    <!-- MCP Server 注册 -->
    <div class="card">
      <h3>注册 MCP Server</h3>
      <div class="field">
        <label>名称</label>
        <input v-model.trim="newMcp.name" type="text" class="mono" placeholder="nmap-mcp">
      </div>
      <div class="field">
        <label>命令</label>
        <input v-model.trim="newMcp.command" type="text" class="mono" placeholder="npx -y nmap-mcp-server">
      </div>
      <div class="check">
        <input v-model="trusted" type="checkbox">
        <span>我信任此 server 的出站行为</span>
        <span style="font-size:11px;color:var(--text-3)">MCP server 是黑盒进程，其出站无法逐包过门卫</span>
      </div>
      <div style="margin-top:12px">
        <button class="btn btn-primary" :disabled="!newMcp.name || !newMcp.command || !trusted" @click="registerMcp">
          注册并握手
        </button>
      </div>
    </div>

    <!-- 已挂载 MCP -->
    <div class="card" v-if="mcps.length">
      <h3>已挂载 MCP Server（{{ mcps.length }}）</h3>
      <table class="tbl">
        <thead>
          <tr><th>名称</th><th>命令</th><th>工具</th><th>状态</th><th></th></tr>
        </thead>
        <tbody>
          <tr v-for="m in mcps" :key="m.name">
            <td class="mono">{{ m.name }}</td>
            <td class="mono" style="font-size:12px;color:var(--text-2)">{{ Array.isArray(m.command) ? m.command.join(' ') : m.command }}</td>
            <td class="mono" style="font-size:12px">{{ m.tool_names?.join(', ') }}</td>
            <td>
              <span class="badge" :class="m.status === 'available' ? 'bg-green' : 'bg-red'">
                <span class="dot"></span>{{ m.status === 'available' ? '已连接' : m.status === 'failed' ? '失败' : '不可用' }}
              </span>
            </td>
            <td>
              <button class="btn btn-danger btn-sm" @click="removeMcp(m.name)">移除</button>
            </td>
          </tr>
        </tbody>
      </table>
    </div>
  </section>
</template>

<style scoped>
.check { display: flex; align-items: center; gap: 8px; font-size: 13px; margin: 8px 0; flex-wrap: wrap; }
</style>
