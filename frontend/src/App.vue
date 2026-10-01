<script setup lang="ts">
import { computed, onMounted } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import AppIcon from './components/AppIcon.vue'
import type { IconName } from './icons'
import { getToken, setToken } from './api/client'

const route = useRoute()
const router = useRouter()

/** meta.bare 的页面（登录）不渲染侧栏壳 */
const bare = computed(() => route.meta.bare === true)

interface NavItem {
  label: string
  to: string
  icon: IconName
  match: (path: string) => boolean
}
interface NavGroup {
  title: string
  items: NavItem[]
}

/** 4 组导航（照原型侧栏结构） */
const NAV: NavGroup[] = [
  {
    title: '工作流',
    items: [
      { label: '目标与授权', to: '/targets', icon: 'plug', match: (p) => p === '/targets' || p.startsWith('/targets/') },
      { label: '发起扫描', to: '/scans/new', icon: 'scan2', match: (p) => p === '/scans/new' },
      { label: '扫描', to: '/scans', icon: 'radar', match: (p) => p === '/scans' || /^\/scans\/[^/]+$/.test(p) },
    ],
  },
  {
    title: '人工介入',
    items: [{ label: '审批中心', to: '/approvals', icon: 'hand', match: (p) => p === '/approvals' }],
  },
  {
    title: '能力',
    items: [
      { label: '漏洞库', to: '/vulndb', icon: 'db', match: (p) => p === '/vulndb' },
      { label: 'Agent Runtime', to: '/runtime', icon: 'cpu', match: (p) => p === '/runtime' },
      { label: 'MCP Server', to: '/mcp', icon: 'server', match: (p) => p === '/mcp' },
      { label: 'Skill', to: '/skills', icon: 'pkg', match: (p) => p === '/skills' },
    ],
  },
  {
    title: '输出',
    // 报告挂在具体扫描下（/scans/:id/report），导航入口先进扫描列表取报告行
    items: [{ label: '报告', to: '/scans', icon: 'doc', match: (p) => p.endsWith('/report') }],
  },
]

const loggedIn = computed(() => getToken() !== null)

const THEME_KEY = 'vh-theme'

function applyTheme(dark: boolean) {
  document.body.classList.toggle('dark', dark)
  try {
    localStorage.setItem(THEME_KEY, dark ? 'dark' : 'light')
  } catch {
    /* ignore */
  }
}

function toggleTheme() {
  applyTheme(!document.body.classList.contains('dark'))
}

async function logout() {
  setToken(null)
  await router.push({ name: 'login' })
}

onMounted(() => {
  try {
    if (localStorage.getItem(THEME_KEY) === 'dark') document.body.classList.add('dark')
  } catch {
    /* ignore */
  }
})
</script>

<template>
  <router-view v-if="bare" />
  <div v-else class="shell">
    <aside class="sidebar">
      <div class="logo"><AppIcon name="shield" :size="18" /> VulnHound</div>
      <div class="sec">
        <template v-for="group in NAV" :key="group.title">
          <h5>{{ group.title }}</h5>
          <nav>
            <a
              v-for="item in group.items"
              :key="item.label"
              :class="{ on: item.match(route.path) }"
              @click="router.push(item.to)"
            >
              <AppIcon :name="item.icon" /> {{ item.label }}
            </a>
          </nav>
        </template>
      </div>
      <div class="foot">
        <div class="who">{{ loggedIn ? '已登录 · 本地会话' : '本地会话 · 未配置登录门槛' }}</div>
        <a @click="toggleTheme"><AppIcon name="moon" /> 切换主题</a>
        <a @click="logout"><AppIcon name="logout" /> 退出登录</a>
      </div>
    </aside>
    <main class="content">
      <router-view />
    </main>
  </div>
</template>
