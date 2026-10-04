import { createRouter, createWebHistory, type RouteRecordRaw } from 'vue-router'

/**
 * 13 条路由（照 spec §3 页面清单），全部懒加载。
 * meta.bare = true 的页面（登录）不渲染侧栏壳。
 */
export const routes: RouteRecordRaw[] = [
  { path: '/', redirect: '/targets' },

  // 人工介入前置：登录
  { path: '/login', name: 'login', component: () => import('./pages/Login.vue'), meta: { bare: true, title: '登录' } },

  // 工作流（目标/授权/发起/审批 = M6-E 实现，统一落在 views/）
  { path: '/targets', name: 'targets', component: () => import('./views/Targets.vue'), meta: { title: '目标与授权' } },
  { path: '/targets/authorize', name: 'authorize', component: () => import('./views/Authorize.vue'), meta: { title: '授权配置' } },
  { path: '/scans/new', redirect: '/targets' },
  { path: '/scans', name: 'scans', component: () => import('./pages/Scans.vue'), meta: { title: '扫描' } },
  { path: '/scans/:id', name: 'scan-detail', component: () => import('./pages/ScanDetail.vue'), meta: { title: '扫描详情' } },

  // 输出
  { path: '/scans/:id/report', name: 'scan-report', component: () => import('./views/Report.vue'), meta: { title: '报告' } },

  // 人工介入
  { path: '/approvals', name: 'approvals', component: () => import('./views/Approvals.vue'), meta: { title: '审批中心' } },

  // 能力（全部落在 views/）
  { path: '/vulndb', name: 'vulndb', component: () => import('./views/VulnDb.vue'), meta: { title: '漏洞库' } },
  { path: '/runtime', name: 'runtime', component: () => import('./views/Runtime.vue'), meta: { title: 'Agent Runtime' } },
  { path: '/mcp', name: 'mcp', component: () => import('./views/Mcp.vue'), meta: { title: 'MCP Server' } },
  { path: '/skills', name: 'skills', component: () => import('./views/Skills.vue'), meta: { title: 'Skill' } },

  // Agent 执行流详情（从扫描时间线下钻）
  { path: '/scans/:id/agent-flow', name: 'agent-flow', component: () => import('./pages/AgentFlow.vue'), meta: { title: 'Agent 执行流' } },

  // 报告中心（侧栏入口）+ 报告直达：最新完成扫描
  { path: '/reports', name: 'reports', component: () => import('./views/ReportCenter.vue'), meta: { title: '报告' } },
  { path: '/report/latest', name: 'report-latest', component: () => import('./views/ReportLatest.vue') },

  // 兜底：未知名径回扫描列表
  { path: '/:pathMatch(.*)*', name: 'not-found', redirect: '/scans' },
]

export function createAppRouter() {
  const router = createRouter({
    history: createWebHistory(),
    routes,
  })
  router.afterEach((to) => {
    const title = typeof to.meta.title === 'string' ? to.meta.title : ''
    document.title = title ? `${title} · VulnHound` : 'VulnHound 面板'
  })
  return router
}
