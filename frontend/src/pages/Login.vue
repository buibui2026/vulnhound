<script setup lang="ts">
import { ref } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import AppIcon from '../components/AppIcon.vue'
import { api, setToken } from '../api/client'

const route = useRoute()
const router = useRouter()

const username = ref('')
const password = ref('')
const error = ref('')
const busy = ref(false)

async function submit() {
  if (busy.value) return
  busy.value = true
  error.value = ''
  try {
    const res = await api.post<{ token: string }>('/auth/login', {
      username: username.value,
      password: password.value,
    })
    setToken(res.token)
    const redirect = typeof route.query.redirect === 'string' ? route.query.redirect : '/targets'
    await router.push(redirect)
  } catch (e) {
    error.value = e instanceof Error ? e.message : '登录失败'
  } finally {
    busy.value = false
  }
}
</script>

<template>
  <div class="login-wrap" data-page="login">
    <form class="login-card" @submit.prevent="submit">
      <div class="logo"><AppIcon name="shield" :size="22" /> VulnHound</div>
      <div class="sub">Web 外部站点漏洞扫描系统</div>

      <div v-if="error" class="login-error" role="alert">{{ error }}</div>

      <div class="field">
        <label for="vh-login-user">用户名</label>
        <input id="vh-login-user" v-model="username" type="text" placeholder="admin" autocomplete="username" />
      </div>
      <div class="field">
        <label for="vh-login-pass">密码</label>
        <input id="vh-login-pass" v-model="password" type="password" placeholder="••••••••" autocomplete="current-password" />
      </div>

      <button class="btn btn-primary btn-block" type="submit" :disabled="busy">
        {{ busy ? '登录中…' : '登 录' }}
      </button>

      <div class="login-note">
        仅当配置 <span class="mono">VH_PANEL_USER / VH_PANEL_PASS</span> 时启用登录门槛；未配置时本地直接进入（保持本地工具零摩擦）。<br />
        <span class="api-tag new">POST /auth/login 新增</span>
      </div>
    </form>
  </div>
</template>
