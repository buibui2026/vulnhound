import { flushPromises, mount } from '@vue/test-utils'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import Login from '../src/pages/Login.vue'
import { createAppRouter } from '../src/router'
import { getToken, setToken } from '../src/api/client'

function mountLogin(path = '/login') {
  const router = createAppRouter()
  router.push(path)
  return { promise: router.isReady(), router, init: () => mount(Login, { global: { plugins: [router] } }) }
}

async function mountLoginAt(path = '/login') {
  const { promise, router, init } = mountLogin(path)
  await promise
  const wrapper = init()
  return { wrapper, router }
}

function jsonResponse(data: unknown, status = 200) {
  return new Response(JSON.stringify(data), { status, headers: { 'Content-Type': 'application/json' } })
}

beforeEach(() => {
  setToken(null)
  localStorage.clear()
})

afterEach(() => {
  vi.unstubAllGlobals()
})

describe('Login 组件冒烟', () => {
  it('渲染居中卡片：logo + 用户名/密码输入 + 登录按钮 + 底部说明', async () => {
    const { wrapper } = await mountLoginAt()
    expect(wrapper.find('.login-card').exists()).toBe(true)
    expect(wrapper.find('.login-card .logo').text()).toContain('VulnHound')
    expect(wrapper.find('input[type="text"]').exists()).toBe(true)
    expect(wrapper.find('input[type="password"]').exists()).toBe(true)
    const btn = wrapper.find('button.btn-primary')
    expect(btn.exists()).toBe(true)
    expect(btn.text()).toContain('登 录')
    const note = wrapper.find('.login-note').text()
    expect(note).toContain('VH_PANEL_USER')
    expect(note).toContain('VH_PANEL_PASS')
  })

  it('提交调用 POST /auth/login，成功后存 token 并跳转 redirect', async () => {
    const fetchMock = vi.fn().mockResolvedValue(jsonResponse({ token: 't-123' }))
    vi.stubGlobal('fetch', fetchMock)

    const { wrapper, router } = await mountLoginAt('/login?redirect=/scans')
    await wrapper.find('input[type="text"]').setValue('admin')
    await wrapper.find('input[type="password"]').setValue('s3cret')
    await wrapper.find('form').trigger('submit')
    await flushPromises()

    expect(fetchMock).toHaveBeenCalledTimes(1)
    const [url, init] = fetchMock.mock.calls[0] as [string, RequestInit]
    expect(url).toBe('/auth/login')
    expect(init.method).toBe('POST')
    expect(JSON.parse(init.body as string)).toEqual({ username: 'admin', password: 's3cret' })
    expect(getToken()).toBe('t-123')
    expect(localStorage.getItem('vh_token')).toBe('t-123')
    // 懒加载路由组件 resolve 后导航才 confirm，轮询等待
    await vi.waitFor(() => expect(router.currentRoute.value.path).toBe('/scans'))
  })

  it('登录失败展示错误信息且不跳转', async () => {
    const fetchMock = vi.fn().mockResolvedValue(jsonResponse({ detail: '用户名或密码错误' }, 401))
    vi.stubGlobal('fetch', fetchMock)

    const { wrapper, router } = await mountLoginAt('/login')
    await wrapper.find('input[type="text"]').setValue('admin')
    await wrapper.find('input[type="password"]').setValue('wrong')
    await wrapper.find('form').trigger('submit')
    await flushPromises()

    expect(wrapper.find('.login-error').text()).toBe('用户名或密码错误')
    expect(getToken()).toBeNull()
    expect(router.currentRoute.value.path).toBe('/login')
  })
})
