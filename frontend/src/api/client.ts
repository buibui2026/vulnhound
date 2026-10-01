/**
 * 统一 API client：同源 fetch 封装。
 * - baseURL 为空（同源）：dev 期由 vite proxy 转发到 FastAPI :8000，prod 由 FastAPI StaticFiles 同源挂载。
 * - JSON 请求/响应自动序列化；非 2xx 抛 ApiError（优先取 FastAPI 的 detail 字段）。
 * - setApiErrorHandler 预留全局 toast 挂接点（App 层装配）。
 */

export class ApiError extends Error {
  constructor(
    readonly status: number,
    message: string,
    readonly body?: unknown,
  ) {
    super(message)
    this.name = 'ApiError'
  }
}

const TOKEN_KEY = 'vh_token'

let token: string | null = null
try {
  token = localStorage.getItem(TOKEN_KEY)
} catch {
  /* 无 localStorage 的环境（SSR）忽略 */
}

export function setToken(t: string | null): void {
  token = t
  try {
    if (t === null) localStorage.removeItem(TOKEN_KEY)
    else localStorage.setItem(TOKEN_KEY, t)
  } catch {
    /* ignore */
  }
}

export function getToken(): string | null {
  return token
}

/** 错误 toast 预留：App 层挂接后，所有失败请求统一弹出 */
export type ApiErrorHandler = (error: ApiError) => void
let errorHandler: ApiErrorHandler | null = null
export function setApiErrorHandler(handler: ApiErrorHandler | null): void {
  errorHandler = handler
}

export interface RequestOptions {
  body?: unknown
  query?: Record<string, string | number | boolean | undefined>
  signal?: AbortSignal
}

function buildUrl(path: string, query?: RequestOptions['query']): string {
  const url = new URL(path, location.origin)
  if (query) {
    for (const [k, v] of Object.entries(query)) {
      if (v !== undefined) url.searchParams.set(k, String(v))
    }
  }
  return url.pathname + url.search
}

export async function request<T>(method: string, path: string, opts: RequestOptions = {}): Promise<T> {
  const headers: Record<string, string> = {}
  if (opts.body !== undefined) headers['Content-Type'] = 'application/json'
  if (token) headers['Authorization'] = `Bearer ${token}`

  let res: Response
  try {
    res = await fetch(buildUrl(path, opts.query), {
      method,
      headers,
      body: opts.body === undefined ? undefined : JSON.stringify(opts.body),
      signal: opts.signal,
    })
  } catch {
    throw new ApiError(0, `网络请求失败：${method} ${path}`)
  }

  if (res.status === 204) return undefined as T

  const contentType = res.headers.get('content-type') ?? ''
  const data: unknown = contentType.includes('application/json')
    ? await res.json().catch(() => undefined)
    : await res.text()

  if (!res.ok) {
    const detail =
      data !== null && typeof data === 'object' && 'detail' in data && typeof (data as { detail: unknown }).detail === 'string'
        ? (data as { detail: string }).detail
        : `请求失败（HTTP ${res.status}）`
    const err = new ApiError(res.status, detail, data)
    errorHandler?.(err)
    throw err
  }
  return data as T
}

export const api = {
  get: <T>(path: string, opts: Pick<RequestOptions, 'query' | 'signal'> = {}) => request<T>('GET', path, opts),
  post: <T>(path: string, body?: unknown) => request<T>('POST', path, { body }),
  put: <T>(path: string, body?: unknown) => request<T>('PUT', path, { body }),
  del: <T>(path: string) => request<T>('DELETE', path),
}
