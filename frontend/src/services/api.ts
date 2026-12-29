const API = import.meta.env.VITE_API_URL || (import.meta.env.DEV ? 'http://localhost:8000/api/v1' : '')
let accessToken = sessionStorage.getItem('uaal_access_token') || ''
let refreshToken = sessionStorage.getItem('uaal_refresh_token') || ''
export const setTokens = (access: string, refresh: string) => {
  accessToken = access; refreshToken = refresh
  sessionStorage.setItem('uaal_access_token', access); sessionStorage.setItem('uaal_refresh_token', refresh)
}
export const clearTokens = () => { accessToken=''; refreshToken=''; sessionStorage.removeItem('uaal_access_token'); sessionStorage.removeItem('uaal_refresh_token') }
export const getToken = () => accessToken
async function send(path: string, options: RequestInit, token: string) {
  if (!API) throw new Error('Backend API is not configured. Set VITE_API_URL in the deployment environment.')
  const headers = new Headers(options.headers || {})
  if (!(options.body instanceof FormData)) headers.set('Content-Type', 'application/json')
  if (token) headers.set('Authorization', `Bearer ${token}`)
  return fetch(`${API}${path}`, { ...options, headers })
}
export async function api<T=any>(path: string, options: RequestInit = {}): Promise<T> {
  let response = await send(path, options, accessToken)
  if (response.status === 401 && refreshToken && !path.startsWith('/auth/')) {
    const rotated = await send('/auth/refresh', {method:'POST',body:JSON.stringify({refresh_token:refreshToken})}, '')
    if (rotated.ok) { const tokens=await rotated.json(); setTokens(tokens.access_token,tokens.refresh_token); response=await send(path,options,accessToken) }
    else clearTokens()
  }
  const body = response.status === 204 ? null : await response.json().catch(() => ({}))
  if (!response.ok) throw new Error(typeof body?.detail === 'string' ? body.detail : JSON.stringify(body?.detail || body))
  return body as T
}
