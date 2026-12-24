// API 클라이언트: 토큰은 sessionStorage (브라우저 탭 종료 시 폐기)
export type User = {
  id: number; username: string; display_name: string; role: 'master' | 'admin' | 'viewer'
  can_shell: boolean; group_scope: number[]; is_active: boolean; totp_enabled: boolean
  must_change_password: boolean; locked: boolean; last_login?: string; created_at?: string
  totp_required?: boolean; need_totp_setup?: boolean; theme?: string
}

export class ApiError extends Error {
  status: number
  data: any
  method: string
  constructor(status: number, message: string, data?: any, method = 'GET') { super(message); this.status = status; this.data = data; this.method = method }
}

let onUnauthorized: () => void = () => {}
export const setUnauthorizedHandler = (f: () => void) => { onUnauthorized = f }
export const getToken = () => sessionStorage.getItem('hs_token') || ''
export const setToken = (t: string) => t ? sessionStorage.setItem('hs_token', t) : sessionStorage.removeItem('hs_token')

export async function api<T = any>(path: string, opts: { method?: string; body?: any; form?: FormData; raw?: boolean } = {}): Promise<T> {
  const headers: Record<string, string> = {}
  const t = getToken()
  if (t) headers['Authorization'] = 'Bearer ' + t
  let body: any
  if (opts.form) body = opts.form
  else if (opts.body !== undefined) { headers['Content-Type'] = 'application/json'; body = JSON.stringify(opts.body) }
  const method = opts.method || (body ? 'POST' : 'GET')
  const r = await fetch(path, { method, headers, body })
  if (opts.raw && r.ok) return r as any
  const ct = r.headers.get('content-type') || ''
  const data = ct.includes('json') ? await r.json() : await r.text()
  if (!r.ok) {
    if (r.status === 401 && path !== '/api/auth/login') onUnauthorized()
    const d = (data && data.detail) ?? data
    const msg = !ct.includes('json') ? `요청을 처리하지 못했습니다 (HTTP ${r.status})` : typeof d === 'string' ? d : (d?.message || (Array.isArray(d) ? d.map((x: any) => x.msg).join(', ') : '요청 실패'))
    throw new ApiError(r.status, msg, d, method)
  }
  return data as T
}

export async function download(path: string, fallbackName: string) {
  const r: Response = await api(path, { raw: true })
  const cd = r.headers.get('content-disposition') || ''
  let name = fallbackName
  const m = /filename\*=UTF-8''([^;]+)/.exec(cd) || /filename="([^"]+)"/.exec(cd)
  if (m) name = decodeURIComponent(m[1])
  const blob = await r.blob()
  const a = document.createElement('a')
  a.href = URL.createObjectURL(blob)
  a.download = name
  a.click()
  setTimeout(() => URL.revokeObjectURL(a.href), 5000)
}

export const STATUS: Record<string, { label: string; color: string }> = {
  PASS: { label: '양호', color: 'green' },
  MANUAL: { label: '수동점검', color: 'gold' },
  FAIL: { label: '취약', color: 'red' },
  NA: { label: 'N/A', color: 'default' },
  ERROR: { label: '오류', color: 'purple' },
}
// 판정 표시·정렬 순서: 양호 → 수동점검 → 취약 → N/A → 오류
export const STATUS_ORDER = Object.keys(STATUS)
export const statusRank = (s: string) => { const i = STATUS_ORDER.indexOf(s); return i < 0 ? 99 : i }
export const ROLE_LABEL: Record<string, string> = { master: 'Master', admin: '관리자', viewer: '조회자' }
// 날짜 표시: 2026-12-10 21:23:35 (현지 시간, 한 줄)
export const fmt = (s?: string | null) => {
  if (!s) return '-'
  const d = new Date(s.endsWith('Z') || s.includes('+') ? s : s + 'Z')
  if (isNaN(d.getTime())) return s
  const p = (n: number) => String(n).padStart(2, '0')
  return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())} ${p(d.getHours())}:${p(d.getMinutes())}:${p(d.getSeconds())}`
}

/** 엑셀 리포트: 매니저에서 백그라운드로 만들고(수백 대면 수십 초) 다 되면 내려받는다. onTick 으로 경과 초 알림 */
export async function downloadReport(qs: string, onTick?: (sec: number) => void) {
  const { id } = await api<{ id: string }>('/api/reports/excel/jobs?' + qs, { method: 'POST' })
  for (;;) {
    await new Promise((r) => setTimeout(r, 1500))
    const s = await api<any>(`/api/reports/excel/jobs/${id}`)
    onTick?.(s.elapsed)
    if (s.status === 'done') return download(`/api/reports/excel/jobs/${id}/file`, 'report.xlsx')
    if (s.status === 'failed') throw new ApiError(500, s.error || '리포트 생성 실패')
  }
}
