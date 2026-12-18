// 제품 이름: 매니저가 index.html 에 넣어 준 값 (deploy/.env 의 SCV_BRAND_SHORT / SCV_BRAND_FULL), 없으면 기본값
const b = (window as any).__SCV_BRAND__ || {}
export const BRAND_SHORT: string = b.short || 'SCV'
export const BRAND_FULL: string = b.full || 'Security Check for Vulnerabilities'
export const BRAND_TITLE = `${BRAND_SHORT} · ${BRAND_FULL}`
