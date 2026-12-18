// SCV 로고: 모니터(컴퓨터) + 스패너. 라이트/다크 배경 모두에서 선명.
import { BRAND_SHORT } from '../brand'
export default function Logo({ size = 28, badge = true }: { size?: number; badge?: boolean }) {
  const gid = badge ? 'svcg' : 'svcg2'
  return (
    <svg width={size} height={size} viewBox="0 0 64 64" role="img" aria-label={BRAND_SHORT} style={{ display: 'block', flex: 'none' }}>
      <defs>
        <linearGradient id={gid} x1="0" y1="0" x2="0" y2="1">
          <stop offset="0" stopColor="#2e5597" />
          <stop offset="1" stopColor="#1f3864" />
        </linearGradient>
      </defs>
      {badge && <rect width="64" height="64" rx="14" fill={`url(#${gid})`} />}
      <rect x="13" y="14" width="38" height="26" rx="3.5" fill="none" stroke="#ffffff" strokeWidth="3" />
      <path d="M25 48h14M32 40v8" fill="none" stroke="#ffffff" strokeWidth="3" strokeLinecap="round" strokeLinejoin="round" />
      <g transform="translate(26.5,15.5) scale(0.92)">
        <path d="M22.7 19l-9.1-9.1c.9-2.3.4-5-1.5-6.9-2-2-5-2.4-7.4-1.3L9 6 6 9 1.6 4.7C.4 7.1.9 10.1 2.9 12.1c1.9 1.9 4.6 2.4 6.9 1.5l9.1 9.1c.4.4 1 .4 1.4 0l2.3-2.3c.5-.4.5-1.1.1-1.4z"
          fill="#7aa7ff" stroke="#1f3864" strokeWidth="1.1" />
      </g>
    </svg>
  )
}
