// 표에서 여러 행을 골랐을 때 위에 나타나는 막대: "N대 선택됨 · 검색 결과 전체 선택 · 선택 해제" + 선택 항목 작업 버튼
import type { ReactNode } from 'react'
import { Space, Typography } from 'antd'

export default function SelectionBar({ count, total, unit = '대', onSelectAll, onClear, children }: {
  count: number; total: number; unit?: string; onSelectAll?: () => void; onClear: () => void; children?: ReactNode
}) {
  if (!count) return null
  return (
    <div style={{ display: 'flex', alignItems: 'center', gap: 12, flexWrap: 'wrap', padding: '8px 12px', marginBottom: 12,
      borderRadius: 8, background: 'var(--scv-sel)', border: '1px solid color-mix(in srgb, var(--scv-accent) 25%, transparent)' }}>
      <Typography.Text strong>{count.toLocaleString()}{unit} 선택됨</Typography.Text>
      {onSelectAll && total > count && <a onClick={onSelectAll}>검색 결과 전체 {total.toLocaleString()}{unit} 선택</a>}
      <a onClick={onClear}>선택 해제</a>
      <Space wrap style={{ marginLeft: 'auto' }}>{children}</Space>
    </div>
  )
}
