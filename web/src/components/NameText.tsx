import { useRef, useState } from 'react'
import { Tooltip } from 'antd'

// Measure on interaction, not on every render of a large server list.
export default function NameText({ value, onClick }: { value: string; onClick?: () => void }) {
  const ref = useRef<HTMLSpanElement>(null)
  const [open, setOpen] = useState(false)
  const text = <span className="name-text" ref={ref}>{value}</span>
  return (
    <Tooltip title={value} trigger={['hover', 'focus']} open={open}
      onOpenChange={visible => {
        const el = ref.current
        setOpen(visible && !!el && el.scrollWidth > el.clientWidth)
      }}>
      {onClick
        ? <button type="button" className="server-link" onClick={onClick}>{text}</button>
        : <span className="name-focus" tabIndex={0}>{text}</span>}
    </Tooltip>
  )
}

export const renderName = (value: string) => <NameText value={value} />
