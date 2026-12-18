import { useEffect, useRef } from 'react'
import * as echarts from 'echarts'
import { useTheme } from '../theme'

export default function Chart({ option, height = 280 }: { option: any; height?: number }) {
  const ref = useRef<HTMLDivElement>(null)
  const inst = useRef<echarts.ECharts | null>(null)
  const optRef = useRef(option)
  optRef.current = option
  const { p, name } = useTheme()
  useEffect(() => {
    if (!ref.current) return
    inst.current = echarts.init(ref.current, p.dark ? 'dark' : undefined)
    if (optRef.current) inst.current.setOption({ backgroundColor: 'transparent', ...optRef.current }, true)
    const onResize = () => inst.current?.resize()
    const observer = new ResizeObserver(onResize)
    observer.observe(ref.current)
    return () => { observer.disconnect(); inst.current?.dispose() }
  }, [name])
  useEffect(() => { inst.current?.setOption({ backgroundColor: 'transparent', ...option }, true) }, [option])
  return <div ref={ref} style={{ height, width: '100%' }} />
}
