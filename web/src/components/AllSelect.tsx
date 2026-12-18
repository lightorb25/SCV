import { Select } from 'antd'

const ALL = '__all__'

// 여러 개 고르는 선택 상자 + 맨 위에 "전체" 항목.
// 값은 그대로 배열이고 빈 배열이 "전체" (서버 API 와 동일). 화면에서는 "전체"가 선택된 것으로 보임.
// "전체"를 고르면 개별 선택이 지워지고, 개별 항목을 고르면 "전체"가 빠짐.
export default function AllSelect({ value, onChange, options, allLabel = '전체', ...rest }: {
  value?: any[]; onChange?: (v: any[]) => void; options: { value: any; label: string }[]; allLabel?: string
} & Record<string, any>) {
  const v = value && value.length ? value : [ALL]
  return (
    <Select mode="multiple" showSearch optionFilterProp="label" maxTagCount="responsive" {...rest}
      value={v} options={[{ value: ALL, label: allLabel }, ...options]}
      onChange={(next: any[]) => {
        const pickedAll = next.includes(ALL) && !v.includes(ALL)
        onChange?.(pickedAll ? [] : next.filter((x) => x !== ALL))
      }} />
  )
}
