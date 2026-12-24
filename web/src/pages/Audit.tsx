import { renderName } from '../components/NameText'
import { useEffect, useState } from 'react'
import { Input, Space, Table, Tag } from 'antd'
import { api, fmt } from '../api'
import SearchHelp from '../components/SearchHelp'

export default function AuditPage() {
  const [data, setData] = useState<any>({ items: [], total: 0 })
  const [page, setPage] = useState(1)
  const [f, setF] = useState<any>({})
  useEffect(() => { api(`/api/audit?page=${page}&` + new URLSearchParams(f)).then(setData) }, [page, f])
  return (
    <>
      <div className="page-title"><h2>감사 로그</h2></div>
      <Space style={{ marginBottom: 12 }} align="center">
        <Input.Search placeholder="행위 (예: shell, auth, settings)" allowClear onSearch={(v) => { setPage(1); setF({ ...f, action: v }) }} />
        <Input.Search placeholder="사용자" allowClear onSearch={(v) => { setPage(1); setF({ ...f, username: v }) }} />
        <Input.Search placeholder="대상 검색" allowClear onSearch={(v) => { setPage(1); setF({ ...f, q: v }) }} style={{ width: 260 }} />
        <SearchHelp fields="대상 (서버 이름, 계정명 등)" />
      </Space>
      <Table<any> tableLayout="fixed" scroll={{ x: 1080 }} size="small" rowKey="id" dataSource={data.items} pagination={{ current: page, total: data.total, pageSize: 50, onChange: setPage }} columns={[
        { title: '시각', dataIndex: 'ts', width: 170, render: fmt }, { title: '사용자', dataIndex: 'username', align: 'left', render: renderName, width: 110 },
        { title: '행위', dataIndex: 'action', width: 170, render: (v, r) => <Tag color={r.success ? 'blue' : 'red'}>{v}</Tag> },
        { title: '대상', dataIndex: 'target', align: 'left', render: renderName }, { title: 'IP', dataIndex: 'ip', width: 120 },
        { title: '상세', dataIndex: 'detail', render: (v) => <code style={{ fontSize: 11 }}>{JSON.stringify(v)}</code> },
      ]} />
    </>
  )
}
