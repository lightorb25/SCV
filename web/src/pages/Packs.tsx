import NameText, { renderName } from '../components/NameText'
import { EditorModal } from '../components/Editor'
import { useEffect, useState } from 'react'
import { useNavigate } from 'react-router-dom'
import { App, Button, Card, Form, Input, Popconfirm, Select, Space, Table, Tabs, Tag, Upload } from 'antd'
import { UploadOutlined } from '@ant-design/icons'
import { api, fmt } from '../api'
import { isMaster, useAuth } from '../auth'

const SHELL: Record<string, string> = { sh: 'sh', cmd: 'CMD 배치', powershell: 'PowerShell', cli: '장비 CLI' }

export default function Packs() {
  return (
    <>
      <div className="page-title"><h2>점검 항목 관리</h2></div>
      <Tabs items={[{ key: 'p', label: '점검 팩', children: <PackList /> }, { key: 'f', label: '점검 프로필', children: <Profiles /> }]} />
    </>
  )
}

function PackList() {
  const { user } = useAuth()
  const { message } = App.useApp()
  const nav = useNavigate()
  const [rows, setRows] = useState<any[]>([])
  const load = () => api('/api/packs').then(setRows)
  useEffect(() => { load() }, [])
  const imp = async (f: File) => {
    const fd = new FormData(); fd.append('file', f)
    try { await api('/api/packs/import', { form: fd }); message.success('가져왔습니다'); load() } catch (e: any) { message.error(e.message) }
    return false
  }
  return (
    <Card size="small" extra={isMaster(user) && <Upload accept=".json" showUploadList={false} beforeUpload={imp}><Button icon={<UploadOutlined />}>팩 가져오기 (JSON)</Button></Upload>}
      title="점검 팩: 공통부(함수·수집) + 항목별 본문으로 구성된 OS별 점검 스크립트">
      <Table<any> tableLayout="fixed" scroll={{ x: 1080 }} size="small" rowKey="id" dataSource={rows} pagination={false}
        onRow={(r) => ({ onClick: () => nav(`/packs/${r.id}`), style: { cursor: 'pointer' } })}
        columns={[
          { title: '팩', dataIndex: 'name', align: 'left', render: (v, r) => <><b><NameText value={v} /></b><div style={{ color: 'var(--scv-muted)', fontSize: 12 }}><NameText value={r.description || '–'} /></div></> },
          { title: '대상', dataIndex: 'platform', width: 126, render: (v) => <Tag color={v === 'windows' ? 'blue' : v === 'network' ? 'purple' : 'green'}>{v === 'network' ? '네트워크 장비' : v}</Tag> },
          { title: '실행 셸', dataIndex: 'shell', width: 100, render: (v) => SHELL[v] },
          { title: 'OS 조건', dataIndex: 'os_match', width: 140, render: (v) => renderName(v || '플랫폼 전체') },
          { title: '항목', width: 90, render: (_, r) => `${r.enabled_count} / ${r.item_count}` },
          { title: '사용', dataIndex: 'enabled', width: 60, render: (v) => v ? <Tag color="green">사용</Tag> : <Tag>중지</Tag> },
          { title: '수정', width: 200, render: (_, r) => <>{renderName(`r${r.revision} ${r.updated_by}`)}{fmt(r.updated_at)}</> },
        ]} />
    </Card>
  )
}

function Profiles() {
  const { message } = App.useApp()
  const [rows, setRows] = useState<any[]>([])
  const [packs, setPacks] = useState<any[]>([])
  const [edit, setEdit] = useState<any>(null)
  const [items, setItems] = useState<any[]>([])
  const [form] = Form.useForm()
  const packIds = Form.useWatch('pack_ids', form)
  const load = () => api('/api/profiles').then(setRows)
  useEffect(() => { load(); api('/api/packs').then(setPacks) }, [])
  useEffect(() => {
    if (!edit || !packIds?.length) { setItems([]); return }
    Promise.all(packIds.map((id: number) => api(`/api/packs/${id}`))).then((ps) =>
      setItems(ps.flatMap((p: any) => p.items.filter((i: any) => i.kind === 'check').map((i: any) => ({ ...i, pack: p.name })))))
  }, [packIds, edit])
  const save = async () => {
    const v = await form.validateFields()
    if (edit.id) await api(`/api/profiles/${edit.id}`, { method: 'PUT', body: v }); else await api('/api/profiles', { body: v })
    message.success('저장했습니다'); setEdit(null); load()
  }
  return (
    <>
      <Button style={{ marginBottom: 12 }} onClick={() => { form.resetFields(); form.setFieldsValue({ pack_ids: [], excluded_item_ids: [] }); setEdit({}) }}>프로필 추가</Button>
      <Table<any> tableLayout="fixed" size="small" rowKey="id" dataSource={rows} pagination={false} columns={[
        { title: '프로필', dataIndex: 'name', align: 'left', render: renderName }, { title: '설명', dataIndex: 'description', render: renderName },
        { title: '팩', dataIndex: 'pack_ids', render: (v) => renderName(v.map((id: number) => packs.find((p) => p.id === id)?.name || id).join(', ')) },
        { title: '제외 항목', dataIndex: 'excluded_item_ids', width: 90, render: (v) => v.length },
        { title: '', width: 140, render: (_, r) => <Space>
          <Button size="small" onClick={() => { form.setFieldsValue(r); setEdit(r) }}>수정</Button>
          <Popconfirm title="삭제할까요?" onConfirm={async () => { await api(`/api/profiles/${r.id}`, { method: 'DELETE' }); load() }}><Button size="small" danger>삭제</Button></Popconfirm>
        </Space> },
      ]} />
      <EditorModal open={!!edit} width={720} title="점검 프로필" onOk={save} onCancel={() => setEdit(null)} forceRender>
        <Form form={form} layout="vertical">
          <Form.Item name="name" label="이름" rules={[{ required: true }]}><Input /></Form.Item>
          <Form.Item name="description" label="설명"><Input /></Form.Item>
          <Form.Item name="pack_ids" label="포함 팩 (서버 OS에 맞는 팩만 자동 실행)"><Select mode="multiple" options={packs.map((p) => ({ value: p.id, label: p.name }))} /></Form.Item>
          <Form.Item name="excluded_item_ids" label="제외할 항목">
            <Select mode="multiple" showSearch optionFilterProp="label" options={items.map((i) => ({ value: i.id, label: `[${i.pack}] ${i.code} ${i.title}` }))} />
          </Form.Item>
        </Form>
      </EditorModal>
    </>
  )
}
