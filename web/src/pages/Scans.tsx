import { renderName } from '../components/NameText'
import { EditorModal } from '../components/Editor'
import { useEffect, useState } from 'react'
import { useNavigate, useSearchParams } from 'react-router-dom'
import { App, Button, Card, Form, Input, Modal, Popconfirm, Progress, Select, Space, Switch, Table, Tabs, Tag, Typography } from 'antd'
import { PlayCircleOutlined } from '@ant-design/icons'
import { api, fmt } from '../api'
import { isAdmin, useAuth } from '../auth'
import AllSelect from '../components/AllSelect'
import TargetPicker from '../components/TargetPicker'

const JOB: Record<string, { c: string; l: string }> = {
  queued: { c: 'default', l: '대기' }, running: { c: 'processing', l: '실행 중' }, done: { c: 'success', l: '완료' },
  failed: { c: 'error', l: '실패' }, canceled: { c: 'warning', l: '취소' },
}

export default function Scans() {
  const { user } = useAuth()
  return (
    <>
      <div className="page-title"><h2>점검 실행</h2></div>
      <Tabs items={[
        { key: 'j', label: '점검 작업', children: <Jobs /> },
        { key: 's', label: '예약 점검', children: <Schedules editable={isAdmin(user)} /> },
      ]} />
    </>
  )
}

function Jobs() {
  const { user } = useAuth()
  const { message } = App.useApp()
  const nav = useNavigate()
  const [sp] = useSearchParams()
  const [rows, setRows] = useState<any>({ items: [], total: 0 })
  const [page, setPage] = useState(1)
  const [open, setOpen] = useState(!!sp.get('targets'))
  const [targets, setTargets] = useState<any[]>([])
  const [groups, setGroups] = useState<any[]>([])
  const [profiles, setProfiles] = useState<any[]>([])
  const [form] = Form.useForm()
  const load = () => api(`/api/scans?page=${page}`).then(setRows)
  useEffect(() => { load(); const t = setInterval(load, 5000); return () => clearInterval(t) }, [page])
  useEffect(() => {
    api('/api/targets').then(setTargets); api('/api/groups').then(setGroups)
    api('/api/profiles').then((p) => { setProfiles(p); if (p[0]) form.setFieldsValue({ profile_id: p[0].id }) })
    const t = sp.get('targets'); if (t) form.setFieldsValue({ target_ids: t.split(',').map(Number) })
  }, [])
  const start = async () => {
    const v = await form.validateFields()
    const r = await api('/api/scans', { body: v })
    message.success('점검을 시작했습니다'); setOpen(false); nav(`/scans/${r.id}`)
  }
  return (
    <>
      {isAdmin(user) && <Button type="primary" icon={<PlayCircleOutlined />} style={{ marginBottom: 12 }} onClick={() => setOpen(true)}>새 점검</Button>}
      <Table<any> tableLayout="fixed" scroll={{ x: 1080 }} size="small" rowKey="id" dataSource={rows.items}
        pagination={{ current: page, total: rows.total, pageSize: 30, onChange: setPage }}
        onRow={(r) => ({ onClick: () => nav(`/scans/${r.id}`), style: { cursor: 'pointer' } })}
        columns={[
          { title: '#', dataIndex: 'id', width: 60 }, { title: '작업명', dataIndex: 'name', align: 'left', render: renderName },
          { title: '상태', dataIndex: 'status', width: 90, render: (v) => <Tag color={JOB[v]?.c}>{JOB[v]?.l || v}</Tag> },
          { title: '진행', width: 200, render: (_, r) => r.progress?.total ? <Progress size="small" percent={Math.round(r.progress.done * 100 / r.progress.total)} status={r.progress.failed ? 'exception' : undefined} format={() => `${r.progress.done}/${r.progress.total}`} /> : '-' },
          { title: '서버 수', dataIndex: 'target_count', width: 80 },
          { title: '요청자', dataIndex: 'requested_by', align: 'left', render: renderName, width: 100 },
          { title: '시작', dataIndex: 'started_at', width: 170, render: fmt }, { title: '종료', dataIndex: 'finished_at', width: 170, render: fmt },
        ]} />
      <Modal open={open} title="새 점검" onOk={start} okText="점검 시작" onCancel={() => setOpen(false)} width={720} forceRender>
        <Form form={form} layout="vertical">
          <Form.Item name="name" label="작업명"><Input placeholder="비우면 자동 생성" /></Form.Item>
          <Form.Item name="profile_id" label="점검 프로필" rules={[{ required: true }]}><Select options={profiles.map((p) => ({ value: p.id, label: p.name }))} /></Form.Item>
          <Form.Item name="group_ids" label="대상 그룹 (그룹 내 전체 서버)"><Select mode="multiple" options={groups.map((g) => ({ value: g.id, label: g.name }))} /></Form.Item>
          <Form.Item name="target_ids" label="대상 서버 (개별 선택)">
            <TargetPicker targets={targets.filter((t) => t.approved)} emptyMeansAll={false} title="점검할 서버 선택" />
          </Form.Item>
          <Typography.Text type="secondary">서버 OS에 맞는 팩만 자동으로 실행됩니다. 오프라인 에이전트는 실패로 기록됩니다.</Typography.Text>
        </Form>
      </Modal>
    </>
  )
}

function Schedules({ editable }: { editable: boolean }) {
  const { message } = App.useApp()
  const [rows, setRows] = useState<any[]>([])
  const [profiles, setProfiles] = useState<any[]>([])
  const [groups, setGroups] = useState<any[]>([])
  const [edit, setEdit] = useState<any>(null)
  const [form] = Form.useForm()
  const load = () => api('/api/schedules').then(setRows)
  useEffect(() => { load(); api('/api/profiles').then(setProfiles); api('/api/groups').then(setGroups) }, [])
  const save = async () => {
    const v = await form.validateFields()
    if (edit.id) await api(`/api/schedules/${edit.id}`, { method: 'PUT', body: v }); else await api('/api/schedules', { body: v })
    message.success('저장했습니다'); setEdit(null); load()
  }
  return (
    <Card size="small">
      {editable && <Button style={{ marginBottom: 12 }} onClick={() => { form.resetFields(); form.setFieldsValue({ cron: '0 2 * * 0', enabled: true, target_group_ids: [] }); setEdit({}) }}>예약 추가</Button>}
      <Table<any> tableLayout="fixed" size="small" rowKey="id" scroll={{ x: 1160 }} dataSource={rows} pagination={false} columns={[
        { title: '이름', dataIndex: 'name', align: 'left', render: renderName }, { title: 'cron', dataIndex: 'cron', render: (v) => <code>{v}</code> },
        { title: '프로필', dataIndex: 'profile_id', render: (v) => renderName(profiles.find((p) => p.id === v)?.name) },
        { title: '대상 그룹', dataIndex: 'target_group_ids', render: (v) => v.length ? renderName(v.map((id: number) => groups.find((g) => g.id === id)?.name || id).join(', ')) : '전체' },
        { title: '사용', dataIndex: 'enabled', width: 70, render: (v) => v ? '예' : '아니오' },
        { title: '다음 실행', dataIndex: 'next_run', width: 170, render: fmt }, { title: '최근 실행', dataIndex: 'last_run', width: 170, render: fmt },
        editable ? { title: '', render: (_, r) => <Space>
          <Button size="small" onClick={() => { form.setFieldsValue(r); setEdit(r) }}>수정</Button>
          <Popconfirm title="삭제할까요?" onConfirm={async () => { await api(`/api/schedules/${r.id}`, { method: 'DELETE' }); load() }}><Button size="small" danger>삭제</Button></Popconfirm>
        </Space> } : {},
      ]} />
      <EditorModal open={!!edit} title="예약 점검" onOk={save} onCancel={() => setEdit(null)} forceRender>
        <Form form={form} layout="vertical">
          <Form.Item name="name" label="이름" rules={[{ required: true }]}><Input /></Form.Item>
          <Form.Item name="cron" label="실행 주기 (cron: 분 시 일 월 요일, 매니저 서버 시간 기준)" rules={[{ required: true }]} extra="예: 0 2 * * 0 = 매주 일요일 02:00, 0 3 1 * * = 매월 1일 03:00"><Input className="mono" /></Form.Item>
          <Form.Item name="profile_id" label="프로필" rules={[{ required: true }]}><Select options={profiles.map((p) => ({ value: p.id, label: p.name }))} /></Form.Item>
          <Form.Item name="target_group_ids" label="대상 그룹"><AllSelect allLabel="전체 그룹 (승인된 모든 서버)" options={groups.map((g) => ({ value: g.id, label: g.name }))} /></Form.Item>
          <Form.Item name="enabled" label="사용" valuePropName="checked"><Switch /></Form.Item>
        </Form>
      </EditorModal>
    </Card>
  )
}
