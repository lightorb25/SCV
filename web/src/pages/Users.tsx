import NameText, { renderName } from '../components/NameText'
import { EditorModal } from '../components/Editor'
import { useEffect, useState } from 'react'
import { App, Badge, Button, Card, Form, Input, Modal, Popconfirm, Select, Space, Switch, Table, Tag, Typography } from 'antd'
import { api, fmt, ROLE_LABEL } from '../api'
import AllSelect from '../components/AllSelect'

export default function Users() {
  const { message, modal } = App.useApp()
  const [rows, setRows] = useState<any[]>([])
  const [groups, setGroups] = useState<any[]>([])
  const [edit, setEdit] = useState<any>(null)
  const [form] = Form.useForm()
  const role = Form.useWatch('role', form)
  const [appr, setAppr] = useState<any>(null)
  const [af] = Form.useForm()
  const arole = Form.useWatch('role', af)
  const load = () => api('/api/users').then((r) => { setRows(r); window.dispatchEvent(new Event('scv:pending-changed')) })
  const pending = rows.filter((r) => r.status === 'pending')
  const approve = async () => {
    const v = await af.validateFields()
    await api(`/api/users/${appr.id}/approve`, { body: { role: v.role, group_scope: v.group_scope || [] } })
    message.success(`${appr.username} 계정을 승인했습니다`); setAppr(null); load()
  }
  const reject = (r: any) => {
    let reason = ''
    modal.confirm({
      title: `${r.username} 가입 신청 거절`, okText: '거절', okButtonProps: { danger: true },
      content: <Input.TextArea rows={2} placeholder="거절 사유 (선택, 감사 로그에 기록)" onChange={(e) => { reason = e.target.value }} />,
      onOk: async () => { await api(`/api/users/${r.id}/reject`, { body: { reason } }); message.success('거절했습니다'); load() },
    })
  }
  useEffect(() => { load(); api('/api/groups').then(setGroups) }, [])
  const save = async () => {
    const v = await form.validateFields()
    if (!v.password) delete v.password
    if (edit.id) await api(`/api/users/${edit.id}`, { method: 'PATCH', body: v }); else await api('/api/users', { body: v })
    message.success('저장했습니다'); setEdit(null); load()
  }
  const act = async (path: string, msg: string) => { await api(path, { method: path.endsWith('}') ? 'DELETE' : 'POST' }); message.success(msg); load() }
  return (
    <>
      <div className="page-title"><h2>사용자 / 권한</h2>
        <Button type="primary" onClick={() => { form.resetFields(); form.setFieldsValue({ role: 'viewer', can_shell: false, group_scope: [] }); setEdit({}) }}>사용자 추가</Button>
      </div>
      <Typography.Paragraph type="secondary">
        <b>Master</b>: 전체 권한 (사용자·시스템 설정·점검 항목·감사 로그·웹 쉘) · <b>관리자</b>: 담당 그룹 서버 관리·점검 실행·결과 판정·에이전트 설치 · <b>조회자</b>: 담당 그룹의 대시보드·결과·리포트 조회
      </Typography.Paragraph>
      {pending.length > 0 && <Card style={{ marginBottom: 16 }} title={<Space>가입 신청 대기 <Badge count={pending.length} /></Space>}>
        <Table<any> tableLayout="fixed" size="small" rowKey="id" scroll={{ x: 1080 }} dataSource={pending} pagination={false} columns={[
          { title: '아이디', dataIndex: 'username', align: 'left', render: renderName, width: 130 }, { title: '이름', dataIndex: 'display_name', align: 'left', render: renderName, width: 110 },
          { title: '소속', render: (_, r) => r.signup_info?.dept || '-', width: 140 },
          { title: '연락처', render: (_, r) => r.signup_info?.contact || '-', width: 180 },
          { title: '신청 사유', render: (_, r) => r.signup_info?.reason || '-' },
          { title: '신청일', dataIndex: 'created_at', render: fmt, width: 160 },
          { title: '', width: 150, render: (_, r) => <Space size={4}>
            <Button size="small" type="primary" onClick={() => { af.setFieldsValue({ role: 'viewer', group_scope: [] }); setAppr(r) }}>승인</Button>
            <Button size="small" danger onClick={() => reject(r)}>거절</Button>
          </Space> },
        ]} />
      </Card>}
      <Table<any> tableLayout="fixed" size="small" rowKey="id" scroll={{ x: 1100 }} dataSource={rows.filter((r) => r.status !== 'pending')} pagination={false} columns={[
        { title: '아이디', dataIndex: 'username', align: 'left', render: renderName }, { title: '이름', dataIndex: 'display_name', align: 'left', render: renderName },
        { title: '역할', dataIndex: 'role', width: 92, render: (v) => <Tag color={v === 'master' ? 'red' : v === 'admin' ? 'blue' : 'default'}>{ROLE_LABEL[v]}</Tag> },
        { title: '서버 범위', dataIndex: 'group_scope', render: (v) => v.length ? renderName(v.map((id: number) => groups.find((g) => g.id === id)?.name || id).join(', ')) : '전체' },
        { title: 'OTP', dataIndex: 'totp_enabled', width: 76, render: (v) => v ? '등록' : '미등록' },
        { title: '상태', width: 150, render: (_, r) => r.status === 'rejected' ? <Tag color="red">가입 거절</Tag>
          : !r.is_active ? (r.disabled_reason === 'dormant' ? <Tag color="orange">장기 미접속 비활성</Tag> : <Tag>비활성</Tag>)
          : r.locked ? <Tag color="red">잠김</Tag> : <Tag color="green">정상</Tag> },
        { title: '최근 로그인', dataIndex: 'last_login', width: 166, render: fmt },
        { title: '작업', fixed: 'end', width: 278, render: (_, r) => <Space wrap size={4}>
          <Button size="small" onClick={() => { form.setFieldsValue({ ...r, password: '' }); setEdit(r) }}>수정</Button>
          {r.locked && <Button size="small" onClick={() => act(`/api/users/${r.id}/unlock`, '잠금 해제')}>잠금 해제</Button>}
          {r.totp_enabled && <Popconfirm title="OTP 를 초기화할까요?" onConfirm={() => act(`/api/users/${r.id}/reset-totp`, 'OTP 초기화')}><Button size="small">OTP 초기화</Button></Popconfirm>}
          <Popconfirm title="삭제(비활성화)할까요?" onConfirm={async () => { await api(`/api/users/${r.id}`, { method: 'DELETE' }); load() }}><Button size="small" danger>삭제</Button></Popconfirm>
        </Space> },
      ]} />
      <Modal open={!!appr} title={<NameText value={`가입 승인 · ${appr?.username} (${appr?.display_name})`} />} okText="승인" onOk={approve} onCancel={() => setAppr(null)} forceRender>
        <Typography.Paragraph type="secondary">{appr?.signup_info?.dept} {appr?.signup_info?.reason && `· ${appr.signup_info.reason}`}</Typography.Paragraph>
        <Form form={af} layout="vertical">
          <Form.Item name="role" label="역할"><Select options={['viewer', 'admin', 'master'].map((v) => ({ value: v, label: ROLE_LABEL[v] }))} /></Form.Item>
          {arole !== 'master' && <Form.Item name="group_scope" label="담당 서버 그룹" extra="관리자·조회자는 고른 그룹의 서버만 보고 다룰 수 있습니다">
            <AllSelect allLabel="전체 그룹" options={groups.map((g) => ({ value: g.id, label: g.name }))} /></Form.Item>}
        </Form>
      </Modal>
      <EditorModal open={!!edit} title={edit?.id ? '사용자 수정' : '사용자 추가'} onOk={save} onCancel={() => setEdit(null)} forceRender>
        <Form form={form} layout="vertical">
          <Form.Item name="username" label="아이디" rules={[{ required: true }]}><Input disabled={!!edit?.id} /></Form.Item>
          <Form.Item name="display_name" label="이름"><Input /></Form.Item>
          <Form.Item name="password" label={edit?.id ? '비밀번호 초기화 (비우면 유지)' : '초기 비밀번호'} rules={[{ required: !edit?.id }]} extra="첫 로그인 시 변경하도록 요구됩니다"><Input.Password /></Form.Item>
          <Form.Item name="role" label="역할"><Select options={['master', 'admin', 'viewer'].map((v) => ({ value: v, label: ROLE_LABEL[v] }))} /></Form.Item>
          {role !== 'master' && <Form.Item name="group_scope" label="접근 가능한 서버 그룹"><AllSelect allLabel="전체 그룹" options={groups.map((g) => ({ value: g.id, label: g.name }))} /></Form.Item>}
          {edit?.id && <Form.Item name="is_active" label="활성" valuePropName="checked"><Switch /></Form.Item>}
        </Form>
      </EditorModal>
    </>
  )
}
