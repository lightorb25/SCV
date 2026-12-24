import { renderName } from '../components/NameText'
import { EditorModal } from '../components/Editor'
import { useEffect, useState } from 'react'
import { App, Button, Form, Input, Popconfirm, Select, Space, Switch, Table, Tag, Typography } from 'antd'
import { api, ApiError, fmt, ROLE_LABEL } from '../api'
import AllSelect from '../components/AllSelect'

export default function Users() {
  const { message } = App.useApp()
  const [rows, setRows] = useState<any[]>([])
  const [groups, setGroups] = useState<any[]>([])
  const [edit, setEdit] = useState<any>(null)
  const [form] = Form.useForm()
  const role = Form.useWatch('role', form)
  const load = () => api('/api/users').then(setRows)
  useEffect(() => { load(); api('/api/groups').then(setGroups) }, [])
  const save = async () => {
    const v = await form.validateFields()
    if (!v.password) delete v.password
    try {
      if (edit.id) await api(`/api/users/${edit.id}`, { method: 'PATCH', body: v }); else await api('/api/users', { body: v })
    } catch (e) {
      const field = (e as ApiError).data?.field
      if (!field) throw e
      form.setFields([{ name: field, errors: [(e as ApiError).message] }]) // 문제가 된 입력칸 바로 아래에 표시
      return
    }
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
      <Table<any> tableLayout="fixed" size="small" rowKey="id" scroll={{ x: 1100 }} dataSource={rows} pagination={false} columns={[
        { title: '아이디', dataIndex: 'username', align: 'left', render: renderName }, { title: '이름', dataIndex: 'display_name', align: 'left', render: renderName },
        { title: '역할', dataIndex: 'role', width: 92, render: (v) => <Tag color={v === 'master' ? 'red' : v === 'admin' ? 'blue' : 'default'}>{ROLE_LABEL[v]}</Tag> },
        { title: '서버 범위', dataIndex: 'group_scope', render: (v) => v.length ? renderName(v.map((id: number) => groups.find((g) => g.id === id)?.name || id).join(', ')) : '전체' },
        { title: 'OTP', dataIndex: 'totp_enabled', width: 76, render: (v) => v ? '등록' : '미등록' },
        { title: '상태', width: 150, render: (_, r) => ['pending', 'rejected'].includes(r.status) ? <Tag color="orange">미승인</Tag>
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
