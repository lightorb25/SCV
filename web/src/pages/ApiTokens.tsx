import { renderName } from '../components/NameText'
// 외부 연동 API 토큰 (master 전용): 발급·폐기 + 사용 방법
import { useEffect, useState } from 'react'
import { Alert, App, Button, Card, Form, Input, Modal, Popconfirm, Select, Space, Table, Tag, Typography } from 'antd'
import { KeyOutlined, PlusOutlined } from '@ant-design/icons'
import { api, fmt } from '../api'

export default function ApiTokensPage() {
  const { message } = App.useApp()
  const [rows, setRows] = useState<any[]>([])
  const [adding, setAdding] = useState(false)
  const [issued, setIssued] = useState<any>(null)
  const [form] = Form.useForm()
  const load = () => api('/api/api-tokens').then(setRows)
  useEffect(() => { load() }, [])
  const create = async () => {
    const v = await form.validateFields()
    const r = await api('/api/api-tokens', { body: { name: v.name, allowed_cidrs: v.allowed_cidrs || [] } })
    setAdding(false); form.resetFields(); setIssued(r); load()
  }
  const revoke = async (id: number) => { await api(`/api/api-tokens/${id}`, { method: 'DELETE' }); message.success('폐기했습니다'); load() }
  const base = window.location.origin
  const example = `curl -k -H "Authorization: Bearer <API 토큰>" "${base}/api/v1/assets/summary?ip=10.0.0.11"`
  return (
    <>
      <div className="page-title"><h2>API 토큰</h2>
        <Button type="primary" icon={<PlusOutlined />} onClick={() => setAdding(true)}>토큰 발급</Button></div>
      <Card>
        <Table<any> tableLayout="fixed" scroll={{ x: 1240 }} size="small" rowKey="id" dataSource={rows} pagination={false}
          columns={[
            { title: '이름(용도)', dataIndex: 'name', align: 'left', render: renderName },
            { title: '토큰', dataIndex: 'prefix', width: 170, render: (v) => <Typography.Text code>{v}…</Typography.Text> },
            { title: '허용 IP', dataIndex: 'allowed_cidrs', render: (v: string[]) => v.length ? v.map((c) => <Tag key={c}>{c}</Tag>) : <Typography.Text type="secondary">제한 없음</Typography.Text> },
            { title: '상태', dataIndex: 'active', width: 80, render: (v) => v ? <Tag color="success">사용 중</Tag> : <Tag>폐기됨</Tag> },
            { title: '마지막 사용', width: 220, render: (_, r) => r.last_used_at ? `${fmt(r.last_used_at)} (${r.last_used_ip})` : '-' },
            { title: '호출 수', dataIndex: 'use_count', width: 80 },
            { title: '발급', width: 200, render: (_, r) => <>{renderName(r.created_by)}{fmt(r.created_at)}</> },
            { title: '', width: 80, render: (_, r) => r.active && <Popconfirm title="이 토큰을 폐기할까요? 이 토큰을 쓰는 연동은 바로 실패합니다." onConfirm={() => revoke(r.id)} okButtonProps={{ danger: true }}>
              <Button size="small" danger>폐기</Button></Popconfirm> },
          ]} />
      </Card>
      <Card title="사용 방법" style={{ marginTop: 16 }}>
        <Typography.Paragraph>자산 IP 로 가장 최근 점검 결과 건수를 조회합니다 (읽기 전용). 모든 호출은 감사 로그에 남습니다.</Typography.Paragraph>
        <pre className="evidence">{example}</pre>
        <Typography.Paragraph>
          <ul>
            <li><b>status</b>: <code>OK</code> 점검 결과 있음 / <code>NOT_FOUND</code> 등록되지 않은 IP / <code>NOT_SCANNED</code> 등록됐지만 완료된 점검 없음</li>
            <li><b>counts</b>: <code>pass</code> 양호, <code>manual</code> 수동점검, <code>fail</code> 취약(미흡), <code>na</code> N/A, <code>error</code> 오류, <code>total</code> 합계 — 결과가 없으면 모두 <code>-1</code></li>
            <li>담당자 판정(수동 판정)이 있으면 그 판정으로 셉니다. 토큰이 틀리면 HTTP 401, IP 형식이 틀리면 400.</li>
          </ul>
        </Typography.Paragraph>
      </Card>
      <Modal open={adding} title="API 토큰 발급" onCancel={() => setAdding(false)} onOk={create} okText="발급">
        <Form form={form} layout="vertical">
          <Form.Item name="name" label="이름 (용도)" rules={[{ required: true, whitespace: true, message: '용도를 입력하세요' }]}>
            <Input placeholder="예: 자산관리시스템 연동" maxLength={100} /></Form.Item>
          <Form.Item name="allowed_cidrs" label="호출 허용 IP (선택)" extra="연동 서버 IP 또는 대역 (예: 10.1.2.3, 10.1.0.0/16). 비우면 어디서나 호출할 수 있습니다.">
            <Select mode="tags" tokenSeparators={[',', ' ', '\n']} placeholder="10.1.2.3" /></Form.Item>
        </Form>
      </Modal>
      <Modal open={!!issued} title={<Space><KeyOutlined />토큰이 발급되었습니다</Space>} onCancel={() => setIssued(null)}
        footer={<Button type="primary" onClick={() => setIssued(null)}>복사했습니다</Button>}>
        <Alert type="warning" showIcon style={{ marginBottom: 12 }} message="이 토큰은 지금 한 번만 보입니다. 복사해서 연동 시스템에 안전하게 보관하세요." />
        <Typography.Paragraph copyable={{ text: issued?.token }} code style={{ wordBreak: 'break-all' }}>{issued?.token}</Typography.Paragraph>
      </Modal>
    </>
  )
}
