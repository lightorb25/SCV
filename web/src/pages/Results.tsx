import NameText, { renderName } from '../components/NameText'
import { EditorDrawer, EditorModal } from '../components/Editor'
import { useEffect, useState } from 'react'
import { useSearchParams } from 'react-router-dom'
import { App, Button, Card, Descriptions, Form, Input, Select, Space, Table, Tag, Typography } from 'antd'
import { api, fmt, STATUS, statusRank } from '../api'
import { isAdmin, isMaster, useAuth } from '../auth'
import FixPlan from '../components/FixPlan'
import SearchHelp from '../components/SearchHelp'
import SelectionBar from '../components/SelectionBar'
import { useReport } from '../components/useReport'

export default function Results() {
  const { user } = useAuth()
  const [sp, setSp] = useSearchParams()
  const [data, setData] = useState<any>({ items: [], total: 0 })
  const [targets, setTargets] = useState<any[]>([])
  const [groups, setGroups] = useState<any[]>([])
  const [detail, setDetail] = useState<any>(null)
  const [loading, setLoading] = useState(false)
  const [sel, setSel] = useState<number[]>([])
  const [bulk, setBulk] = useState(false)
  const [fix, setFix] = useState(false)
  const canEdit = isAdmin(user)
  const report = useReport()
  const f = Object.fromEntries(sp.entries())
  const set = (k: string, v: any) => { const n = new URLSearchParams(sp); if (v === undefined || v === '' || v === null) n.delete(k); else n.set(k, String(v)); setSp(n) }
  const load = async () => {
    setLoading(true)
    try { setData(await api('/api/results?size=5000&' + new URLSearchParams(f).toString())) } finally { setLoading(false) }
  }
  useEffect(() => { load(); setSel([]) }, [sp.toString()])
  useEffect(() => { api('/api/targets').then(setTargets); api('/api/groups').then(setGroups) }, [])
  const open = async (id: number) => setDetail(await api(`/api/results/${id}`))
  const excelQs = new URLSearchParams({ ...(f.job_id && { job_id: f.job_id }), ...(f.group_id && { group_id: f.group_id }), ...(f.target_id && { target_ids: f.target_id }), ...(f.severity && { severity: f.severity }) })
  return (
    <>
      <div className="page-title"><h2>점검 결과 {f.job_id ? `(작업 #${f.job_id})` : '(서버별 최신)'}</h2>
        <Button type="primary" loading={report.busy} onClick={() => report.run(excelQs.toString())}>현재 조건으로 엑셀 받기</Button>
      </div>
      <Space wrap style={{ marginBottom: 12 }}>
        <Select style={{ width: 150 }} value={f.group_id ? Number(f.group_id) : ''} onChange={(v) => set('group_id', v)} options={[{ value: '', label: '전체 그룹' }, ...groups.map((g) => ({ value: g.id, label: g.name }))]} />
        <Select showSearch optionFilterProp="label" style={{ width: 220 }} value={f.target_id ? Number(f.target_id) : ''} onChange={(v) => set('target_id', v)} options={[{ value: '', label: '전체 서버' }, ...targets.map((t) => ({ value: t.id, label: t.name }))]} />
        <Select style={{ width: 120 }} value={f.status || ''} onChange={(v) => set('status', v)} options={[{ value: '', label: '전체 판정' }, ...Object.entries(STATUS).map(([k, v]) => ({ value: k, label: v.label }))]} />
        <Select style={{ width: 120 }} value={f.severity || ''} onChange={(v) => set('severity', v)} options={[{ value: '', label: '전체 중요도' }, ...['상', '중', '하'].map((v) => ({ value: v, label: v }))]} />
        <Input.Search allowClear placeholder="서버/코드/항목/현황 검색" defaultValue={f.q} onSearch={(v) => set('q', v)} style={{ width: 300 }} />
        <SearchHelp fields="서버 이름, 항목 코드, 항목명, 현황(점검 결과 내용)" />
        {f.job_id && <Button onClick={() => set('job_id', '')}>작업 필터 해제</Button>}
        <Typography.Text type="secondary">{data.total}건</Typography.Text>
      </Space>
      {canEdit && <SelectionBar count={sel.length} unit="건" total={data.items.length} onClear={() => setSel([])}
        onSelectAll={() => setSel(data.items.map((r: any) => r.id))}>
        <Button type="primary" onClick={() => setBulk(true)}>선택 {sel.length}건 일괄 판정</Button>
        {isMaster(user) && <Button onClick={() => setFix(true)}>자동 조치…</Button>}
      </SelectionBar>}
      {canEdit && !sel.length && <Typography.Paragraph type="secondary" style={{ marginBottom: 8 }}>
        같은 항목을 여러 서버에 한 번에 판정하려면: 판정·항목 코드로 거른 뒤 표 맨 위 체크박스로 고르고 [일괄 판정]을 누르세요.
      </Typography.Paragraph>}
      <Table<any> tableLayout="fixed" size="small" rowKey="id" scroll={{ x: 1290 }} sticky loading={loading} dataSource={data.items}
        pagination={{ defaultPageSize: 100, showSizeChanger: true, pageSizeOptions: [100, 200, 500], showTotal: (n) => `${n}건${sel.length ? ` · 선택 ${sel.length}건` : ''}` }}
        rowSelection={canEdit ? { selectedRowKeys: sel, onChange: (k) => setSel(k as number[]), preserveSelectedRowKeys: true } : undefined}
        onRow={(r) => ({ onClick: () => open(r.id), style: { cursor: 'pointer' } })}
        columns={[
          { title: '서버', dataIndex: 'target_name', align: 'left', render: renderName, width: 236 }, { title: '팩', dataIndex: 'pack_key', render: renderName, width: 120 },
          { title: '코드', dataIndex: 'code', width: 90 }, { title: '항목', dataIndex: 'title', align: 'left', render: renderName, width: 240 },
          { title: '중요도', dataIndex: 'severity', width: 70, render: (v) => <Tag color={v === '상' ? 'red' : v === '중' ? 'orange' : 'default'}>{v}</Tag> },
          { title: '판정', dataIndex: 'effective_status', width: 140, sorter: (a, b) => statusRank(a.effective_status) - statusRank(b.effective_status), render: (v, r) => <><Tag color={STATUS[v]?.color}>{STATUS[v]?.label || v}</Tag>{r.override_status && <Tag>수동</Tag>}</> },
          { title: '현황', dataIndex: 'detail', ellipsis: true },
          { title: '점검일시', dataIndex: 'executed_at', width: 160, render: fmt },
        ]} />
      {fix && <FixPlan ids={sel} onClose={() => setFix(false)} />}
      {bulk && <BulkOverride ids={sel} onClose={(ch) => { setBulk(false); if (ch) { setSel([]); load() } }} />}
      {detail && <ResultDrawer r={detail} canEdit={canEdit} onClose={(ch) => { setDetail(null); if (ch) load() }} />}
    </>
  )
}

function BulkOverride({ ids, onClose }: { ids: number[]; onClose: (c: boolean) => void }) {
  const { message } = App.useApp()
  const [form] = Form.useForm()
  const [busy, setBusy] = useState(false)
  const save = async () => {
    const v = await form.validateFields()
    setBusy(true)
    try {
      const r = await api('/api/results/override-bulk', { body: { ids, status: v.status || null, note: v.note } })
      message.success(`${r.updated}건 판정을 저장했습니다 (감사 로그 기록)`); onClose(true)
    } finally { setBusy(false) }
  }
  return (
    <EditorModal open title={`선택한 ${ids.length}건 일괄 판정`} onCancel={() => onClose(false)} onOk={save} okText="저장" confirmLoading={busy}>
      <Form form={form} layout="vertical">
        <Form.Item name="status" label="판정"><Select allowClear placeholder="비우면 담당자 판정 해제 (자동 판정으로 되돌림)"
          options={Object.entries(STATUS).map(([k, v]) => ({ value: k, label: v.label }))} /></Form.Item>
        <Form.Item name="note" label="사유 (필수)" rules={[{ required: true, whitespace: true, message: '사유를 입력하세요' }]}><Input.TextArea rows={3} /></Form.Item>
      </Form>
    </EditorModal>
  )
}

function ResultDrawer({ r, canEdit, onClose }: { r: any; canEdit: boolean; onClose: (c: boolean) => void }) {
  const { message } = App.useApp()
  const [form] = Form.useForm()
  const save = async () => {
    const v = await form.validateFields()
    await api(`/api/results/${r.id}/override`, { body: { status: v.status || null, note: v.note || '' } })
    message.success('담당자 판정을 저장했습니다 (감사 로그 기록)'); onClose(true)
  }
  return (
    <EditorDrawer size={860} onSave={canEdit ? save : undefined} title={<NameText value={`${r.code} ${r.title}`} />} onClose={() => onClose(false)}>
      <Descriptions size="small" bordered column={2} items={[
        { label: '서버', children: r.target_name }, { label: '팩', children: r.pack_key },
        { label: '자동 판정', children: <Tag color={STATUS[r.status]?.color}>{STATUS[r.status]?.label}</Tag> },
        { label: '최종 판정', children: <Tag color={STATUS[r.effective_status]?.color}>{STATUS[r.effective_status]?.label}</Tag> },
        { label: '현황', children: r.detail, span: 2 }, { label: '점검일시', children: fmt(r.executed_at), span: 2 },
        ...(r.override_status ? [{ label: '담당자 판정', children: `${r.override_by}: ${r.override_note}`, span: 2 }] : []),
      ]} />
      <h3 className="section-heading">증적</h3>
      <pre className="evidence">{r.evidence || '(증적 없음)'}</pre>
      {canEdit && (
        <Card size="small" style={{ marginTop: 24 }} title="담당자 판정 (수동점검 항목 확인 결과 입력, 예외 승인 등)">
          <Form form={form} layout="vertical" initialValues={{ status: r.override_status, note: r.override_note }}>
            <Form.Item name="status" label="판정"><Select allowClear placeholder="비우면 자동 판정 사용" options={Object.entries(STATUS).map(([k, v]) => ({ value: k, label: v.label }))} /></Form.Item>
            <Form.Item name="note" label="사유 (필수)"><Input.TextArea rows={3} /></Form.Item>
          </Form>
        </Card>
      )}
    </EditorDrawer>
  )
}
