import NameText, { renderName } from '../components/NameText'
// 보안 설정 배포 (master 전용): 스크립트 파일을 올려 여러 서버에서 한 번에 실행하고 결과를 서버별로 본다
import { useEffect, useMemo, useState } from 'react'
import {
  Alert, App, Button, Card, Descriptions, Drawer, Form, Input, InputNumber, Modal, Progress, Select, Space, Table, Tabs, Tag,
  Typography, Upload,
} from 'antd'
import { CloudUploadOutlined, InboxOutlined, ReloadOutlined } from '@ant-design/icons'
import { api, fmt } from '../api'
import TargetPicker from '../components/TargetPicker'

const EXT: Record<string, string> = { sh: 'sh', bat: 'cmd', cmd: 'cmd', ps1: 'powershell' }
const SHELL_LABEL: Record<string, string> = { sh: 'Shell (Unix/Linux)', cmd: '배치 파일 (Windows)', powershell: 'PowerShell (Windows)' }
const RUN: Record<string, { c: string; l: string }> = {
  pending: { c: 'default', l: '대기' }, running: { c: 'processing', l: '실행 중' }, ok: { c: 'success', l: '성공' },
  failed: { c: 'error', l: '실패' }, skipped: { c: 'warning', l: '건너뜀' },
}
const isWin = (t: any) => (t.os_family || '').toLowerCase() === 'windows' || t.platform === 'windows' || t.connection === 'winrm'

/** 실행할 수 없는 서버면 이유 (서버 쪽 판정과 같은 기준, 화면 안내용) */
function why(t: any, shell: string): string | null {
  if (t.connection === 'network') return '네트워크 장비'
  if (shell === 'sh' && isWin(t)) return 'Windows 서버'
  if (shell !== 'sh' && !isWin(t)) return 'Unix/Linux 서버'
  if (t.connection === 'agent') {
    if (!t.approved) return '미승인'
    if (t.status !== 'online') return '오프라인'
  } else if (!t.credential_id) return '자격증명 없음'
  return null
}

async function sha256(buf: ArrayBuffer): Promise<string> {
  try {
    const h = await crypto.subtle.digest('SHA-256', buf)
    return Array.from(new Uint8Array(h)).map((b) => b.toString(16).padStart(2, '0')).join('')
  } catch { return '' } // 보안 컨텍스트(https)가 아니면 계산 불가 → 서버에서 계산한 값을 이력에서 확인
}

export default function DeployPage() {
  const [open, setOpen] = useState(false)
  const [detail, setDetail] = useState<number | null>(null)
  const [rows, setRows] = useState<any>({ items: [], total: 0 })
  const [page, setPage] = useState(1)
  const load = () => api(`/api/deploy?page=${page}`).then(setRows)
  useEffect(() => { load(); const t = setInterval(load, 5000); return () => clearInterval(t) }, [page])

  return (
    <>
      <div className="page-title"><h2>보안 설정 배포</h2></div>
      <Alert type="info" showIcon style={{ marginBottom: 12 }}
        message="스크립트 파일(.sh / .bat·.cmd / .ps1)을 올려 고른 서버에서 한 번에 실행합니다."
        description="에이전트 서버는 서버별 키로 서명된 요청으로 전달되어 중간 변조·재전송이 거부되고, 에이전트리스 서버는 SSH·WinRM 으로 실행합니다. 실행한 스크립트 원문·SHA-256·서버별 출력이 저장되고 감사 로그에 남습니다." />
      <Button type="primary" icon={<CloudUploadOutlined />} style={{ marginBottom: 12 }} onClick={() => setOpen(true)}>새 배포</Button>
      <Table<any> tableLayout="fixed" scroll={{ x: 1080 }} size="small" rowKey="id" dataSource={rows.items}
        pagination={{ current: page, total: rows.total, pageSize: 30, onChange: setPage }}
        onRow={(r) => ({ onClick: () => setDetail(r.id), style: { cursor: 'pointer' } })}
        columns={[
          { title: '#', dataIndex: 'id', width: 60 },
          { title: '이름', dataIndex: 'name', align: 'left', render: renderName },
          { title: '파일', dataIndex: 'filename', align: 'left', render: (v, r) => <div className="cell-line"><NameText value={v} /><Tag>{r.shell_label}</Tag></div> },
          { title: '상태', dataIndex: 'status', width: 90, render: (v) => v === 'done' ? <Tag color="success">완료</Tag> : <Tag color="processing">실행 중</Tag> },
          { title: '결과', width: 260, render: (_, r) => <Counts c={r.counts} /> },
          { title: '실행자', dataIndex: 'created_by', align: 'left', render: renderName, width: 110 },
          { title: '시작', dataIndex: 'created_at', width: 160, render: fmt },
        ]} />
      <NewDeploy open={open} onClose={() => setOpen(false)} onCreated={(id) => { setOpen(false); load(); setDetail(id) }} />
      <DeployDetail id={detail} onClose={() => setDetail(null)} onRerun={(id) => { load(); setDetail(id) }} />
    </>
  )
}

function Counts({ c }: { c: any }) {
  const total = Object.values(c || {}).reduce((a: number, b: any) => a + (b as number), 0) as number
  const done = (c?.ok || 0) + (c?.failed || 0) + (c?.skipped || 0)
  return (
    <Space size={4} wrap>
      {done < total && <Progress size="small" style={{ width: 80, margin: 0 }} percent={Math.round(done * 100 / (total || 1))} />}
      <Tag color="success">성공 {c?.ok || 0}</Tag>
      <Tag color={c?.failed ? 'error' : 'default'}>실패 {c?.failed || 0}</Tag>
      {!!c?.skipped && <Tag color="warning">건너뜀 {c.skipped}</Tag>}
    </Space>
  )
}

function NewDeploy({ open, onClose, onCreated }: { open: boolean; onClose: () => void; onCreated: (id: number) => void }) {
  const { message, modal } = App.useApp()
  const [form] = Form.useForm()
  const [file, setFile] = useState<File | null>(null)
  const [info, setInfo] = useState<{ shell: string; hash: string; preview: string } | null>(null)
  const [targets, setTargets] = useState<any[]>([])
  const [busy, setBusy] = useState(false)
  useEffect(() => {
    if (!open) return
    api("/api/targets").then(setTargets)
    form.resetFields(); setFile(null); setInfo(null)
  }, [open])

  const shell = info?.shell || ''
  const usable = useMemo(() => shell ? targets.filter((t) => !why(t, shell)) : [], [targets, shell])
  const blocked = useMemo(() => shell ? targets.filter((t) => why(t, shell)) : [], [targets, shell])

  const pick = async (f: File) => {
    const ext = (f.name.split('.').pop() || '').toLowerCase()
    if (!EXT[ext]) { message.error('지원하는 파일: .sh, .bat, .cmd, .ps1'); return false }
    if (f.size > 2 << 20) { message.error('파일은 2MB 까지 올릴 수 있습니다'); return false }
    const buf = await f.arrayBuffer()
    let text: string
    try { text = new TextDecoder('utf-8', { fatal: true }).decode(buf) } catch { text = new TextDecoder('euc-kr').decode(buf) }
    setFile(f); setInfo({ shell: EXT[ext], hash: await sha256(buf), preview: text })
    form.setFieldsValue({ target_ids: [], name: form.getFieldValue('name') || f.name.replace(/\.[^.]+$/, '') })
    return false
  }

  const submit = async () => {
    if (!file || !info) { message.error('실행할 파일을 올리세요'); return }
    const v = await form.validateFields()
    modal.confirm({
      title: `${v.target_ids.length}대 서버에서 실행할까요?`,
      content: <div>
        <p><b>{file.name}</b> ({SHELL_LABEL[info.shell]}) 을(를) 관리자 권한으로 실행합니다. 서버 설정이 바뀔 수 있으며 되돌리기는 스크립트에 따라 다릅니다.</p>
        {info.hash && <Typography.Text type="secondary" style={{ fontSize: 12 }}>SHA-256 {info.hash}</Typography.Text>}
      </div>,
      okText: '실행', okButtonProps: { danger: true },
      onOk: async () => {
        setBusy(true)
        try {
          const fd = new FormData()
          fd.append('file', file); fd.append('name', v.name || ''); fd.append('reason', v.reason)
          fd.append('timeout', String(v.timeout)); fd.append('target_ids', JSON.stringify(v.target_ids))
          const r = await api('/api/deploy', { form: fd })
          message.success('배포를 시작했습니다'); onCreated(r.id)
        } finally { setBusy(false) }
      },
    })
  }

  return (
    <Modal open={open} onCancel={onClose} title="새 배포" width={860} okText="실행…" onOk={submit} confirmLoading={busy} destroyOnHidden>
      <Upload.Dragger accept=".sh,.bat,.cmd,.ps1" maxCount={1} showUploadList={false} beforeUpload={pick}>
        <p className="ant-upload-drag-icon"><InboxOutlined /></p>
        <p>{file ? <b>{file.name}</b> : '스크립트 파일을 끌어 놓거나 눌러서 고르세요'}</p>
        <p className="ant-upload-hint">.sh (Unix/Linux) · .bat/.cmd/.ps1 (Windows) · 2MB 이하 · 한글 배치 파일(CP949)도 그대로 올리면 됩니다</p>
      </Upload.Dragger>
      {info && <Card size="small" style={{ marginTop: 12 }} title={<Space>{SHELL_LABEL[info.shell]}{info.hash && <Typography.Text type="secondary" copyable style={{ fontSize: 12, fontWeight: 400 }}>{info.hash}</Typography.Text>}</Space>}>
        <pre style={{ maxHeight: 200, overflow: 'auto', margin: 0, fontSize: 12 }}>{info.preview}</pre>
      </Card>}
      <Form form={form} layout="vertical" style={{ marginTop: 12 }} initialValues={{ timeout: 600, target_ids: [] }}>
        <Space style={{ width: '100%' }} align="start">
          <Form.Item name="name" label="배포 이름" style={{ width: 360 }}><Input maxLength={200} /></Form.Item>
          <Form.Item name="timeout" label="서버당 제한 시간(초)"><InputNumber min={30} max={7200} /></Form.Item>
        </Space>
        <Form.Item name="reason" label="실행 사유" rules={[{ required: true, whitespace: true, message: '실행 사유를 입력하세요' }]}>
          <Input placeholder="예: 2026 하반기 취약점 조치 (U-01 원격 root 접속 차단)" maxLength={500} />
        </Form.Item>
        <Form.Item label="실행할 서버" required>
          <Form.Item name="target_ids" noStyle rules={[{ required: true, type: 'array', min: 1, message: '서버를 고르세요' }]}>
            {shell ? <TargetPicker targets={usable} emptyMeansAll={false} title="실행할 서버 선택" />
              : <Typography.Text type="secondary">먼저 파일을 올리세요</Typography.Text>}
          </Form.Item>
        </Form.Item>
        {shell && blocked.length > 0 && <Typography.Text type="secondary" style={{ fontSize: 12 }}>
          실행할 수 없어 목록에서 뺀 서버 {blocked.length}대: {blocked.slice(0, 8).map((t) => `${t.name}(${why(t, shell)})`).join(', ')}{blocked.length > 8 ? ' …' : ''}
        </Typography.Text>}
      </Form>
    </Modal>
  )
}

function DeployDetail({ id, onClose, onRerun }: { id: number | null; onClose: () => void; onRerun: (id: number) => void }) {
  const { message, modal } = App.useApp()
  const [d, setD] = useState<any>(null)
  const [out, setOut] = useState<any>(null)
  useEffect(() => {
    if (!id) { setD(null); return }
    let stop = false
    const load = () => api(`/api/deploy/${id}`).then((x) => { if (!stop) setD(x); return x })
    load()
    const t = setInterval(async () => { const x = await load(); if (x.status === 'done') clearInterval(t) }, 3000)
    return () => { stop = true; clearInterval(t) }
  }, [id])

  const rerun = (only: 'failed' | 'all') => {
    let reason = ''
    modal.confirm({
      title: only === 'failed' ? '실패·건너뛴 서버에서 다시 실행' : '모든 서버에서 다시 실행',
      content: <Input placeholder="실행 사유" onChange={(e) => { reason = e.target.value }} />,
      okText: '실행', okButtonProps: { danger: true },
      onOk: async () => {
        if (!reason.trim()) { message.error('실행 사유를 입력하세요'); throw new Error('reason') }
        const r = await api(`/api/deploy/${id}/rerun`, { body: { only, reason } })
        message.success('다시 실행을 시작했습니다'); onRerun(r.id)
      },
    })
  }

  const c = d?.counts || {}
  return (
    <Drawer open={!!id} onClose={onClose} width={1000} title={d ? <NameText value={`#${d.id} ${d.name}`} /> : '배포'}
      extra={d && <Space>
        <Button icon={<ReloadOutlined />} disabled={d.status !== 'done' || !(c.failed || c.skipped)} onClick={() => rerun('failed')}>실패한 서버 다시 실행</Button>
        <Button disabled={d.status !== 'done'} onClick={() => rerun('all')}>전체 다시 실행</Button>
      </Space>}>
      {d && <>
        <Descriptions size="small" column={2} bordered>
          <Descriptions.Item label="파일">{d.filename} <Tag>{d.shell_label}</Tag></Descriptions.Item>
          <Descriptions.Item label="결과"><Counts c={c} /></Descriptions.Item>
          <Descriptions.Item label="실행자">{d.created_by}</Descriptions.Item>
          <Descriptions.Item label="시간">{fmt(d.created_at)} ~ {d.finished_at ? fmt(d.finished_at) : '실행 중'}</Descriptions.Item>
          <Descriptions.Item label="사유" span={2}>{d.reason}</Descriptions.Item>
          <Descriptions.Item label="SHA-256" span={2}><Typography.Text copyable style={{ fontSize: 12 }}>{d.sha256}</Typography.Text></Descriptions.Item>
        </Descriptions>
        <Tabs style={{ marginTop: 12 }} items={[
          { key: 'r', label: '서버별 결과', children: <Table<any> tableLayout="fixed" size="small" rowKey="id" dataSource={d.runs} pagination={false}
            onRow={(r) => ({ onClick: () => (r.stdout || r.stderr) && setOut(r), style: { cursor: r.stdout || r.stderr ? 'pointer' : undefined } })}
            columns={[
              { title: '서버', dataIndex: 'target_name', align: 'left', width: 264, render: (v, r) => <div className="cell-line"><NameText value={v} /><Typography.Text type="secondary">{r.target_ip}</Typography.Text></div> },
              { title: '상태', dataIndex: 'status', width: 90, render: (v) => <Tag color={RUN[v]?.c}>{RUN[v]?.l || v}</Tag> },
              { title: '종료 코드', dataIndex: 'exit_code', width: 90, render: (v) => v ?? '-' },
              { title: '소요', dataIndex: 'duration_ms', width: 90, render: (v, r) => v != null && r.status !== 'skipped' ? `${(v / 1000).toFixed(1)}초` : '-' },
              { title: '메시지', dataIndex: 'message', render: (v) => v || '' },
              { title: '출력', width: 80, render: (_, r) => (r.stdout || r.stderr) ? <a>보기</a> : '-' },
            ]} /> },
          { key: 's', label: '실행한 스크립트', children: <pre style={{ maxHeight: 500, overflow: 'auto', fontSize: 12 }}>{d.script}</pre> },
        ]} />
      </>}
      <Modal open={!!out} onCancel={() => setOut(null)} footer={null} width={900} title={out && `${out.target_name} 출력 (종료 코드 ${out.exit_code ?? '-'})`}>
        {out?.stdout && <pre style={{ maxHeight: 420, overflow: 'auto', fontSize: 12 }}>{out.stdout}</pre>}
        {out?.stderr && <><Typography.Text type="danger">stderr</Typography.Text><pre style={{ maxHeight: 240, overflow: 'auto', fontSize: 12 }}>{out.stderr}</pre></>}
      </Modal>
    </Drawer>
  )
}
