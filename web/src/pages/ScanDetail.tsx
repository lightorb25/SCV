import NameText, { renderName } from '../components/NameText'
import { useEffect, useState } from 'react'
import { useNavigate, useParams } from 'react-router-dom'
import { App, Button, Card, Descriptions, Modal, Popconfirm, Space, Table, Tag } from 'antd'
import { api, fmt, STATUS, statusRank } from '../api'
import { isAdmin, useAuth } from '../auth'
import { useReport } from '../components/useReport'

export default function ScanDetail() {
  const { id } = useParams()
  const { user } = useAuth()
  const { message } = App.useApp()
  const nav = useNavigate()
  const [j, setJ] = useState<any>(null)
  const [out, setOut] = useState<any>(null)
  const report = useReport()
  const load = () => api(`/api/scans/${id}`).then(setJ)
  useEffect(() => { load(); const t = setInterval(() => { load() }, 4000); return () => clearInterval(t) }, [id])
  if (!j) return null
  return (
    <>
      <div className="page-title"><h2><NameText value={j.name} /></h2>
        <Space>
          {isAdmin(user) && ['queued', 'running'].includes(j.status) && <Popconfirm title="점검을 취소할까요?" onConfirm={async () => { await api(`/api/scans/${id}/cancel`, { method: 'POST' }); message.info('취소 요청'); load() }}><Button danger>취소</Button></Popconfirm>}
          {isAdmin(user) && !['queued', 'running'].includes(j.status) && (() => {
            const n = new Set((j.runs || []).filter((r: any) => r.status !== 'done').map((r: any) => r.target_id)).size
            return n > 0 && <Popconfirm title={`실패·시간 초과된 서버 ${n}대만 다시 점검할까요?`} onConfirm={async () => {
              const r = await api(`/api/scans/${id}/rerun-failed`, { method: 'POST' }); message.success(`${r.targets}대 재점검을 시작했습니다`); nav(`/scans/${r.id}`)
            }}><Button>실패한 서버 다시 점검 ({n})</Button></Popconfirm>
          })()}
          <Button onClick={() => nav(`/results?job_id=${id}`)}>항목별 결과</Button>
          <Button type="primary" loading={report.busy} onClick={() => report.run(`job_id=${id}`)}>엑셀 리포트</Button>
        </Space>
      </div>
      <Descriptions size="small" bordered column={4} style={{ marginBottom: 16 }} items={[
        { label: '상태', children: j.status }, { label: '요청자', children: j.requested_by },
        { label: '시작', children: fmt(j.started_at) }, { label: '종료', children: fmt(j.finished_at) },
        { label: '진행', children: `${j.progress?.done || 0} / ${j.progress?.total || 0} (실패 ${j.progress?.failed || 0})` },
        { label: '적용 팩 없음', children: (j.progress?.skipped_targets || []).join(', ') || '-', span: 3 },
      ]} />
      <Card size="small" title="서버별 실행">
        <Table<any> tableLayout="fixed" size="small" rowKey="id" scroll={{ x: 1160 }} dataSource={j.runs} pagination={false} columns={[
          { title: '서버', dataIndex: 'target_name', align: 'left', render: renderName, width: 220 }, { title: '팩', dataIndex: 'pack_name', render: renderName },
          { title: '상태', dataIndex: 'status', render: (v) => <Tag color={v === 'done' ? 'green' : v === 'failed' ? 'red' : v === 'partial' ? 'orange' : 'blue'}>{v}</Tag> },
          { title: '결과', dataIndex: 'counts', render: (c) => Object.entries(c || {}).sort(([a], [b]) => statusRank(a) - statusRank(b)).map(([k, v]) => <Tag key={k} color={STATUS[k]?.color}>{STATUS[k]?.label} {v as number}</Tag>) },
          { title: '오류', dataIndex: 'error', ellipsis: true },
          { title: '소요', render: (_, r) => r.started_at && r.finished_at ? `${Math.round((new Date(r.finished_at).getTime() - new Date(r.started_at).getTime()) / 1000)}초` : '-' },
          { title: '작업', width: 165, render: (_, r) => <Space>
            <Button size="small" onClick={() => nav(`/results?job_id=${id}&target_id=${r.target_id}`)}>결과</Button>
            {isAdmin(user) && <Button size="small" onClick={async () => setOut(await api(`/api/runs/${r.id}/output`))}>원문 출력</Button>}
          </Space> },
        ]} />
      </Card>
      <Modal open={!!out} width={1000} footer={null} title="실행 원문 출력" onCancel={() => setOut(null)}>
        {out?.error && <Tag color="red">{out.error}</Tag>} exit: {String(out?.exit_code)}
        <pre className="evidence">{out?.stdout}</pre>
        {out?.stderr && <><b>stderr</b><pre className="evidence">{out.stderr}</pre></>}
      </Modal>
    </>
  )
}
