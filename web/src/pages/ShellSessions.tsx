import { renderName } from '../components/NameText'
import { useEffect, useRef, useState } from 'react'
import { Button, Modal, Slider, Space, Table, Tag } from 'antd'
import { Terminal } from '@xterm/xterm'
import '@xterm/xterm/css/xterm.css'
import { api, fmt } from '../api'

export default function ShellSessions() {
  const [data, setData] = useState<any>({ items: [], total: 0 })
  const [page, setPage] = useState(1)
  const [replay, setReplay] = useState<any>(null)
  useEffect(() => { api(`/api/shell/sessions?page=${page}`).then(setData) }, [page])
  return (
    <>
      <div className="page-title"><h2>쉘 접속 기록</h2></div>
      <Table<any> tableLayout="fixed" size="small" rowKey="id" scroll={{ x: 1180 }} dataSource={data.items} pagination={{ current: page, total: data.total, pageSize: 50, onChange: setPage }}
        columns={[
          { title: '#', dataIndex: 'id', width: 60 }, { title: '사용자', dataIndex: 'username', align: 'left', render: renderName }, { title: '서버', dataIndex: 'target_name', align: 'left', render: renderName, width: 220 },
          { title: '접속 IP', dataIndex: 'client_ip' }, { title: '사유', dataIndex: 'reason', ellipsis: true },
          { title: '시작', dataIndex: 'started_at', width: 170, render: fmt }, { title: '종료', dataIndex: 'ended_at', width: 170, render: fmt },
          { title: '차단', dataIndex: 'blocked_count', width: 70, render: (v) => v ? <Tag color="red">{v}</Tag> : 0 },
          { title: '', render: (_, r) => <Button size="small" onClick={async () => setReplay({ s: r, ev: await api(`/api/shell/sessions/${r.id}/events`) })}>재생/명령</Button> },
        ]} />
      {replay && <Replay s={replay.s} ev={replay.ev} onClose={() => setReplay(null)} />}
    </>
  )
}

function Replay({ s, ev, onClose }: { s: any; ev: any[]; onClose: () => void }) {
  const box = useRef<HTMLDivElement>(null)
  const term = useRef<Terminal | null>(null)
  const outs = ev.filter((e) => e.kind === 'out')
  const [pos, setPos] = useState(outs.length)
  const cmds = ev.filter((e) => ['cmd', 'block', 'sys'].includes(e.kind))
  useEffect(() => {
    const t = new Terminal({ fontSize: 12, rows: 28, cols: 120, disableStdin: true })
    setTimeout(() => box.current && t.open(box.current), 0)
    term.current = t
    return () => t.dispose()
  }, [])
  useEffect(() => {
    const t = term.current
    if (!t) return
    t.reset()
    outs.slice(0, pos).forEach((e) => t.write(e.data))
  }, [pos])
  return (
    <Modal open width={1100} footer={null} title={renderName(`세션 #${s.id} - ${s.username} → ${s.target_name}`)} onCancel={onClose}>
      <Space style={{ width: '100%' }} direction="vertical">
        <div style={{ background: '#000', padding: 6 }}><div ref={box} /></div>
        <Slider min={0} max={outs.length} value={pos} onChange={setPos} tooltip={{ formatter: (v) => outs[(v || 1) - 1] ? fmt(outs[(v || 1) - 1].ts) : '' }} />
        <Table<any> tableLayout="fixed" size="small" rowKey={(_, i) => String(i)} dataSource={cmds} pagination={{ pageSize: 10 }} columns={[
          { title: '시각', dataIndex: 'ts', width: 180, render: fmt },
          { title: '구분', dataIndex: 'kind', width: 80, render: (k) => k === 'block' ? <Tag color="red">차단</Tag> : k === 'cmd' ? <Tag color="blue">명령</Tag> : <Tag>시스템</Tag> },
          { title: '내용', dataIndex: 'data', render: (v) => <code>{v}</code> },
        ]} />
      </Space>
    </Modal>
  )
}
