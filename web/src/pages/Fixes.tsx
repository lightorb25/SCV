// 자동 조치 (master 전용): 미리보기 → 적용 → 재점검 → 되돌리기 이력과 서버별·항목별 결과
import { useEffect, useState, type Key } from 'react'
import { Link, useSearchParams } from 'react-router-dom'
import {
  Alert, App, Button, Collapse, Descriptions, Drawer, Input, Modal, Progress, Radio, Select, Space, Steps, Table, Tabs, Tag, Typography,
} from 'antd'
import { ReloadOutlined, RollbackOutlined, StopOutlined, ThunderboltOutlined } from '@ant-design/icons'
import { api, fmt, STATUS, STATUS_ORDER } from '../api'
import NameText, { renderName } from '../components/NameText'
import SelectionBar from '../components/SelectionBar'
import { matchQuery, parseQuery } from '../search'
import { RiskTag } from '../components/FixPlan'

const MODE: Record<string, { l: string; c: string }> = {
  preview: { l: '미리보기', c: 'blue' }, apply: { l: '적용', c: 'volcano' }, rollback: { l: '되돌리기', c: 'purple' },
}
const RUN: Record<string, { l: string; c: string }> = {
  ok: { l: '성공', c: 'success' }, failed: { l: '실패', c: 'error' }, skipped: { l: '건너뜀', c: 'warning' },
  canceled: { l: '중단', c: 'default' }, running: { l: '실행 중', c: 'processing' }, pending: { l: '대기', c: 'default' },
}
const ITEM: Record<string, { l: string; c: string }> = {
  CHANGED: { l: '조치함', c: 'success' }, PLANNED: { l: '변경 예정', c: 'blue' }, NOCHANGE: { l: '바꿀 것 없음', c: 'default' },
  INUSE: { l: '사용 여부 확인', c: 'magenta' }, SKIP: { l: '수동 조치 필요', c: 'warning' }, FAILED: { l: '실패', c: 'error' }, WAIT: { l: '대기', c: 'default' },
}
// 적용한 뒤에는 '확인'이 아니라 '그대로 둔' 결과다
const itemMap = (mode: string) => mode === 'preview' ? ITEM : { ...ITEM, INUSE: { l: '사용 중이라 그대로 둠', c: 'magenta' } }
const order = (m: Record<string, any>) => (a: string, b: string) => Object.keys(m).indexOf(a) - Object.keys(m).indexOf(b)

function CountTags({ c, map }: { c: Record<string, number>; map: Record<string, { l: string; c: string }> }) {
  const keys = Object.keys(c || {}).filter((k) => c[k]).sort(order(map))
  return <Space size={4} wrap>{keys.length ? keys.map((k) => <Tag key={k} color={map[k]?.c} style={{ margin: 0 }}>{map[k]?.l || k} {c[k]}</Tag>) : '-'}</Space>
}

function Verdict({ v }: { v: string }) {
  return v ? <Tag color={STATUS[v]?.color} style={{ margin: 0 }}>{STATUS[v]?.label || v}</Tag> : <>-</>
}

function VerdictCounts({ c }: { c: Record<string, number> }) {
  const keys = STATUS_ORDER.filter((k) => c?.[k])
  return <Space size={4} wrap>{keys.length ? keys.map((k) => <Tag key={k} color={STATUS[k].color} style={{ margin: 0 }}>{STATUS[k].label} {c[k]}</Tag>) : '-'}</Space>
}

function JobStatus({ j }: { j: any }) {
  if (j.status === 'running') {
    const total = Object.values(j.runs_count).reduce((a: number, b: any) => a + b, 0) as number
    const left = (j.runs_count.pending || 0) + (j.runs_count.running || 0)
    return <Progress size="small" style={{ width: 90, margin: 0 }} percent={total ? Math.round((total - left) * 100 / total) : 0} />
  }
  return j.status === 'done' ? <Tag color="success">완료</Tag> : <Tag>중단됨</Tag>
}

export default function FixesPage() {
  const [sp, setSp] = useSearchParams()
  const [rows, setRows] = useState<any>({ items: [], total: 0 })
  const [page, setPage] = useState(1)
  const [mode, setMode] = useState('')
  const id = Number(sp.get('id')) || null
  const open = (n: number | null) => setSp(n ? { id: String(n) } : {})
  const load = () => api(`/api/fixes?page=${page}&mode=${mode}`).then(setRows).catch(() => {})
  useEffect(() => { load(); const t = setInterval(load, 5000); return () => clearInterval(t) }, [page, mode, id])
  return (
    <>
      <div className="page-title"><h2>자동 조치</h2></div>
      <Alert type="info" showIcon style={{ marginBottom: 12 }}
        message="점검 결과에서 취약·수동점검 항목을 고르고 [자동 조치]를 누르면 시작됩니다."
        description={<>미리보기로 바뀔 내용을 확인한 뒤 적용하고, 적용이 끝나면 자동으로 다시 점검합니다. 바꾸기 전 내용은 각 서버에 보관되어 되돌릴 수 있습니다. <Link to="/results?status=FAIL">취약 항목 보기</Link></>} />
      <Space style={{ marginBottom: 12 }}>
        <Select style={{ width: 130 }} value={mode} onChange={(v) => { setPage(1); setMode(v) }}
          options={[{ value: '', label: '전체 단계' }, ...Object.entries(MODE).map(([v, m]) => ({ value: v, label: m.l }))]} />
        <Typography.Text type="secondary">{rows.total}건</Typography.Text>
      </Space>
      <Table<any> tableLayout="fixed" size="small" rowKey="id" scroll={{ x: 1180 }} dataSource={rows.items}
        pagination={{ current: page, total: rows.total, pageSize: 30, showSizeChanger: false, onChange: setPage }}
        onRow={(r) => ({ onClick: () => open(r.id), style: { cursor: 'pointer' } })}
        columns={[
          { title: '#', dataIndex: 'id', width: 60 },
          { title: '단계', dataIndex: 'mode', width: 90, render: (v) => <Tag color={MODE[v]?.c}>{MODE[v]?.l}</Tag> },
          { title: '이름', dataIndex: 'name', align: 'left', width: 230, render: renderName },
          { title: '상태', width: 110, render: (_, r) => <JobStatus j={r} /> },
          { title: '서버', dataIndex: 'runs_count', width: 200, render: (v) => <CountTags c={v} map={RUN} /> },
          { title: '항목', dataIndex: 'items_count', render: (v, r) => r.mode === 'rollback' ? '-' : <CountTags c={v} map={itemMap(r.mode)} /> },
          { title: '실행자', dataIndex: 'created_by', width: 100, render: renderName },
          { title: '시작', dataIndex: 'created_at', width: 160, render: fmt },
        ]} />
      <FixDetail id={id} onOpen={open} />
    </>
  )
}

function FixDetail({ id, onOpen }: { id: number | null; onOpen: (n: number | null) => void }) {
  const { message } = App.useApp()
  const [d, setD] = useState<any>(null)
  const [tick, setTick] = useState(0)
  const [sel, setSel] = useState<Key[]>([])
  const [ask, setAsk] = useState<{ mode: 'apply' | 'rollback'; ids: number[] | null } | null>(null)
  const [run, setRun] = useState<number | null>(null)
  const [verify, setVerify] = useState<any>(null)
  const [tab, setTab] = useState('r')
  useEffect(() => { setD(null); setSel([]); setVerify(null); setTab('r') }, [id])
  useEffect(() => {
    if (!id) return
    let stop = false
    let timer: any
    const load = async () => {
      try {
        const x = await api(`/api/fixes/${id}`)
        const v = x.verify_job_id ? await api(`/api/scans/${x.verify_job_id}`).catch(() => null) : null
        if (stop) return
        setD(x); setVerify(v)
        if (x.status === 'running' || ['queued', 'running'].includes(v?.status)) timer = setTimeout(load, 3000)
      } catch (e: any) { if (!stop) message.error(e.message) }
    }
    load()
    return () => { stop = true; clearTimeout(timer) }
  }, [id, tick])

  const undecided = d?.mode === 'preview' ? d.runs.reduce((a: number, r: any) => a + r.undecided, 0) : 0
  const inuse = d?.mode === 'preview' ? d.items_count.INUSE || 0 : 0
  const eligible: any[] = d?.runs.filter((r: any) => r.eligible) || []
  const next = d?.mode === 'preview' ? 'apply' : d?.mode === 'apply' ? 'rollback' : null
  const nextLabel = next === 'apply' ? '적용' : '되돌리기'
  const verifying = ['queued', 'running'].includes(verify?.status)
  const cancel = async () => { await api(`/api/fixes/${id}/cancel`, { method: 'POST' }); message.success('아직 시작하지 않은 서버를 멈춥니다'); setTick(tick + 1) }

  return (
    <Drawer open={!!id} onClose={() => onOpen(null)} width={1120} title={d ? <NameText value={`#${d.id} ${d.name}`} /> : '자동 조치'}
      extra={d && <Space>
        <Button icon={<ReloadOutlined />} onClick={() => setTick(tick + 1)}>새로 고침</Button>
        {d.status === 'running' && <Button icon={<StopOutlined />} onClick={cancel}>중단</Button>}
        {next && d.status !== 'running' && <Button type="primary" danger={next === 'apply'} disabled={!eligible.length}
          icon={next === 'apply' ? <ThunderboltOutlined /> : <RollbackOutlined />}
          onClick={() => setAsk({ mode: next, ids: null })}>전체 {nextLabel} ({eligible.length}건)…</Button>}
      </Space>}>
      {d && <>
        <Steps size="small" style={{ marginBottom: 16 }} current={['preview', 'apply', 'rollback'].indexOf(d.mode)}
          items={[
            { title: '미리보기', description: d.mode === 'preview' ? '지금 보는 작업' : d.mode === 'apply' ? <a onClick={() => onOpen(d.source_id)}>#{d.source_id}</a> : undefined },
            { title: '적용', description: d.mode === 'apply' ? '지금 보는 작업' : d.mode === 'preview' ? <NextLinks list={d.next} onOpen={onOpen} /> : <a onClick={() => onOpen(d.source_id)}>#{d.source_id}</a> },
            { title: '되돌리기 (필요할 때)', description: d.mode === 'rollback' ? '지금 보는 작업' : d.mode === 'apply' ? <NextLinks list={d.next} onOpen={onOpen} /> : undefined },
          ]} />
        {d.expired && <Alert type="warning" showIcon style={{ marginBottom: 12 }} message="미리보기를 한 지 24시간이 지나 적용할 수 없습니다. 점검 결과에서 다시 미리보기를 하세요." />}
        {undecided > 0 && d.status !== 'running' && !d.expired && <Alert type="warning" showIcon style={{ marginBottom: 12 }}
          message={`쓰고 있는 흔적이 있는 항목 ${undecided}건은 사용 여부를 정해야 합니다. 정하지 않으면 그대로 둡니다.`}
          action={<Button size="small" onClick={() => setTab('u')}>확인하기</Button>} />}
        {d.mode === 'preview' && d.status !== 'running' && !d.expired && eligible.length > 0 && <Alert type="info" showIcon style={{ marginBottom: 12 }}
          message="아직 서버에서 바뀐 것은 없습니다. 서버를 눌러 바뀔 내용을 확인하고, 시험 서버를 먼저 골라 적용해 보세요." />}
        <Descriptions size="small" column={2} bordered items={[
          { label: '단계', children: <><Tag color={MODE[d.mode].c}>{MODE[d.mode].l}</Tag><JobStatus j={d} /></> },
          { label: '서버', children: <CountTags c={d.runs_count} map={RUN} /> },
          { label: '실행자', children: d.created_by },
          { label: '시간', children: `${fmt(d.created_at)} ~ ${d.finished_at ? fmt(d.finished_at) : '실행 중'}` },
          ...(d.reason ? [{ label: '사유', children: d.reason, span: 2 }] : []),
          ...(d.verify_job_id ? [{ label: '재점검', span: 2, children: <Space>
            {verifying ? <Tag color="processing">점검 중</Tag> : <Tag color={verify?.status === 'done' ? 'success' : 'default'}>{verify?.status === 'done' ? '완료' : '끝남'}</Tag>}
            <Link to={`/results?job_id=${d.verify_job_id}`}>재점검 결과 보기</Link></Space> }] : []),
        ]} />
        <Tabs style={{ marginTop: 12 }} activeKey={tab} onChange={setTab} items={[
          { key: 'r', label: '서버별', children: <>
            {next && <SelectionBar count={sel.length} total={eligible.length} unit="건" onClear={() => setSel([])} onSelectAll={() => setSel(eligible.map((r) => r.id))}>
              <Button type="primary" danger={next === 'apply'} onClick={() => setAsk({ mode: next, ids: sel as number[] })}>선택 {sel.length}건 {nextLabel}…</Button>
            </SelectionBar>}
            <Table<any> tableLayout="fixed" size="small" rowKey="id" dataSource={d.runs} scroll={{ x: 1000 }}
              pagination={{ defaultPageSize: 50, showSizeChanger: true, pageSizeOptions: [50, 100, 200], showTotal: (n) => `${n}건` }}
              rowSelection={next && d.status !== 'running' ? { selectedRowKeys: sel, onChange: setSel, preserveSelectedRowKeys: true, getCheckboxProps: (r) => ({ disabled: !r.eligible }) } : undefined}
              onRow={(r) => ({ onClick: () => setRun(r.id), style: { cursor: 'pointer' } })}
              columns={[
                { title: '서버', dataIndex: 'target_name', align: 'left', width: 240, sorter: (a, b) => a.target_name.localeCompare(b.target_name),
                  render: (v, r) => <div className="cell-line"><NameText value={v} /><Typography.Text type="secondary">{r.target_ip}</Typography.Text></div> },
                { title: '팩', dataIndex: 'pack_key', width: 125, render: renderName },
                { title: '상태', dataIndex: 'status', width: 90, sorter: (a, b) => order(RUN)(a.status, b.status), render: (v) => <Tag color={RUN[v]?.c}>{RUN[v]?.l || v}</Tag> },
                ...(d.mode !== 'rollback' ? [{ title: '항목', dataIndex: 'counts', width: 250, render: (v: any) => <CountTags c={v} map={itemMap(d.mode)} /> }] : []),
                ...(d.mode === 'apply' && d.verify_job_id && !verifying ? [{ title: '재점검 양호', dataIndex: 'passed', width: 100,
                  render: (v: number, r: any) => `${v} / ${Object.values(r.counts).reduce((a: number, b: any) => a + b, 0)}` }] : []),
                { title: '메시지', dataIndex: 'message', align: 'left', ellipsis: true, render: (v, r) => r.later ? <span>나중에 적용한 <a onClick={(e) => { e.stopPropagation(); onOpen(r.later) }}>#{r.later}</a> 을 먼저 되돌려야 합니다</span> : v || '-' },
              ]} />
          </> },
          ...(d.mode !== 'rollback' ? [{ key: 'i', label: '항목별', children: <ItemTable d={d} verifying={verifying} onRun={setRun} /> }] : []),
          ...(inuse && d.status !== 'running' ? [{ key: 'u', label: `사용 여부 확인 (${inuse})`, children: <Usage jid={d.id} expired={d.expired} onRun={setRun} onChange={() => setTick(tick + 1)} /> }] : []),
        ]} />
      </>}
      {ask && d && <AskModal ask={ask} d={d} runs={ask.ids ? eligible.filter((r) => ask.ids!.includes(r.id)) : eligible}
        onClose={(n) => { setAsk(null); if (n) onOpen(n) }} />}
      <RunDrawer id={run} onClose={() => setRun(null)} />
    </Drawer>
  )
}

/** 쓰는 흔적이 있는 항목: 근거를 보고 서버별로 그대로 둘지 조치할지 정한다 */
function Usage({ jid, expired, onRun, onChange }: { jid: number; expired: boolean; onRun: (id: number) => void; onChange: () => void }) {
  const { message, modal } = App.useApp()
  const [rows, setRows] = useState<any[] | null>(null)
  const [sel, setSel] = useState<Key[]>([])
  const [code, setCode] = useState('')
  const [dec, setDec] = useState('')
  const [q, setQ] = useState('')
  const load = () => api(`/api/fixes/${jid}/usage`).then(setRows)
  useEffect(() => { load() }, [jid])
  const codes = [...new Map((rows || []).map((r) => [r.code, `${r.code} ${r.title}`])).entries()]
  const pq = parseQuery(q)
  const list = (rows || []).filter((r) => (!code || r.code === code) && (!dec || (r.decision || 'none') === dec)
    && matchQuery(pq, `${r.target_name} ${r.code} ${r.title} ${r.evidence}`))
  const open = list.filter((r) => !r.locked)
  const save = async (ids: number[], decision: string) => {
    try { await api(`/api/fixes/${jid}/decide`, { body: { ids, decision } }); setSel([]); await load(); onChange() }
    catch (e: any) { message.error(e.message) }
  }
  const decide = (ids: number[], decision: string) => {
    if (decision !== 'fix') return save(ids, decision)
    const picked = (rows || []).filter((r) => ids.includes(r.id))
    const impacts = [...new Map(picked.map((r) => [r.code, r])).values()]
    modal.confirm({
      title: `${ids.length}건을 쓰지 않는 것으로 확인할까요?`, okText: '사용 안 함', width: 560,
      content: <><p>적용할 때 이 항목도 함께 조치합니다. 적용하기 전에는 언제든 바꿀 수 있습니다.</p>
        <ul style={{ paddingLeft: 18, maxHeight: 220, overflow: 'auto' }}>{impacts.map((r) => <li key={r.code}><b>{r.code} {r.title}</b><br />{picked.length === 1 ? r.evidence : r.impact}</li>)}</ul></>,
      onOk: () => save(ids, 'fix'),
    })
  }
  const DEC = [{ value: 'keep', label: '사용 중' }, { value: 'fix', label: '사용 안 함' }]
  return (
    <>
      <Space wrap style={{ marginBottom: 12 }}>
        <Select style={{ width: 260 }} value={code} onChange={setCode} options={[{ value: '', label: '전체 항목' }, ...codes.map(([value, label]) => ({ value, label }))]} />
        <Select style={{ width: 170 }} value={dec} onChange={setDec} options={[{ value: '', label: '전체 결정' }, { value: 'none', label: '아직 안 정함' }, ...DEC]} />
        <Input.Search allowClear placeholder="서버·근거 검색" style={{ width: 220 }} onSearch={setQ} />
        <Typography.Text type="secondary">{list.length}건</Typography.Text>
      </Space>
      <SelectionBar count={sel.length} total={open.length} unit="건" onClear={() => setSel([])} onSelectAll={() => setSel(open.map((r) => r.id))}>
        <Button onClick={() => decide(sel as number[], 'keep')}>사용 중 (그대로 둠)</Button>
        <Button danger onClick={() => decide(sel as number[], 'fix')}>사용 안 함 (조치)…</Button>
      </SelectionBar>
      <Typography.Paragraph type="secondary" style={{ marginBottom: 8 }}>[사용 중]은 그대로 두고, [사용 안 함]은 적용할 때 조치합니다.</Typography.Paragraph>
      <Table<any> tableLayout="fixed" size="small" rowKey="id" loading={!rows} dataSource={list} scroll={{ x: 1000 }}
        pagination={{ defaultPageSize: 50, showSizeChanger: true, pageSizeOptions: [50, 100, 200] }}
        rowSelection={expired ? undefined : { selectedRowKeys: sel, onChange: setSel, preserveSelectedRowKeys: true, getCheckboxProps: (r) => ({ disabled: r.locked }) }}
        columns={[
          { title: '서버', dataIndex: 'target_name', align: 'left', width: 170, render: renderName },
          { title: '항목', align: 'left', width: 220, render: (_, r) => <NameText value={`${r.code} ${r.title}`} /> },
          { title: '쓰고 있다고 본 근거', dataIndex: 'evidence', align: 'left', render: (v, r) => <>{v}<br /><a onClick={() => onRun(r.run_id)}>바뀔 내용 보기</a></> },
          { title: '결정', width: 200, render: (_, r) => <>
            <Radio.Group size="small" optionType="button" buttonStyle="solid" disabled={r.locked || expired} value={r.decision || undefined}
              onChange={(e) => decide([r.id], e.target.value)} options={DEC} />
            {r.decision && <div><Typography.Text type="secondary" style={{ fontSize: 12 }}>{r.decided_by}{r.locked ? ' · 적용함' : <> · <a onClick={() => decide([r.id], '')}>결정 취소</a></>}</Typography.Text></div>}
          </> },
        ]} />
    </>
  )
}

function NextLinks({ list, onOpen }: { list: any[]; onOpen: (n: number) => void }) {
  if (!list?.length) return <>아직 안 함</>
  return <Space size={6} wrap>{list.map((n) => <a key={n.id} onClick={() => onOpen(n.id)}>#{n.id}</a>)}</Space>
}

function ItemTable({ d, verifying, onRun }: { d: any; verifying: boolean; onRun: (id: number) => void }) {
  return (
    <Table<any> tableLayout="fixed" size="small" rowKey="key" dataSource={d.items} pagination={false} scroll={{ x: 1000 }}
      expandable={{ expandRowByClick: true, expandedRowRender: (r) => <ItemServers mode={d.mode} jid={d.id} item={r} onRun={onRun} stamp={`${d.status}${verifying}`} /> }}
      columns={[
        { title: '코드', dataIndex: 'code', width: 90 },
        { title: '항목', dataIndex: 'title', align: 'left', render: renderName },
        { title: '위험도', dataIndex: 'risk', width: 80, render: (v) => <RiskTag v={v} /> },
        { title: '결과', dataIndex: 'status', width: 250, render: (v) => <CountTags c={v} map={itemMap(d.mode)} /> },
        { title: '조치 전', dataIndex: 'before', width: 160, render: (v) => <VerdictCounts c={v} /> },
        ...(d.mode === 'apply' ? [{ title: '재점검', dataIndex: 'after', width: 200, render: (v: any) => <VerdictCounts c={v} /> }] : []),
      ]} />
  )
}

function ItemServers({ mode, jid, item, onRun, stamp }: { mode: string; jid: number; item: any; onRun: (id: number) => void; stamp: string }) {
  const [rows, setRows] = useState<any[] | null>(null)
  useEffect(() => { api(`/api/fixes/${jid}/item?` + new URLSearchParams({ pack_key: item.pack_key, code: item.code })).then(setRows) }, [jid, item.key, stamp])
  return (
    <>
      {item.impact && <Typography.Paragraph type="secondary" style={{ marginBottom: 8 }}>{item.impact}</Typography.Paragraph>}
      <Table<any> tableLayout="fixed" size="small" rowKey="run_id" loading={!rows} dataSource={rows || []} pagination={{ pageSize: 20, hideOnSinglePage: true }}
        onRow={(r) => ({ onClick: () => onRun(r.run_id), style: { cursor: 'pointer' } })}
        columns={[
          { title: '서버', dataIndex: 'target_name', align: 'left', width: 220, render: renderName },
          { title: '결과', dataIndex: 'status', width: 170, render: (v) => <Tag color={ITEM[v]?.c}>{itemMap(mode)[v]?.l || v}</Tag> },
          { title: '조치 전 → 재점검', width: 170, render: (_, r) => <Space size={4}><Verdict v={r.before} />→<Verdict v={r.after} /></Space> },
          { title: '메시지', dataIndex: 'message', align: 'left', render: (v) => v || '-' },
        ]} />
    </>
  )
}

function AskModal({ ask, d, runs, onClose }: { ask: { mode: 'apply' | 'rollback'; ids: number[] | null }; d: any; runs: any[]; onClose: (n?: number) => void }) {
  const { message } = App.useApp()
  const [reason, setReason] = useState('')
  const [busy, setBusy] = useState(false)
  const apply = ask.mode === 'apply'
  const servers = new Set(runs.map((r) => r.target_id)).size
  const left = apply ? runs.reduce((a, r) => a + r.undecided, 0) : 0
  const risky = d.items.filter((i: any) => i.risk === '높음' && i.status.PLANNED)
  const go = async () => {
    if (!reason.trim()) { message.error('사유를 입력하세요'); return }
    setBusy(true)
    try {
      const r = await api(`/api/fixes/${d.id}/${ask.mode}`, { body: { reason, run_ids: runs.map((x) => x.id) } })
      message.success(apply ? '적용을 시작했습니다' : '되돌리기를 시작했습니다'); onClose(r.id)
    } catch (e: any) { message.error(e.message) } finally { setBusy(false) }
  }
  return (
    <Modal open onCancel={() => onClose()} onOk={go} confirmLoading={busy} width={640} okText={apply ? `${servers}대에 적용` : `${servers}대 되돌리기`}
      okButtonProps={{ danger: apply }} title={apply ? `서버 ${servers}대의 설정을 바꿀까요?` : `서버 ${servers}대를 조치 전으로 되돌릴까요?`}>
      <Typography.Paragraph>{apply
        ? '미리보기에서 확인한 내용을 그대로 적용합니다. 바꾸기 전 내용을 서버에 보관한 뒤 진행하고, 끝나면 자동으로 다시 점검합니다.'
        : '이 작업에서 바꾼 설정을 모두 되돌립니다. 그 뒤에 다른 사람이 고친 파일은 덮어쓰지 않고 실패로 알려 줍니다.'}</Typography.Paragraph>
      {left > 0 && <Alert type="info" showIcon style={{ marginBottom: 12 }} message={`사용 여부를 정하지 않은 ${left}건은 조치하지 않고 그대로 둡니다. 적용한 뒤에는 새로 미리보기를 해야 정할 수 있습니다.`} />}
      {apply && risky.length > 0 && <Alert type="warning" showIcon style={{ marginBottom: 12 }} message={`위험도가 높은 항목 ${risky.length}개가 들어 있습니다`}
        description={<ul style={{ margin: 0, paddingLeft: 18, maxHeight: 220, overflow: 'auto' }}>{risky.map((i: any) => <li key={i.key}><b>{i.code} {i.title}</b><br />{i.impact}</li>)}</ul>} />}
      <Typography.Text>사유 (필수)</Typography.Text>
      <Input.TextArea rows={2} maxLength={500} value={reason} onChange={(e) => setReason(e.target.value)} style={{ marginTop: 4 }}
        placeholder={apply ? '예: 2026 하반기 취약점 조치' : '예: 업무 프로그램 접속 오류로 원복'} />
    </Modal>
  )
}

function RunDrawer({ id, onClose }: { id: number | null; onClose: () => void }) {
  const [r, setR] = useState<any>(null)
  useEffect(() => { setR(null); if (id) api(`/api/fixes/runs/${id}`).then(setR) }, [id])
  const pre = { maxHeight: 520, overflow: 'auto', fontSize: 12, margin: 0 } as const
  return (
    <Drawer open={!!id} onClose={onClose} width={960} title={r ? <NameText value={`${r.target_name} · ${MODE[r.mode].l}`} /> : '서버 결과'}>
      {r && <>
        <Space wrap style={{ marginBottom: 12 }}>
          <Tag color={RUN[r.status]?.c}>{RUN[r.status]?.l}</Tag>
          {r.message && <Typography.Text>{r.message}</Typography.Text>}
          {r.mode !== 'preview' && <Typography.Text type="secondary">서버의 백업 위치 <Typography.Text code copyable>{r.backup}</Typography.Text></Typography.Text>}
        </Space>
        <Tabs items={[
          ...(r.mode !== 'rollback' ? [{ key: 'i', label: r.mode === 'preview' ? '바뀔 내용' : '바뀐 내용', children: <Collapse
            defaultActiveKey={r.items.filter((i: any) => ['PLANNED', 'CHANGED', 'INUSE', 'FAILED'].includes(i.status)).slice(0, 30).map((i: any) => i.code)}
            items={r.items.map((i: any) => ({ key: i.code, label: <Space wrap><Tag color={ITEM[i.status]?.c}>{itemMap(r.mode)[i.status]?.l}</Tag><b>{i.code}</b>{i.title}{i.decision && <Tag>{i.decision === 'fix' ? '사용 안 함으로 확인' : '사용 중으로 확인'} · {i.decided_by}</Tag>}</Space>,
              extra: i.after ? <Space size={4}><Verdict v={i.before} />→<Verdict v={i.after} /></Space> : undefined,
              children: <>{i.message && <Typography.Paragraph>{i.message}</Typography.Paragraph>}<Diff text={i.output} /></> }))} /> }] : []),
          { key: 'o', label: '전체 출력', children: <><pre className="evidence" style={pre}>{r.stdout || '(출력 없음)'}</pre>
            {r.stderr && <><Typography.Text type="danger">stderr</Typography.Text><pre className="evidence" style={pre}>{r.stderr}</pre></>}</> },
          { key: 's', label: '실행 스크립트', children: <pre className="evidence" style={pre}>{r.script}</pre> },
        ]} />
      </>}
    </Drawer>
  )
}

/** 스크립트 출력에서 지운 줄(-)과 넣은 줄(+)을 색으로 구분 */
function Diff({ text }: { text: string }) {
  if (!text) return <Typography.Text type="secondary">출력이 없습니다</Typography.Text>
  return <pre className="evidence" style={{ margin: 0, fontSize: 12 }}>{text.split('\n').map((l, i) => {
    const t = l.trimStart()
    const cls = t.startsWith('+ ') ? 'diff-add' : t.startsWith('- ') ? 'diff-del' : undefined
    return <div key={i} className={cls}>{l || ' '}</div>
  })}</pre>
}
