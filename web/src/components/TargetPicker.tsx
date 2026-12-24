import NameText, { renderName } from './NameText'
// 서버가 많을 때(수백 대) 쓰는 서버 선택기.
// 값은 서버 id 배열이고 빈 배열이 "전체" (AllSelect·서버 API 와 동일).
// 창에서 검색·그룹·OS·접속 방식·상태로 거른 뒤 "검색 결과 전체 선택", IP/이름 목록 붙여넣기로 한 번에 고른다.
import { useMemo, useState } from 'react'
import { Alert, Button, Checkbox, Input, Modal, Radio, Select, Space, Table, Tag, Typography } from 'antd'
import { CloudServerOutlined } from '@ant-design/icons'
import SearchHelp from './SearchHelp'
import { matchQuery, parseQuery } from '../search'

const CONN: Record<string, string> = { agent: '에이전트', ssh: 'SSH', winrm: 'WinRM', network: '네트워크 장비' }
const STATUS: Record<string, { c: string; l: string }> = {
  online: { c: 'success', l: '온라인' }, offline: { c: 'default', l: '오프라인' }, agentless: { c: 'blue', l: '에이전트리스' },
  waiting: { c: 'warning', l: '설치 대기' },
}
const osOf = (t: any) => (t.os_family || t.platform || '-').toString()
const textOf = (t: any) => `${t.name} ${t.ip || ''} ${t.hostname || ''} ${t.os_name || ''} ${t.os_version || ''} ${t.group_name || ''} ${t.manager_name || ''} ${t.owner_name || ''} ${CONN[t.connection] || ''} ${(t.tags || []).join(' ')} ${t.description || ''}`

export default function TargetPicker({ value, onChange, targets, allLabel = '전체 서버', title = '서버 선택', emptyMeansAll = true }: {
  value?: number[]; onChange?: (v: number[]) => void; targets: any[]; allLabel?: string; title?: string
  emptyMeansAll?: boolean  // true: "전체 서버 / 직접 선택" 중 고름 (빈 값 = 전체). false: 반드시 직접 골라야 함 (점검 실행·배포)
}) {
  const [open, setOpen] = useState(false)
  const [direct, setDirect] = useState(false)  // "직접 선택"을 눌렀지만 아직 고르지 않은 상태
  const sel = value || []
  const byId = useMemo(() => new Map(targets.map((t) => [t.id, t])), [targets])
  const picked = sel.map((id) => byId.get(id)).filter(Boolean) as any[]
  const isDirect = !emptyMeansAll || sel.length > 0 || direct
  const summary = picked.length > 0 && (
    <div style={{ marginTop: 8, display: 'flex', flexWrap: 'wrap', gap: 6, alignItems: 'center' }}>
      {picked.slice(0, 8).map((t) => <Tag key={t.id} className="picked-server" closable style={{ marginInlineEnd: 0 }}
        onClose={(e) => { e.preventDefault(); onChange?.(sel.filter((x) => x !== t.id)) }}><NameText value={t.name} /></Tag>)}
      {picked.length > 8 && <Typography.Text type="secondary">외 {picked.length - 8}대</Typography.Text>}
    </div>
  )
  return (
    <div>
      <Space wrap>
        {emptyMeansAll && <Radio.Group optionType="button" buttonStyle="solid" value={isDirect ? 'direct' : 'all'}
          onChange={(e) => { if (e.target.value === 'all') { setDirect(false); onChange?.([]) } else { setDirect(true); setOpen(true) } }}
          options={[{ value: 'all', label: `${allLabel} (${targets.length}대)` }, { value: 'direct', label: '직접 선택' }]} />}
        {isDirect && <Button icon={<CloudServerOutlined />} onClick={() => setOpen(true)}>{sel.length ? '선택 변경…' : `${title}…`}</Button>}
        {isDirect && <Typography.Text type={sel.length ? undefined : 'secondary'}>
          {sel.length ? <><b>{sel.length}</b>대 선택됨</> : '아직 고른 서버가 없습니다'}
        </Typography.Text>}
      </Space>
      {summary}
      {open && <PickerModal targets={targets} initial={sel} title={title}
        onClose={() => { setOpen(false); if (!sel.length) setDirect(false) }}
        onOk={(v) => { onChange?.(v); setOpen(false); setDirect(v.length > 0) }} />}
    </div>
  )
}

function PickerModal({ targets, initial, title, onClose, onOk }: {
  targets: any[]; initial: number[]; title: string; onClose: () => void; onOk: (v: number[]) => void
}) {
  const [sel, setSel] = useState<Set<number>>(new Set(initial))
  const [q, setQ] = useState('')
  const [group, setGroup] = useState<any>('')
  const [os, setOs] = useState('')
  const [conn, setConn] = useState('')
  const [status, setStatus] = useState('')
  const [onlySel, setOnlySel] = useState(false)
  const [paste, setPaste] = useState<string | null>(null)
  const [pasteMiss, setPasteMiss] = useState<string[]>([])

  const groups = useMemo(() => {
    const m = new Map<any, string>()
    targets.forEach((t) => m.set(t.group_id ?? 0, t.group_name || '그룹 없음'))
    return [...m.entries()].sort((a, b) => a[1].localeCompare(b[1]))
  }, [targets])
  const oses = useMemo(() => [...new Set(targets.map(osOf))].sort(), [targets])
  const statusOf = (t: any) => t.status === 'online' ? 'online' : t.status === 'agentless' ? 'agentless' : t.status === 'waiting' ? 'waiting' : 'offline'

  const rows = useMemo(() => {
    const pq = parseQuery(q)
    return targets.filter((t) => (group === '' || (t.group_id ?? 0) === group) && (!os || osOf(t) === os)
      && (!conn || t.connection === conn) && (!status || statusOf(t) === status)
      && (!onlySel || sel.has(t.id)) && matchQuery(pq, textOf(t)))
  }, [targets, q, group, os, conn, status, onlySel, sel])

  const addRows = (ids: number[]) => setSel((s) => new Set([...s, ...ids]))
  const removeRows = (ids: number[]) => setSel((s) => { const n = new Set(s); ids.forEach((i) => n.delete(i)); return n })
  const filteredSelected = rows.filter((r) => sel.has(r.id)).length

  const applyPaste = () => {
    const keys = (paste || '').split(/[\s,;]+/).map((x) => x.trim().toLowerCase()).filter(Boolean)
    const idx = new Map<string, number[]>()
    targets.forEach((t) => [t.ip, t.hostname, t.name].forEach((k) => {
      if (k) { const key = String(k).toLowerCase(); idx.set(key, [...(idx.get(key) || []), t.id]) }
    }))
    const hit: number[] = []; const miss: string[] = []
    keys.forEach((k) => { const ids = idx.get(k); if (ids) hit.push(...ids); else miss.push(k) })
    addRows(hit); setPasteMiss(miss); setPaste(null)
  }

  return (
    <Modal centered className="target-picker" open title={title} width={1100} style={{ maxWidth: '96vw' }} onCancel={onClose} destroyOnHidden
      footer={<div style={{ display: 'flex', alignItems: 'center', gap: 12, flexWrap: 'wrap' }}>
        <Typography.Text>선택 <b>{sel.size}</b>대</Typography.Text>
        {sel.size > 0 && <a onClick={() => setSel(new Set())}>선택 해제</a>}
        {sel.size === 0 && <Typography.Text type="secondary">표의 체크박스로 서버를 고르세요 (맨 위 체크박스 = 검색 결과 전체)</Typography.Text>}
        <Space style={{ marginLeft: 'auto' }}>
          <Button onClick={onClose}>취소</Button>
          <Button type="primary" disabled={!sel.size} onClick={() => onOk([...sel])}>{sel.size ? `${sel.size}대 선택` : '확인'}</Button>
        </Space>
      </div>}>
      <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap', alignItems: 'center', marginBottom: 8 }}>
        <Input.Search allowClear placeholder="이름·IP·OS·관리자 검색" style={{ width: 240 }} onSearch={setQ} onChange={(e) => setQ(e.target.value)} />
        <SearchHelp fields="이름, IP, 호스트명, OS, 그룹, 관리자, 관리책임자, 접속 방식, 태그, 설명" />
        <Select style={{ width: 150 }} value={group} onChange={setGroup} showSearch optionFilterProp="label"
          options={[{ value: '', label: '전체 그룹' }, ...groups.map(([v, l]) => ({ value: v, label: l }))]} />
        <Select style={{ width: 130 }} value={os} onChange={setOs} options={[{ value: '', label: '전체 OS' }, ...oses.map((o) => ({ value: o, label: o }))]} />
        <Select style={{ width: 140 }} value={conn} onChange={setConn}
          options={[{ value: '', label: '전체 접속 방식' }, ...Object.entries(CONN).map(([v, l]) => ({ value: v, label: l }))]} />
        <Select style={{ width: 130 }} value={status} onChange={setStatus}
          options={[{ value: '', label: '전체 상태' }, ...Object.entries(STATUS).map(([v, s]) => ({ value: v, label: s.l }))]} />
      </div>
      <div style={{ display: 'flex', gap: 12, flexWrap: 'wrap', alignItems: 'center', marginBottom: 8 }}>
        <Typography.Text type="secondary">검색 결과 <b>{rows.length}</b>대{filteredSelected ? ` (이 중 ${filteredSelected}대 선택됨)` : ''}</Typography.Text>
        <Checkbox checked={onlySel} onChange={(e) => setOnlySel(e.target.checked)}>선택한 것만 보기</Checkbox>
        <Button size="small" style={{ marginLeft: 'auto' }} onClick={() => setPaste('')}>IP·이름 목록 붙여넣기</Button>
      </div>
      {pasteMiss.length > 0 && <Alert type="warning" showIcon closable onClose={() => setPasteMiss([])} style={{ marginBottom: 8 }}
        message={`목록에서 찾지 못한 ${pasteMiss.length}개: ${pasteMiss.slice(0, 20).join(', ')}${pasteMiss.length > 20 ? ' …' : ''}`} />}
      <Table<any> tableLayout="fixed" size="small" rowKey="id" dataSource={rows} pagination={false} virtual scroll={{ x: 1086, y: 380 }}
        rowSelection={{
          columnWidth: 48,
          selectedRowKeys: rows.filter((r) => sel.has(r.id)).map((r) => r.id),
          onSelect: (r, checked) => checked ? addRows([r.id]) : removeRows([r.id]),
          onSelectAll: (checked) => checked ? addRows(rows.map((r) => r.id)) : removeRows(rows.map((r) => r.id)),
        }}
        onRow={(r) => ({ onClick: () => sel.has(r.id) ? removeRows([r.id]) : addRows([r.id]), style: { cursor: 'pointer' } })}
        columns={[
          { title: '이름', dataIndex: 'name', align: 'left', render: renderName, width: 236, sorter: (a, b) => a.name.localeCompare(b.name) },
          { title: 'IP', dataIndex: 'ip', width: 130 },
          { title: '그룹', dataIndex: 'group_name', width: 130, render: (v) => renderName(v || '-') },
          { title: 'OS', width: 180, ellipsis: true, render: (_, t) => `${t.os_name || osOf(t)} ${t.os_version || ''}` },
          { title: '접속', dataIndex: 'connection', width: 110, render: (v) => CONN[v] || v },
          { title: '에이전트', dataIndex: 'agent_version', width: 130, ellipsis: true, render: (v) => v || '-' },
          { title: '상태', width: 110, render: (_, t) => { const s = STATUS[statusOf(t)]; return <Tag color={s.c}>{s.l}</Tag> } },
        ]} />
      <Modal open={paste !== null} title="IP·이름 목록 붙여넣기" onCancel={() => setPaste(null)} onOk={applyPaste} okText="선택에 추가">
        <Typography.Paragraph type="secondary">엑셀 등에서 복사한 IP, 호스트명 또는 서버 이름을 붙여 넣으세요. 줄바꿈·쉼표·공백으로 구분합니다.</Typography.Paragraph>
        <Input.TextArea rows={10} value={paste || ''} onChange={(e) => setPaste(e.target.value)} placeholder={'10.0.0.11\n10.0.0.12\nweb-01'} />
      </Modal>
    </Modal>
  )
}
