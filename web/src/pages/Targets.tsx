import NameText, { renderName } from '../components/NameText'
import { EditorDrawer, EditorModal } from '../components/Editor'
import { useEffect, useState } from 'react'
import { useNavigate } from 'react-router-dom'
import {
  App, Badge, Button, Checkbox, Descriptions, Dropdown, Form, Input, InputNumber, Modal, Popconfirm, Select, Space, Switch,
  Table, Tabs, Tag, Tooltip, Typography, Upload,
} from 'antd'
import {
  CheckOutlined, CloudSyncOutlined, CodeOutlined, DeleteOutlined, DownOutlined, EditOutlined, FileExcelOutlined, PlayCircleOutlined, PlusOutlined,
  ReloadOutlined, UploadOutlined,
} from '@ant-design/icons'
import { api, download, fmt } from '../api'
import { isAdmin, isMaster, useAuth } from '../auth'
import SearchHelp from '../components/SearchHelp'
import SelectionBar from '../components/SelectionBar'
import TargetPicker from '../components/TargetPicker'
import { matchQuery, parseQuery } from '../search'

const CONN: Record<string, string> = { agent: '에이전트', ssh: 'SSH', winrm: 'WinRM', network: '네트워크 장비' }
const OS_FAMILIES = ['linux', 'aix', 'solaris', 'hpux', 'windows']
// 네트워크 장비 종류 (점검 팩 선택 기준). 지금은 Cisco IOS/IOS-XE 점검 팩만 기본 제공
const NET_VENDORS = [
  { value: 'cisco_ios', label: 'Cisco IOS / IOS-XE (점검 팩 제공)' },
  { value: 'cisco_nxos', label: 'Cisco NX-OS (접속만, 점검 팩 별도 필요)' },
  { value: 'juniper_junos', label: 'Juniper Junos (접속만, 점검 팩 별도 필요)' },
  { value: 'generic', label: '기타' },
]
const connLabel = (r: any) => r.connection === 'network' ? `네트워크 (${(r.net_proto || 'ssh').toUpperCase()})` : CONN[r.connection]
const TELNET_WARN = 'Telnet 은 계정·비밀번호와 장비 설정이 암호화 없이 평문으로 전송됩니다. SSH 를 쓸 수 없는 장비에만 사용하세요.'

export default function Targets() {
  const { user } = useAuth()
  const items = [
    { key: 't', label: '서버 목록', children: <TargetList /> },
    isMaster(user) && { key: 'g', label: '서버 그룹', children: <Groups /> },
    isMaster(user) && { key: 'c', label: '접속 자격증명 (SSH/WinRM/장비)', children: <Credentials /> },
  ].filter(Boolean) as any[]
  return <><div className="page-title"><h2>대상 서버</h2></div><Tabs items={items} destroyOnHidden /></>
}

function TargetList() {
  const { user } = useAuth()
  const { message, modal } = App.useApp()
  const nav = useNavigate()
  const [rows, setRows] = useState<any[]>([])
  const [bundledVer, setBundledVer] = useState('')
  useEffect(() => { api('/api/agent/bundled').then((r) => setBundledVer(r.version)).catch(() => {}) }, [])
  const [groups, setGroups] = useState<any[]>([])
  const [creds, setCreds] = useState<any[]>([])
  const [edit, setEdit] = useState<any>(null)
  const [adding, setAdding] = useState<'' | 'server' | 'network'>('')
  const [importing, setImporting] = useState(false)
  const [bulk, setBulk] = useState(false)
  const [q, setQ] = useState('')
  const [sel, setSel] = useState<number[]>([])
  const [chip, setChip] = useState(() => new URLSearchParams(window.location.search).get('chip') || '')
  const [fGroup, setFGroup] = useState<any>('')
  const [fOs, setFOs] = useState('')
  const [fConn, setFConn] = useState('')
  const [pageSize, setPageSize] = useState(100)
  const admin = isAdmin(user)
  const master = isMaster(user)  // 서버 등록·승인·수정·삭제는 master 만 (API 도 거부)
  const load = () => api('/api/targets').then(setRows)
  // 그룹·자격증명은 다른 탭에서 바뀔 수 있으므로 설정 창을 열 때마다 새로 읽음
  const loadRefs = () => { api('/api/groups').then(setGroups); if (master) api('/api/credentials').then(setCreds) }
  const openEdit = (r: any) => { loadRefs(); setEdit(r) }
  useEffect(() => {
    load(); loadRefs()
    const t = setInterval(load, 15000)
    return () => clearInterval(t)
  }, [])

  const approve = async (id: number) => { await api(`/api/targets/${id}/approve`, { method: 'POST' }); message.success('승인했습니다'); load() }
  const test = async (id: number) => {
    const hide = message.loading('접속 확인 중...', 0)
    try {
      const r = await api(`/api/targets/${id}/test`, { method: 'POST' })
      modal[r.ok ? 'success' : 'error']({ title: r.ok ? '접속 성공' : '접속 실패', width: 640, content: <pre className="evidence">{r.output}</pre> })
      load()
    } finally { hide() }
  }
  const uninstall = (ids: number[]) => {
    const list = rows.filter((r) => ids.includes(r.id))
    const agents = list.filter((r) => r.connection === 'agent')
    modal.confirm({
      title: `에이전트 원격 삭제 (${agents.length}대)`, okText: '삭제', okButtonProps: { danger: true }, width: 560,
      content: <>
        <p>선택한 서버에서 에이전트 서비스와 파일을 삭제하고, 목록과 점검 결과도 함께 삭제합니다. 되돌릴 수 없습니다.</p>
        <p style={{ color: 'var(--scv-muted)' }}>{agents.map((r) => r.name).join(', ') || '(에이전트 서버 없음)'}</p>
        {list.length !== agents.length && <p style={{ color: 'var(--scv-muted)' }}>에이전트리스 서버 {list.length - agents.length}대는 제외됩니다.</p>}
        <p style={{ color: 'var(--scv-muted)' }}>오프라인 서버는 명령을 보낼 수 없어 건너뜁니다.</p>
      </>,
      onOk: async () => {
        const r = await api('/api/targets/uninstall', { body: { ids: agents.map((a) => a.id) } })
        const fails = r.results.filter((x: any) => !x.ok)
        const old = fails.filter((x: any) => x.old_agent).map((x: any) => x.id)
        if (old.length) modal.confirm({
          title: `삭제 ${r.ok}대 완료, ${fails.length}대 실패`, width: 640,
          content: <>
            <ul>{fails.map((x: any) => <li key={x.id}><b>{x.name}</b>: {x.message}</li>)}</ul>
            <p>이전 버전 {old.length}대를 지금 최신 버전으로 업데이트할까요? 업데이트 후 1분쯤 지나 재접속되면 다시 삭제하세요.</p>
          </>,
          okText: `${old.length}대 업데이트`, cancelText: '닫기', onOk: () => updateAgents(old, true),
        })
        else if (fails.length) modal.warning({ title: `삭제 ${r.ok}대 완료, ${fails.length}대 실패`, width: 600,
          content: <ul>{fails.map((x: any) => <li key={x.id}><b>{x.name}</b>: {x.message}</li>)}</ul> })
        else message.success(`${r.ok}대의 에이전트를 삭제했습니다`)
        setSel([]); setEdit(null); load()
      },
    })
  }
  // 매니저에 들어 있는 최신 에이전트로 업데이트 (서명 검증 후 교체·재시작)
  const updateAgents = async (ids: number[], direct = false) => {
    const run = async () => {
      const r = await api('/api/agent/update-bundled', { body: { ids } })
      const fails = r.results.filter((x: any) => !x.ok)
      modal[fails.length ? 'warning' : 'success']({ title: `업데이트 요청 ${r.ok}대${fails.length ? `, 실패 ${fails.length}대` : ''}`, width: 620,
        content: <><ul>{r.results.map((x: any) => <li key={x.id}><b>{x.name}</b>: {x.message}</li>)}</ul>
          <p style={{ color: 'var(--scv-muted)' }}>에이전트가 새 버전으로 재시작하면 [에이전트] 열의 버전이 바뀝니다. 새로고침으로 확인하세요.</p></> })
      setTimeout(load, 15000)
    }
    if (direct) return run()
    const agents = rows.filter((x) => ids.includes(x.id) && x.connection === 'agent')
    modal.confirm({ title: `에이전트 업데이트 (${agents.length}대)`, okText: '업데이트', width: 560, onOk: run,
      content: <>
        <p>매니저에 들어 있는 최신 버전(v{bundledVer})으로 업데이트합니다. 에이전트가 서명을 확인한 뒤 교체하고 재시작합니다.</p>
        <p style={{ color: 'var(--scv-muted)' }}>{agents.map((x) => `${x.name} (v${x.agent_version || '?'})`).join(', ') || '(에이전트 서버 없음)'}</p>
        <p style={{ color: 'var(--scv-muted)' }}>오프라인 서버와 에이전트리스 서버는 건너뜁니다.</p>
      </> })
  }
  const isPending = (r: any) => !r.approved && r.status !== 'waiting'
  const pendingAll = rows.filter(isPending)
  const pendingSel = rows.filter((r) => sel.includes(r.id) && isPending(r))
  const approveIds = (ids: number[]) => modal.confirm({
    title: `${ids.length}대를 승인할까요?`, content: '승인하면 점검·원격 작업 대상이 됩니다.',
    onOk: async () => { const x = await api('/api/targets/approve', { body: { ids } }); message.success(`${x.approved}대 승인`); load() },
  })
  const pq = parseQuery(q)
  // 상태 요약 칩 (누르면 그 상태만): 수백 대에서 문제 서버를 바로 찾기 위함
  const staleDays = 30
  const chipOf: Record<string, (r: any) => boolean> = {
    online: (r) => r.approved && r.status === 'online',
    offline: (r) => r.approved && r.connection === 'agent' && r.status !== 'online' && r.status !== 'waiting',
    pending: (r) => !r.approved && r.status !== 'waiting',
    waiting: (r) => r.status === 'waiting',
    agentless: (r) => r.connection !== 'agent',
    never: (r) => r.approved && !r.last_scan_at,
    stale: (r) => r.approved && (!r.last_scan_at || Date.now() - new Date(r.last_scan_at.endsWith('Z') || r.last_scan_at.includes('+') ? r.last_scan_at : r.last_scan_at + 'Z').getTime() > staleDays * 864e5),
    oldagent: (r) => r.connection === 'agent' && !!r.agent_version && !!bundledVer && !r.agent_version.startsWith(bundledVer),
  }
  const CHIPS: [string, string, string][] = [['online', '온라인', 'success'], ['offline', '오프라인', 'default'], ['pending', '승인 대기', 'warning'],
    ['waiting', '설치 대기', 'default'], ['agentless', '에이전트리스', 'processing'], ['never', '미점검', 'error'], ['stale', `미점검 · ${staleDays}일 경과`, 'warning'],
    ['oldagent', '구버전 에이전트', 'warning']]
  const osKey = (r: any) => (r.os_name || r.os_family || r.platform || '-').toString()
  const osList = [...new Set(rows.map(osKey))].sort()
  const filtered = rows.filter((r) => (!chip || chipOf[chip](r)) && (fGroup === '' || (r.group_id ?? 0) === fGroup)
    && (!fOs || osKey(r) === fOs) && (!fConn || r.connection === fConn)
    && matchQuery(pq, `${r.name} ${r.ip} ${r.hostname || ''} ${r.os_name} ${r.os_version} ${r.group_name} ${r.manager_name} ${r.owner_name} ${CONN[r.connection] || ''} ${(r.tags || []).join(' ')} ${r.description || ''}`))

  return (
    <>
      <div className="target-tools">
        <Space className="target-filters" wrap size={[6, 6]}>
          <Tag.CheckableTag checked={!chip} onChange={() => setChip('')}>전체 {rows.length}</Tag.CheckableTag>
          {CHIPS.map(([k, l, c]) => { const n = rows.filter(chipOf[k]).length; return n > 0 &&
            <Tag.CheckableTag key={k} checked={chip === k} onChange={(on) => setChip(on ? k : '')}>
              <Badge status={c as any} /> {l} {n}
            </Tag.CheckableTag> })}
        </Space>
        <div className="target-actions">
          {master && pendingAll.length > 0 && <Button onClick={() => approveIds(pendingAll.map((r) => r.id))}>승인 대기 {pendingAll.length}대 모두 승인</Button>}
          {master && <Dropdown menu={{ items: [
            { key: 'add', icon: <PlusOutlined />, label: '에이전트리스 서버 추가 (SSH/WinRM)', onClick: () => { loadRefs(); setAdding('server') } },
            { key: 'addnet', icon: <PlusOutlined />, label: '네트워크 장비 추가 (라우터·스위치)', onClick: () => { loadRefs(); setAdding('network') } },
            { key: 'import', icon: <FileExcelOutlined />, label: '엑셀/CSV 로 일괄 입력·수정', onClick: () => setImporting(true) },
          ] }}><Button type="primary" icon={<PlusOutlined />}>서버 추가 <DownOutlined /></Button></Dropdown>}
        </div>
      </div>
      <div className="filter-bar">
        <Input.Search placeholder="이름/IP/OS/관리자 검색" allowClear onChange={(e) => setQ(e.target.value)} style={{ width: 260 }} />
        <SearchHelp fields="이름, IP, 호스트명, OS, 그룹, 관리자, 관리책임자, 접속 방식, 태그, 설명" />
        <Select style={{ width: 150 }} value={fGroup} onChange={setFGroup} showSearch optionFilterProp="label"
          options={[{ value: '', label: '전체 그룹' }, ...groups.map((g) => ({ value: g.id, label: g.name })), { value: 0, label: '그룹 없음' }]} />
        <Select style={{ width: 180 }} value={fOs} onChange={setFOs} showSearch
          options={[{ value: '', label: '전체 OS' }, ...osList.map((o) => ({ value: o, label: o }))]} />
        <Select style={{ width: 140 }} value={fConn} onChange={setFConn}
          options={[{ value: '', label: '전체 접속 방식' }, ...Object.entries(CONN).map(([v, l]) => ({ value: v, label: l as string }))]} />
        <Tooltip title="새로고침"><Button icon={<ReloadOutlined />} onClick={load} /></Tooltip>
      </div>
      <SelectionBar count={sel.length} total={filtered.length} onClear={() => setSel([])}
        onSelectAll={() => setSel([...new Set([...sel, ...filtered.map((r) => r.id)])])}>
        {admin && <Button type="primary" icon={<PlayCircleOutlined />} onClick={() => nav('/scans?targets=' + sel.join(','))}>점검 실행</Button>}
        {master && <Dropdown menu={{ items: [
          { key: 'edit', icon: <EditOutlined />, label: '일괄 수정 (그룹·관리자·자격증명 등)', onClick: () => { loadRefs(); setBulk(true) } },
          ...(pendingSel.length ? [{ key: 'approve', icon: <CheckOutlined />, label: `승인 (${pendingSel.length}대)`, onClick: () => approveIds(pendingSel.map((r) => r.id)) }] : []),
          { key: 'update', icon: <CloudSyncOutlined />, label: '에이전트 업데이트', onClick: () => updateAgents(sel) },
          { type: 'divider' as const },
          { key: 'uninstall', icon: <DeleteOutlined />, danger: true, label: '에이전트 삭제…', onClick: () => uninstall(sel) },
        ] }}><Button>선택 서버 작업 <DownOutlined /></Button></Dropdown>}
      </SelectionBar>
      <Table<any> tableLayout="fixed" size="small" rowKey="id" className="server-table" dataSource={filtered} sticky scroll={{ x: 1840 }}
        pagination={{ pageSize, showSizeChanger: true, pageSizeOptions: [50, 100, 200, 500], onShowSizeChange: (_, n) => setPageSize(n),
          showTotal: (n) => `${n}대${sel.length ? ` · 선택 ${sel.length}대` : ''}` }}
        rowSelection={admin ? { fixed: true, columnWidth: 44, selectedRowKeys: sel, onChange: (k) => setSel(k as number[]) } : undefined}
        columns={[
          { title: '이름', dataIndex: 'name', align: 'left', width: 236, fixed: 'start', sorter: (a, b) => a.name.localeCompare(b.name),
            render: (v, r) => <NameText value={v} onClick={master ? () => openEdit(r) : undefined} /> },
          { title: '상태', dataIndex: 'status', width: 130, filters: ['online', 'offline', 'pending', 'waiting', 'agentless'].map((v) => ({ text: v, value: v })), onFilter: (v, r) => r.status === v,
            render: (s, r) => s === 'waiting' ? <Tooltip title="일괄 입력으로 미리 등록됨. 이 IP 에 에이전트를 설치하면 자동 연결됩니다"><Tag>설치 대기</Tag></Tooltip> : !r.approved ? <Tag color="gold">승인 대기</Tag> : s === 'online' ? <Badge status="success" text="온라인" /> : s === 'agentless' ? <Badge status="processing" text="에이전트리스" /> : <Badge status="default" text="오프라인" /> },
          { title: 'IP', dataIndex: 'ip', ellipsis: true, width: 130 },
          { title: '관리자', dataIndex: 'manager_name', width: 100, render: (v) => renderName(v || '-'), sorter: (a, b) => (a.manager_name || '').localeCompare(b.manager_name || '') },
          { title: '관리책임자', dataIndex: 'owner_name', width: 115, render: (v) => renderName(v || '-'), sorter: (a, b) => (a.owner_name || '').localeCompare(b.owner_name || '') },
          { title: 'OS', width: 200, render: (_, r) => <div className="cell-line"><NameText value={`${r.os_name || ''} ${r.os_version || ''}`.trim() || '-'} />{r.os_manual && <Tooltip title="직접 지정한 OS 정보 (자동 감지로 바꾸지 않음)"> <Tag style={{ marginLeft: 4 }}>수동</Tag></Tooltip>}</div> },
          { title: '방식', dataIndex: 'connection', width: 140, render: (_, r) => <Tag color={r.net_proto === 'telnet' && r.connection === 'network' ? 'orange' : undefined}>{connLabel(r)}</Tag> },
          { title: '그룹', dataIndex: 'group_name', render: renderName, width: 120, filters: groups.map((g) => ({ text: g.name, value: g.name })), onFilter: (v, r) => r.group_name === v },
          { title: '에이전트', dataIndex: 'agent_version', ellipsis: true, width: 130, render: (v: string, r: any) => r.connection !== 'agent' || !v ? (v || '-') : bundledVer && !v.startsWith(bundledVer) ? <Tooltip title={`최신 v${bundledVer} 아님: 선택 후 [에이전트 업데이트]`}><Tag color="orange">v{v}</Tag></Tooltip> : `v${v}` },
          { title: '마지막 접속', dataIndex: 'last_seen', width: 168, render: fmt },
          { title: '마지막 점검', dataIndex: 'last_scan_at', width: 168, render: (v) => v ? fmt(v) : <Typography.Text type="secondary">미점검</Typography.Text>,
            sorter: (a, b) => (a.last_scan_at || '').localeCompare(b.last_scan_at || '') },
          { title: '작업', fixed: 'end', width: 200, render: (_, r) => (
            <Space size={4}>
              {master && !r.approved && <Button size="small" type="primary" onClick={() => approve(r.id)}>승인</Button>}
              {admin && r.approved && <Button size="small" onClick={() => test(r.id)}>접속 확인</Button>}
              {r.approved && r.shell_allowed && r.connection !== 'winrm' && r.connection !== 'network' && (user?.can_shell) &&
                <Tooltip title="웹 원격 쉘"><Button size="small" icon={<CodeOutlined />} onClick={() => nav(`/shell/${r.id}`)} /></Tooltip>}
              <Button size="small" onClick={() => nav(`/results?target_id=${r.id}`)}>결과</Button>
            </Space>) },
        ]} />
      {edit && <TargetEdit onUninstall={isMaster(user) && edit.connection === 'agent' ? () => uninstall([edit.id]) : undefined} t={edit} groups={groups} creds={creds} onClose={(ch) => { setEdit(null); if (ch) load() }} />}
      {bulk && <BulkEdit ids={sel} groups={groups} creds={creds} onClose={(ch) => { setBulk(false); if (ch) { setSel([]); load() } }} />}
      {importing && <ImportTargets onClose={(ch) => { setImporting(false); if (ch) load() }} />}
      {adding && <AddAgentless network={adding === 'network'} groups={groups} creds={creds} onClose={(ch) => { setAdding(''); if (ch) load() }} />}
    </>
  )
}

const ACTION: Record<string, { label: string; color: string }> = {
  created: { label: '새로 생성', color: 'blue' }, updated: { label: '수정', color: 'green' },
  unchanged: { label: '변경 없음', color: 'default' }, error: { label: '오류', color: 'red' },
}
const FIELD_LABEL: Record<string, string> = {
  name: '이름', manager_name: '관리자', owner_name: '관리책임자', group_id: '그룹', description: '설명', tags: '태그',
  connection: '접속방식', port: '포트', credential_id: '자격증명', os_family: 'OS계열',
}

function ImportTargets({ onClose }: { onClose: (changed: boolean) => void }) {
  const { message } = App.useApp()
  const [file, setFile] = useState<File | null>(null)
  const [preview, setPreview] = useState<any>(null)
  const [busy, setBusy] = useState(false)
  const send = async (f: File, dry: boolean) => {
    const fd = new FormData(); fd.append('file', f); fd.append('dry_run', String(dry))
    setBusy(true)
    try { return await api('/api/targets/import', { form: fd }) }
    catch (e: any) { message.error(e.message); return null }
    finally { setBusy(false) }
  }
  const pick = async (f: File) => { setFile(f); setPreview(await send(f, true)); return false }
  const apply = async () => {
    if (!file) return
    const r = await send(file, false)
    if (r) { message.success(`생성 ${r.counts.created}대, 수정 ${r.counts.updated}대 반영했습니다`); onClose(true) }
  }
  const c = preview?.counts
  return (
    <Modal open width={1100} title="서버 일괄 입력 (엑셀/CSV)" onCancel={() => onClose(false)}
      footer={<Space>
        <Button onClick={() => onClose(false)}>닫기</Button>
        <Button type="primary" disabled={!preview || (c.created + c.updated === 0)} loading={busy} onClick={apply}>
          반영 ({c ? c.created + c.updated : 0}대)</Button>
      </Space>}>
      <Typography.Paragraph>
        <b>IP 기준</b>으로 반영합니다. 같은 IP 서버가 있으면 내용을 고치고(에이전트가 이미 설치된 서버 포함), 없으면 새로 만듭니다.
        빈 칸은 기존 값 유지, <code>-</code> 는 값 지우기입니다. 새 IP 는 <b>설치 대기</b> 서버로 만들어지고, 나중에 그 IP 에 에이전트를 설치하면 자동으로 연결됩니다.
        SSH/WinRM 서버는 <b>계정·비밀번호</b>를 적으면 자격증명이 없을 때 자동으로 만들어집니다(암호화 저장).
      </Typography.Paragraph>
      <Typography.Paragraph type="warning">비밀번호를 적은 파일은 업로드한 뒤 PC 에서 삭제하세요. 내려받는 목록에는 비밀번호가 들어가지 않습니다.</Typography.Paragraph>
      <Space style={{ marginBottom: 12 }} wrap>
        <Button onClick={() => download('/api/targets/export?template=true', '서버목록_양식.xlsx')}>빈 양식 받기</Button>
        <Button onClick={() => download('/api/targets/export', '서버목록.xlsx')}>현재 서버 목록 받기 (고쳐서 다시 올리기)</Button>
        <Upload accept=".xlsx,.csv" showUploadList={false} beforeUpload={pick}>
          <Button type="primary" icon={<UploadOutlined />} loading={busy && !preview}>파일 선택 → 미리보기</Button>
        </Upload>
        {file && <Typography.Text type="secondary">{file.name}</Typography.Text>}
      </Space>
      {preview && <>
        <Space style={{ marginBottom: 8 }}>
          <Tag color="blue">새로 생성 {c.created}</Tag><Tag color="green">수정 {c.updated}</Tag>
          <Tag>변경 없음 {c.unchanged}</Tag><Tag color="red">오류 {c.error}</Tag>
          {c.credentials > 0 && <Tag color="purple">새 자격증명 {c.credentials}</Tag>}
          {preview.new_groups.length > 0 && <Typography.Text type="secondary">새 그룹: {preview.new_groups.join(', ')}</Typography.Text>}
        </Space>
        <Table<any> tableLayout="fixed" size="small" rowKey="row" dataSource={preview.rows} pagination={{ pageSize: 50 }} scroll={{ x: 1040, y: 420 }} columns={[
          { title: '행', dataIndex: 'row', width: 55 },
          { title: '결과', dataIndex: 'action', width: 95, filters: Object.entries(ACTION).map(([k, v]) => ({ text: v.label, value: k })),
            onFilter: (v, r) => r.action === v, render: (a) => <Tag color={ACTION[a]?.color}>{ACTION[a]?.label}</Tag> },
          { title: 'IP', dataIndex: 'ip', ellipsis: true, width: 130 },
          { title: '이름', dataIndex: 'name', align: 'left', render: renderName, width: 220 },
          { title: '반영 내용', dataIndex: 'changes', render: (ch) => Object.entries(ch || {}).map(([k, v]) =>
            <Tag key={k}>{FIELD_LABEL[k] || k}: {v === '' ? '(지움)' : String(v)}</Tag>) },
          { title: '비고', dataIndex: 'message', width: 260, render: (m, r) => <Typography.Text type={r.action === 'error' ? 'danger' : 'secondary'}>{m}</Typography.Text> },
        ]} />
      </>}
    </Modal>
  )
}

const BULK_FIELDS: { key: string; label: string }[] = [
  { key: 'group_id', label: '그룹' }, { key: 'manager_name', label: '관리자' }, { key: 'owner_name', label: '관리책임자' },
  { key: 'os_name', label: 'OS 이름' }, { key: 'os_version', label: 'OS 버전' }, { key: 'os_family', label: 'OS 계열' },
  { key: 'description', label: '설명' }, { key: 'tags_add', label: '태그 추가' }, { key: 'credential_id', label: '자격증명' },
  { key: 'shell_allowed', label: '웹 원격 쉘 허용' },
]

function BulkEdit({ ids, groups, creds, onClose }: { ids: number[]; groups: any[]; creds: any[]; onClose: (changed: boolean) => void }) {
  const { message } = App.useApp()
  const [form] = Form.useForm()
  const [on, setOn] = useState<Record<string, boolean>>({})
  const [busy, setBusy] = useState(false)
  const input = (k: string) => {
    switch (k) {
      case 'group_id': return <Select allowClear placeholder="비우면 그룹 해제" options={groups.map((g) => ({ value: g.id, label: g.name }))} />
      case 'credential_id': return <Select allowClear placeholder="SSH/WinRM 서버에만 적용 (비우면 해제)" options={creds.map((c) => ({ value: c.id, label: `${c.name} (${c.username})` }))} />
      case 'os_family': return <Select options={[...OS_FAMILIES.map((v) => ({ value: v, label: v })), ...NET_VENDORS]} />
      case 'tags_add': return <Select mode="tags" placeholder="기존 태그는 유지하고 추가" />
      case 'shell_allowed': return <Switch />
      case 'description': return <Input.TextArea rows={2} placeholder="비우면 지움" />
      default: return <Input placeholder="비우면 지움" />
    }
  }
  const save = async () => {
    const v = form.getFieldsValue()
    const fields: Record<string, any> = {}
    for (const f of BULK_FIELDS) if (on[f.key]) fields[f.key] = f.key === 'shell_allowed' ? !!v[f.key] : (v[f.key] ?? (f.key.endsWith('_id') ? null : ''))
    if (!Object.keys(fields).length) { message.warning('바꿀 항목을 체크하세요'); return }
    setBusy(true)
    try {
      const r = await api('/api/targets/bulk-update', { body: { ids, fields } })
      message.success(`${r.updated}대 수정했습니다${r.skipped.length ? ` (권한 없음 ${r.skipped.length}대 제외)` : ''}`)
      onClose(true)
    } catch (e: any) { message.error(e.message) } finally { setBusy(false) }
  }
  return (
    <EditorModal open title={`선택 서버 일괄 수정 (${ids.length}대)`} width={620} onCancel={() => onClose(false)} onOk={save} okText="적용" confirmLoading={busy}>
      <Typography.Paragraph type="secondary">바꿀 항목만 체크하세요. 체크하지 않은 항목은 서버마다 기존 값이 그대로 유지됩니다. OS 정보를 바꾸면 '직접 지정'으로 고정됩니다.</Typography.Paragraph>
      <Form form={form} layout="horizontal" labelCol={{ span: 8 }} wrapperCol={{ span: 16 }}>
        {BULK_FIELDS.map((f) => (
          <Form.Item key={f.key} label={<Checkbox checked={!!on[f.key]} onChange={(e) => setOn({ ...on, [f.key]: e.target.checked })}>{f.label}</Checkbox>}
            colon={false} style={{ marginBottom: 10 }}>
            {on[f.key]
              ? <Form.Item noStyle name={f.key} valuePropName={f.key === 'shell_allowed' ? 'checked' : 'value'}>{input(f.key)}</Form.Item>
              : <span style={{ color: 'var(--scv-muted)', lineHeight: '32px' }}>변경 안 함</span>}
          </Form.Item>
        ))}
      </Form>
    </EditorModal>
  )
}

function TargetEdit({ t, groups, creds, onClose, onUninstall }: { t: any; groups: any[]; creds: any[]; onClose: (changed: boolean) => void; onUninstall?: () => void }) {
  const { message } = App.useApp()
  const [form] = Form.useForm()
  const netProto = Form.useWatch('net_proto', form)
  const net = t.connection === 'network'
  const save = async () => {
    const v = await form.validateFields()
    v.tags = (v.tags || [])
    if (t.connection !== 'network') { delete v.net_proto; delete v.telnet_ack }
    v.agent_modules = { shell: v.shell_allowed, exec: v.mod_exec !== false }
    delete v.mod_exec
    await api(`/api/targets/${t.id}`, { method: 'PATCH', body: v })
    message.success('저장했습니다')
    onClose(true)
  }
  const del = async () => { await api(`/api/targets/${t.id}`, { method: 'DELETE' }); message.success('삭제했습니다'); onClose(true) }
  const resetKey = async () => { await api(`/api/targets/${t.id}/reset-host-key`, { method: 'POST' }); message.success('호스트키를 초기화했습니다. 다음 접속 시 새로 저장됩니다') }
  return (
    <EditorDrawer size={760} title={<><span className="editor-kicker">서버 설정</span><NameText value={t.name} /></>}
      onClose={() => onClose(false)} onSave={save}
      extra={<Popconfirm title="목록에서만 삭제합니다 (서버의 에이전트는 그대로). 점검 결과도 삭제할까요?" onConfirm={del}>
        <Button danger icon={<DeleteOutlined />}>목록에서 삭제</Button>
      </Popconfirm>}>
      <h3 className="section-heading">등록 정보</h3>
      <Descriptions size="small" column={2} bordered items={[
        { label: '방식', children: connLabel(t) },
        { label: 'IP', children: t.ip || '-' },
        { label: 'OS', span: 2, children: `${t.os_family} / ${t.os_name} ${t.os_version} (${t.arch || '-'})` },
        { label: '에이전트 모듈', children: (t.agent_reported_modules || []).join(', ') || '-' },
        { label: '등록일', children: fmt(t.created_at) },
      ]} />
      <h3 className="section-heading">기본 정보</h3>
      <Form form={form} layout="vertical" initialValues={{ ...t, net_proto: t.net_proto || 'ssh', telnet_ack: t.net_proto === 'telnet', mod_exec: t.agent_modules?.exec !== false }}
        onValuesChange={(ch) => { if ('os_name' in ch || 'os_version' in ch || 'os_family' in ch) form.setFieldValue('os_manual', true) }}>
        <div className="field-pair">
          <Form.Item name="name" label="이름" rules={[{ required: true }]}><Input /></Form.Item>
          <Form.Item name="group_id" label="그룹"><Select allowClear options={groups.map((g) => ({ value: g.id, label: g.name }))} /></Form.Item>
          <Form.Item name="manager_name" label="관리자"><Input placeholder="운영 담당자" /></Form.Item>
          <Form.Item name="owner_name" label="관리책임자"><Input /></Form.Item>
        </div>
        <Form.Item name="tags" label="태그"><Select mode="tags" /></Form.Item>
        <Form.Item name="description" label="설명"><Input.TextArea rows={2} /></Form.Item>
        {t.connection !== 'agent' && <>
          <h3 className="section-heading">접속 정보</h3>
          <Form.Item name="ip" label="IP"><Input /></Form.Item>
          {t.connection === 'network' && <NetProto form={form} />}
          <Form.Item name="port" label="포트"><InputNumber style={{ width: '100%' }} placeholder={t.connection === 'winrm' ? '5985' : t.connection === 'network' && netProto === 'telnet' ? '23' : '22'} /></Form.Item>
          <Form.Item name="credential_id" label="자격증명"><Select allowClear options={creds.filter((c) => t.connection === 'winrm' ? c.kind === 'winrm' : c.kind !== 'winrm').map((c) => ({ value: c.id, label: `${c.name} (${c.username})` }))} /></Form.Item>
          {(t.connection === 'ssh' || (t.connection === 'network' && netProto !== 'telnet')) && <Button onClick={resetKey} disabled={!t.ssh_host_key_set}>SSH 호스트키 초기화</Button>}
        </>}
        <h3 className="section-heading">OS 정보</h3>
        <Form.Item name="os_manual" label="직접 지정" valuePropName="checked"
          extra="켜면 아래 값을 그대로 유지합니다 (에이전트/접속 확인의 자동 감지로 바꾸지 않음). 끄면 다음 보고 때 자동 감지 값으로 돌아갑니다.">
          <Switch />
        </Form.Item>
        <div className="field-pair">
          <Form.Item name="os_name" label="OS 이름"><Input placeholder="예: Rocky Linux" /></Form.Item>
          <Form.Item name="os_version" label="OS 버전"><Input placeholder="예: 8.10" /></Form.Item>
        </div>
        <Form.Item name="os_family" label={net ? '장비 종류' : 'OS 계열'} extra="점검 팩 자동 선택 기준이므로 실제와 맞게 두세요">
          <Select options={net ? NET_VENDORS : OS_FAMILIES.map((v) => ({ value: v, label: v }))} />
        </Form.Item>
        {!net && <h3 className="section-heading">기능 설정</h3>}
        {!net && <Form.Item name="shell_allowed" label="웹 원격 쉘 허용" valuePropName="checked"><Switch /></Form.Item>}
        {t.connection === 'agent' && <Form.Item name="mod_exec" label="점검 실행 모듈(exec) 사용" valuePropName="checked"><Switch /></Form.Item>}
      </Form>
      {onUninstall && <div className="agent-removal">
        <span>이 서버에 설치된 에이전트를 제거합니다.</span>
        <Button danger icon={<DeleteOutlined />} onClick={onUninstall}>에이전트 원격 삭제</Button>
      </div>}
    </EditorDrawer>
  )
}

function NetProto({ form }: { form: any }) {
  const proto = Form.useWatch('net_proto', form)
  return <>
    <Form.Item name="net_proto" label="접속 프로토콜">
      <Select options={[{ value: 'ssh', label: 'SSH (권장)' }, { value: 'telnet', label: 'Telnet (평문 - 명시적으로 허용할 때만)' }]} />
    </Form.Item>
    {proto === 'telnet' && <>
      <Typography.Paragraph type="danger" style={{ marginTop: -8 }}>{TELNET_WARN}</Typography.Paragraph>
      <Form.Item name="telnet_ack" valuePropName="checked" rules={[{ validator: (_, v) => v ? Promise.resolve() : Promise.reject(new Error('Telnet 을 쓰려면 위험을 확인하고 체크하세요')) }]}>
        <Checkbox>위험을 확인했으며 이 장비에 Telnet 사용을 허용합니다</Checkbox>
      </Form.Item>
    </>}
  </>
}

function AddAgentless({ groups, creds, onClose, network }: { groups: any[]; creds: any[]; onClose: (c: boolean) => void; network?: boolean }) {
  const { message } = App.useApp()
  const [form] = Form.useForm()
  const conn = Form.useWatch('connection', form)
  const proto = Form.useWatch('net_proto', form)
  const save = async () => {
    const v = await form.validateFields()
    await api('/api/targets', { body: v })
    message.success('추가했습니다. [접속 확인]으로 OS 정보를 수집하세요')
    onClose(true)
  }
  return (
    <EditorModal open title={network ? '네트워크 장비 추가' : '에이전트리스 서버 추가'} onOk={save} onCancel={() => onClose(false)} okText="추가">
      <Typography.Paragraph type="secondary">{network
        ? '라우터·스위치에 SSH(기본) 또는 Telnet 으로 접속해 show 명령만 실행하고 결과를 판정합니다 (장비 설정은 바꾸지 않음). 사용자 모드 계정이면 자격증명의 권한 상승을 enable 로 지정하세요.'
        : '에이전트를 설치할 수 없는 서버(AIX, Solaris, Windows Server 2008 등)를 SSH 또는 WinRM 으로 점검합니다.'}</Typography.Paragraph>
      <Form form={form} layout="vertical" initialValues={network ? { connection: 'network', net_proto: 'ssh', os_family: 'cisco_ios' } : { connection: 'ssh' }}>
        {network ? <><Form.Item name="connection" hidden><Input /></Form.Item><NetProto form={form} />
          <Form.Item name="os_family" label="장비 종류" extra="접속 확인 때 show version 으로 자동 감지해 바꿉니다"><Select options={NET_VENDORS} /></Form.Item></>
          : <Form.Item name="connection" label="접속 방식"><Select options={[{ value: 'ssh', label: 'SSH (UNIX/Linux)' }, { value: 'winrm', label: 'WinRM (Windows)' }]} /></Form.Item>}
        <Form.Item name="name" label="이름" rules={[{ required: true }]}><Input /></Form.Item>
        <Form.Item name="ip" label="IP" rules={[{ required: true }]}><Input /></Form.Item>
        <Form.Item name="manager_name" label="관리자"><Input placeholder="운영 담당자" /></Form.Item>
        <Form.Item name="owner_name" label="관리책임자"><Input /></Form.Item>
        <Form.Item name="port" label="포트"><InputNumber style={{ width: '100%' }} placeholder={conn === 'winrm' ? '5985 (HTTPS 5986)' : conn === 'network' && proto === 'telnet' ? '23' : '22'} /></Form.Item>
        <Form.Item name="credential_id" label="자격증명" rules={[{ required: true }]}>
          <Select options={creds.filter((c) => conn === 'winrm' ? c.kind === 'winrm' : c.kind !== 'winrm').map((c) => ({ value: c.id, label: `${c.name} (${c.username})` }))} />
        </Form.Item>
        {conn === 'ssh' && <Form.Item name="os_family" label="OS 계열 (비우면 자동 감지)"><Select allowClear options={['aix', 'solaris', 'linux', 'hpux'].map((v) => ({ value: v, label: v }))} /></Form.Item>}
        <Form.Item name="group_id" label="그룹"><Select allowClear options={groups.map((g) => ({ value: g.id, label: g.name }))} /></Form.Item>
      </Form>
    </EditorModal>
  )
}

function Groups() {
  const { user } = useAuth()
  const canManage = isMaster(user) || !(user?.group_scope || []).length  // 담당 그룹이 지정된 관리자는 조회만 (API 도 거부)
  const [rows, setRows] = useState<any[]>([])
  const [form] = Form.useForm()
  const load = () => api('/api/groups').then(setRows)
  useEffect(() => { load() }, [])
  const add = async () => { await api('/api/groups', { body: await form.validateFields() }); form.resetFields(); load() }
  return (
    <>
      {canManage && <Form form={form} layout="inline" style={{ marginBottom: 12 }}>
        <Form.Item name="name" rules={[{ required: true }]}><Input placeholder="그룹명" /></Form.Item>
        <Form.Item name="description"><Input placeholder="설명" style={{ width: 300 }} /></Form.Item>
        <Button type="primary" onClick={add}>추가</Button>
      </Form>}
      <Table<any> tableLayout="fixed" size="small" rowKey="id" dataSource={rows} pagination={false} columns={[
        { title: '그룹명', dataIndex: 'name', align: 'left', render: renderName }, { title: '설명', dataIndex: 'description', render: renderName },
        canManage && { title: '', width: 80, render: (_: any, r: any) => <Popconfirm title="삭제할까요? (서버는 미분류로 이동)" onConfirm={async () => { await api(`/api/groups/${r.id}`, { method: 'DELETE' }); load() }}><Button size="small" danger>삭제</Button></Popconfirm> },
      ].filter(Boolean) as any} />
    </>
  )
}

function Credentials() {
  const { message } = App.useApp()
  const [rows, setRows] = useState<any[]>([])
  const [edit, setEdit] = useState<any>(null)
  const [form] = Form.useForm()
  const kind = Form.useWatch('kind', form)
  const become = Form.useWatch('become', form)
  const load = () => api('/api/credentials').then(setRows)
  useEffect(() => { load() }, [])
  const save = async () => {
    const v = await form.validateFields()
    if (edit.id) await api(`/api/credentials/${edit.id}`, { method: 'PATCH', body: v })
    else await api('/api/credentials', { body: v })
    message.success('저장했습니다 (비밀값은 암호화되어 저장되며 다시 표시되지 않습니다)')
    setEdit(null); load()
  }
  return (
    <>
      <Button icon={<PlusOutlined />} style={{ marginBottom: 12 }} onClick={() => { form.resetFields(); form.setFieldsValue({ kind: 'ssh_password', become: 'none' }); setEdit({}) }}>자격증명 추가</Button>
      <Table<any> tableLayout="fixed" size="small" rowKey="id" dataSource={rows} pagination={false} columns={[
        { title: '이름', dataIndex: 'name', align: 'left', render: renderName }, { title: '종류', dataIndex: 'kind' }, { title: '계정', dataIndex: 'username', align: 'left', render: renderName },
        { title: '권한 상승', dataIndex: 'become' }, { title: '생성', dataIndex: 'created_at', render: fmt },
        { title: '', width: 140, render: (_, r) => <Space>
          <Button size="small" onClick={() => { form.resetFields(); form.setFieldsValue({ ...r, secret: '' }); setEdit(r) }}>수정</Button>
          <Popconfirm title="삭제할까요?" onConfirm={async () => { await api(`/api/credentials/${r.id}`, { method: 'DELETE' }); load() }}><Button size="small" danger>삭제</Button></Popconfirm>
        </Space> },
      ]} />
      <EditorModal open={!!edit} title={edit?.id ? '자격증명 수정' : '자격증명 추가'} onOk={save} onCancel={() => setEdit(null)} forceRender>
        <Form form={form} layout="vertical">
          <Form.Item name="name" label="이름" rules={[{ required: true }]}><Input /></Form.Item>
          <Form.Item name="kind" label="종류"><Select options={[{ value: 'ssh_password', label: 'SSH 비밀번호 (네트워크 장비 Telnet 도 이것 사용)' }, { value: 'ssh_key', label: 'SSH 개인키' }, { value: 'winrm', label: 'WinRM (NTLM)' }]} /></Form.Item>
          <Form.Item name="username" label="계정" rules={[{ required: true }]}><Input /></Form.Item>
          <Form.Item name="secret" label={kind === 'ssh_key' ? '개인키 (PEM)' : '비밀번호'} rules={[{ required: !edit?.id }]} extra={edit?.id ? '비워두면 기존 값 유지' : ''}>
            {kind === 'ssh_key' ? <Input.TextArea rows={6} className="mono" /> : <Input.Password />}
          </Form.Item>
          {kind !== 'winrm' && <Form.Item name="become" label="권한 상승 (root 가 아닌 계정 / 네트워크 장비 사용자 모드 계정일 때)"
            extra="네트워크 장비(SSH/Telnet 비밀번호 계정 공용)는 enable 을 고르면 특권 모드(#)로 올라가 show running-config 를 실행합니다">
            <Select options={[{ value: 'none', label: '없음 (root 로 접속 / 장비에 바로 특권 모드로 로그인)' }, { value: 'sudo', label: 'sudo' }, { value: 'su', label: 'su - root' }, { value: 'enable', label: 'enable (네트워크 장비)' }]} /></Form.Item>}
          {kind !== 'winrm' && become && become !== 'none' && <Form.Item name="become_secret" label={become === 'su' ? 'root 비밀번호' : become === 'enable' ? 'enable secret (비우면 접속 비밀번호 사용)' : 'sudo 비밀번호 (비우면 접속 비밀번호 사용)'}><Input.Password /></Form.Item>}
        </Form>
      </EditorModal>
    </>
  )
}

export function Enroll() {
  const { user } = useAuth()
  const { message } = App.useApp()
  const [info, setInfo] = useState<any>(null)
  const [variants, setVariants] = useState<any[]>([])
  const [pkgs, setPkgs] = useState<any[]>([])
  const [building, setBuilding] = useState('')
  const load = () => api('/api/install-token').then(setInfo)
  useEffect(() => { load(); api('/api/agent/variants').then(setVariants); api('/api/agent/packages').then(setPkgs) }, [])
  const getPkg = async (kind: string) => {
    setBuilding(kind)
    try { await download(`/api/agent/package/${kind}`, `hs-agent-${kind}`) }
    catch (e: any) { message.error(e.message || '패키지 생성 실패') }
    finally { setBuilding('') }
  }
  const PKG_USE: Record<string, string> = {
    rpm: 'rpm -ivh hs-agent-*.rpm   (또는 yum/dnf localinstall)',
    'rpm-el6': 'rpm -ivh hs-agent-*.el6.x86_64.rpm',
    deb: 'dpkg -i hs-agent_*.deb   (또는 apt install ./hs-agent_*.deb)',
    win: '관리자 권한으로 실행 (더블클릭) · 무인 설치: hs-agent-setup.exe setup',
    'win-legacy': '관리자 권한으로 실행 (더블클릭) · 무인 설치: hs-agent-setup.exe setup',
  }
  const rotate = async () => { setInfo(await api('/api/install-token/rotate', { method: 'POST' })); message.success('설치 토큰을 재발급했습니다. 이미 설치된 에이전트는 영향 없습니다') }
  if (!info) return null
  const cmd = (title: string, text: string) => (
    <>
      <Typography.Title level={5}>{title}</Typography.Title>
      <Typography.Paragraph copyable={{ text }}><pre className="evidence">{text}</pre></Typography.Paragraph>
    </>
  )
  const ansible = `- hosts: linux_servers
  become: true
  tasks:
    - name: 점검 에이전트 설치
      shell: "curl -fsSLk ${info.manager_url}/api/agent/install.sh | sh -s -- '${info.manager_url}' '${info.token}' ${info.install.pin || ''}"
      args: { creates: /etc/hs-agent/agent.json }`
  return (
    <>
      <Typography.Paragraph>
        모든 서버에 같은 <b>설치 토큰</b>을 사용합니다. 아래 명령을 대상 서버에서 실행하면 OS 버전에 맞는 에이전트(표준/레거시)를 자동으로 받아 설치·서비스 등록합니다.
        등록된 서버는 기본적으로 <b>승인 대기</b> 상태이며 [서버 목록]에서 여러 대를 한 번에 승인할 수 있습니다.
        {info.auto_approve_cidrs?.length ? <> 자동 승인 대역: <Tag>{info.auto_approve_cidrs.join(', ')}</Tag></> : <> 특정 IP 대역을 자동 승인하려면 [시스템 설정 &gt; 에이전트]에서 지정하세요.</>}
      </Typography.Paragraph>
      <Space style={{ marginBottom: 8 }}>
        <Typography.Text>설치 토큰:</Typography.Text><Typography.Text code copyable>{info.token}</Typography.Text>
        {isMaster(user) && <Popconfirm title="토큰을 재발급할까요? 기존 설치 명령은 더 이상 사용할 수 없습니다 (설치된 에이전트는 영향 없음)" onConfirm={rotate}><Button size="small" danger>재발급</Button></Popconfirm>}
      </Space>
      <Typography.Title level={4} style={{ marginTop: 16 }}>방법 1. 설치 패키지</Typography.Title>
      <Typography.Paragraph>
        매니저 주소·설치 토큰·인증서 지문이 들어 있는 패키지입니다. 설치하면 서비스가 바로 시작되고 <b>부팅 시 자동 실행</b>되며, 첫 실행 때 매니저에 자동 등록됩니다.
        인터넷이 막힌 서버도 파일만 복사하면 설치할 수 있고, 사내 저장소(yum/apt)·SCCM·GPO 배포에도 사용할 수 있습니다.
      </Typography.Paragraph>
      <Typography.Paragraph type="warning">패키지에 설치 토큰이 들어 있으므로 외부에 공유하지 마세요. 토큰을 재발급하면 패키지도 다시 받아야 합니다.</Typography.Paragraph>
      <Table<any> tableLayout="fixed" size="small" rowKey="kind" dataSource={pkgs} pagination={false} columns={[
        { title: '패키지', dataIndex: 'label', align: 'left', render: renderName, width: 320 },
        { title: '설치 방법', render: (_, r) => <Typography.Text code>{PKG_USE[r.kind]}</Typography.Text> },
        { title: '', width: 110, render: (_, r) => r.available
          ? <Button size="small" type="primary" loading={building === r.kind} onClick={() => getPkg(r.kind)}>다운로드</Button>
          : <Tooltip title="이 패키지용 에이전트 바이너리가 매니저 이미지에 없습니다"><Tag>미빌드</Tag></Tooltip> },
      ]} />
      <Typography.Paragraph type="secondary" style={{ marginTop: 8 }}>
        삭제: <code>rpm -e hs-agent</code> · <code>apt purge hs-agent</code> · Windows <code>"C:\Program Files\HsAgent\hs-agent.exe" uninstall</code>
      </Typography.Paragraph>
      <Typography.Title level={4} style={{ marginTop: 16 }}>방법 2. 원라인 설치 명령</Typography.Title>
      {cmd('Linux (root, curl)', info.install.linux)}
      {cmd('Linux (root, wget)', info.install.linux_wget)}
      {cmd('Windows (관리자 명령 프롬프트)', info.install.windows)}
      <Typography.Title level={5}>대량 설치 예시</Typography.Title>
      <Typography.Paragraph type="secondary">Linux 는 Ansible/SSH 반복문, Windows 는 GPO 시작 스크립트·PsExec·SCCM 등으로 위 명령을 일괄 실행하면 됩니다. 재실행해도 이미 등록된 서버는 기존 등록을 유지합니다.</Typography.Paragraph>
      {cmd('Ansible 플레이북', ansible)}
      <AgentlessPrep />
      <Typography.Title level={5}>에이전트 바이너리</Typography.Title>
      <Table<any> tableLayout="fixed" size="small" rowKey="name" dataSource={variants} pagination={false} columns={[
        { title: '종류', dataIndex: 'name', align: 'left', render: renderName }, { title: '대상', dataIndex: 'description' },
        { title: '', render: (_, r) => r.available ? <a href={`/api/agent/download/${r.name}`}>다운로드</a> : <Tag>미빌드</Tag> },
      ]} />
    </>
  )
}

function AgentlessPrep() {
  const { message } = App.useApp()
  const [ips, setIps] = useState('')
  useEffect(() => { api('/api/agentless/prep-info').then((r) => setIps((r.manager_ips || []).join(', '))) }, [])
  const get = async (kind: string) => {
    try { await download(`/api/agentless/prep/${kind}?ips=${encodeURIComponent(ips)}`, kind === 'unix' ? 'hs-agentless-prep.sh' : 'hs-agentless-prep.bat') }
    catch (e: any) { message.error(e.message) }
  }
  return (
    <>
      <Typography.Title level={4} style={{ marginTop: 16 }}>에이전트리스 서버 접속 준비 (AIX·Solaris·Windows 2008)</Typography.Title>
      <Typography.Paragraph>
        에이전트를 설치하는 서버는 매니저로 나가는 연결만 쓰므로 따로 열 필요가 없습니다.
        SSH/WinRM 으로 점검하는 서버는 아래 스크립트를 각 서버에서 <b>root / 관리자 권한으로 한 번</b> 실행하면 매니저 IP 만 접속을 허용합니다.
      </Typography.Paragraph>
      <ul style={{ marginTop: 0 }}>
        <li><b>AIX / Solaris / Linux (.sh)</b>: <code>/etc/hosts.allow</code> 에 <code>sshd: 매니저IP</code> 추가(기존 파일 백업, 중복 추가 안 함), firewalld 는 자동 허용, Solaris IP Filter·AIX 필터는 넣을 규칙을 안내</li>
        <li><b>Windows (.bat)</b>: WinRM 활성화(자동 시작) + 매니저 IP 만 5985/tcp 허용하는 방화벽 규칙 추가</li>
      </ul>
      <Space wrap style={{ marginBottom: 8 }}>
        <Typography.Text>매니저 IP</Typography.Text>
        <Input value={ips} onChange={(e) => setIps(e.target.value)} style={{ width: 320 }} placeholder="대상 서버에서 보이는 매니저 IP (여러 개는 쉼표)" />
        <Button onClick={() => get('unix')}>AIX·Solaris·Linux 스크립트 (.sh)</Button>
        <Button onClick={() => get('windows')}>Windows 스크립트 (.bat)</Button>
      </Space>
      <Typography.Paragraph type="secondary">
        매니저와 대상 서버 사이에 NAT 가 있으면, 대상 서버 쪽에서 보이는 주소를 적으세요. 실행 방법: <code>sh hs-agentless-prep.sh</code> / 관리자 명령 프롬프트에서 <code>hs-agentless-prep.bat</code>
      </Typography.Paragraph>
    </>
  )
}

export function Releases() {
  const { message } = App.useApp()
  const [rows, setRows] = useState<any[]>([])
  const [targets, setTargets] = useState<any[]>([])
  const [push, setPush] = useState<any>(null)
  const [pushIds, setPushIds] = useState<number[]>([])
  const [form] = Form.useForm()
  const [file, setFile] = useState<File | null>(null)
  const load = () => api('/api/agent/releases').then(setRows)
  useEffect(() => { load(); api('/api/targets').then((t) => setTargets(t.filter((x: any) => x.connection === 'agent' && x.status === 'online'))) }, [])
  const upload = async () => {
    const v = await form.validateFields()
    if (!file) return message.error('파일을 선택하세요')
    const fd = new FormData()
    fd.append('version', v.version); fd.append('variant', v.variant); fd.append('file', file)
    await api('/api/agent/releases', { form: fd })
    message.success('업로드했습니다 (매니저 키로 서명됨)'); form.resetFields(); setFile(null); load()
  }
  const doPush = async () => {
    const r = await api('/api/agent/releases/push', { body: { release: push.name, target_ids: pushIds } })
    Modal.info({ title: '배포 결과', content: <pre>{JSON.stringify(r, null, 1)}</pre> })
    setPush(null)
  }
  return (
    <>
      <Typography.Paragraph type="secondary">새 에이전트 바이너리를 올리면 매니저가 Ed25519 로 서명합니다. 에이전트는 등록 시 받은 공개키로 서명을 검증한 뒤에만 교체·재시작합니다. 이전 버전은 *.old 로 보관됩니다.</Typography.Paragraph>
      <Form form={form} layout="inline" style={{ marginBottom: 12 }}>
        <Form.Item name="version" label="버전" rules={[{ required: true }]}><Input placeholder="1.0.1" /></Form.Item>
        <Form.Item name="variant" label="종류" rules={[{ required: true }]}>
          <Select style={{ width: 230 }} options={['linux-amd64', 'linux-amd64-legacy', 'linux-386-legacy', 'windows-amd64.exe', 'windows-amd64-legacy.exe', 'windows-386-legacy.exe'].map((v) => ({ value: v, label: v }))} />
        </Form.Item>
        <Upload beforeUpload={(f) => { setFile(f); return false }} maxCount={1} showUploadList={!!file}><Button icon={<UploadOutlined />}>파일</Button></Upload>
        <Button type="primary" onClick={upload} style={{ marginLeft: 8 }}>업로드</Button>
      </Form>
      <Table<any> tableLayout="fixed" size="small" rowKey="name" dataSource={rows} pagination={false} columns={[
        { title: '버전', dataIndex: 'version' }, { title: '종류', dataIndex: 'variant' },
        { title: 'SHA-256', dataIndex: 'sha256', ellipsis: true, render: (v) => <span className="mono">{v}</span> },
        { title: '업로드', render: (_, r) => <>{renderName(r.uploaded_by)}{fmt(r.uploaded_at)}</> },
        { title: '', render: (_, r) => <Button size="small" onClick={() => { setPush(r); setPushIds([]) }}>배포</Button> },
      ]} />
      <Modal open={!!push} title={renderName(`배포: ${push?.name}`)} onOk={doPush} onCancel={() => setPush(null)} okButtonProps={{ disabled: !pushIds.length }}>
        <Typography.Paragraph type="secondary">온라인 에이전트 중 대상 선택 (OS/아키텍처가 맞는 서버만 선택하세요)</Typography.Paragraph>
        <TargetPicker targets={targets} value={pushIds} onChange={setPushIds} emptyMeansAll={false} title="배포할 에이전트 선택" />
      </Modal>
    </>
  )
}
