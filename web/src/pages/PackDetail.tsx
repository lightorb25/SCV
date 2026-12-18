import NameText, { renderName } from '../components/NameText'
import { EditorDrawer } from '../components/Editor'
import { useEffect, useState } from 'react'
import { useParams } from 'react-router-dom'
import {
  Alert, App, Button, Card, Descriptions, Form, Input, InputNumber, Modal, Popconfirm, Select, Space, Switch, Table, Tabs, Tag, Typography,
} from 'antd'
import { DownloadOutlined, HistoryOutlined, PlayCircleOutlined, PlusOutlined } from '@ant-design/icons'
import { api, download, fmt, STATUS } from '../api'
import { isMaster, useAuth } from '../auth'

const SEV_COLOR: Record<string, string> = { 상: 'red', 중: 'orange', 하: 'default' }

export default function PackDetail() {
  const { id } = useParams()
  const { user } = useAuth()
  const { message } = App.useApp()
  const [p, setP] = useState<any>(null)
  const [item, setItem] = useState<any>(null)
  const [judgeTypes, setJudgeTypes] = useState<Record<string, string>>({})
  const [form] = Form.useForm()
  const load = () => api(`/api/packs/${id}`).then((d) => { setP(d); form.setFieldsValue(d) })
  useEffect(() => { load(); api('/api/judge-types').then(setJudgeTypes) }, [id])
  if (!p) return null

  const savePack = async () => {
    const v = await form.validateFields()
    await api(`/api/packs/${id}`, { method: 'PATCH', body: v })
    message.success('저장했습니다 (변경 이력에 기록)'); load()
  }
  const toggle = async (it: any, enabled: boolean) => { await api(`/api/items/${it.id}`, { method: 'PATCH', body: { enabled } }); load() }
  const vars = { ...(p.detected_variables || {}), ...(p.variables || {}) }

  return (
    <>
      <div className="page-title">
        <h2><NameText value={p.name} /></h2>
        <Space>
          <Button icon={<DownloadOutlined />} onClick={() => download(`/api/packs/${id}/script`, `${p.key}.txt`)}>조립 스크립트 받기</Button>
          <Button icon={<DownloadOutlined />} onClick={() => download(`/api/packs/${id}/export`, `${p.key}.json`)}>팩 내보내기</Button>
        </Space>
      </div>
      <Tabs items={[
        { key: 'items', label: `점검 항목 (${p.item_count})`, children: (
          <Card size="small" extra={<Button icon={<PlusOutlined />} onClick={() => setItem({ pack_id: p.id, kind: 'check', severity: '중', judge_type: 'regex_match', enabled: true, body: '' })}>항목 추가</Button>}>
            <Table<any> tableLayout="fixed" scroll={{ x: 1080 }} size="small" rowKey="id" dataSource={p.items} pagination={false}
              rowClassName={(r) => r.kind === 'shared' ? 'shared-row' : ''}
              columns={[
                { title: '순서', dataIndex: 'seq', width: 60 },
                { title: '코드', dataIndex: 'code', width: 100, render: (v, r) => r.kind === 'shared' ? <Tag>공통 수집</Tag> : <b>{v}</b> },
                { title: '항목', dataIndex: 'title', align: 'left', render: (v, r) => renderName(r.note ? `${v} (${r.note})` : v) },
                { title: '중요도', dataIndex: 'severity', width: 70, render: (v) => v && <Tag color={SEV_COLOR[v]}>{v}</Tag> },
                { title: '판정', dataIndex: 'judge_type', width: 130, render: (v, r) => r.kind === 'shared' ? '-' : v === 'script' ? '스크립트' : <Tag color="blue">{v}</Tag> },
                { title: '사용', dataIndex: 'enabled', width: 70, render: (v, r) => r.kind === 'check' ? <Switch size="small" checked={v} onChange={(c) => toggle(r, c)} /> : '항상' },
                { title: '수정', width: 170, render: (_, r) => <span style={{ fontSize: 12 }}>r{r.revision} {r.updated_by}</span> },
                { title: '', width: 70, render: (_, r) => <Button size="small" onClick={async () => setItem(await api(`/api/items/${r.id}`))}>편집</Button> },
              ]} />
          </Card>) },
        { key: 'vars', label: '환경 변수', children: (
          <Card size="small">
            <Typography.Paragraph type="secondary">스크립트 [환경 설정] 블록의 값입니다. 여기서 바꾸면 실행 시 치환됩니다 (스크립트 원문은 그대로).</Typography.Paragraph>
            <VarEditor vars={vars} onSave={async (v) => { await api(`/api/packs/${id}`, { method: 'PATCH', body: { variables: v } }); message.success('저장했습니다'); load() }} />
          </Card>) },
        { key: 'settings', label: '팩 설정 / 공통부', children: (
          <Card size="small" extra={<Space><Revisions entity="pack" id={p.id} /><Button type="primary" onClick={savePack}>저장</Button></Space>}>
            <Descriptions size="small" bordered column={3} style={{ marginBottom: 16 }} items={[
              { label: '키', children: p.key }, { label: '플랫폼', children: p.platform }, { label: '실행 셸', children: p.shell },
            ]} />
            <Form form={form} layout="vertical">
              <Space size="large" wrap>
                <Form.Item name="name" label="이름"><Input style={{ width: 280 }} /></Form.Item>
                <Form.Item name="os_match" label="OS 조건 (정규식, 비우면 플랫폼 전체)" extra='"os_family os_name os_version" 에 대해 검사. 예: linux|aix'><Input style={{ width: 280 }} /></Form.Item>
                <Form.Item name="timeout" label="타임아웃(초)"><InputNumber min={30} /></Form.Item>
                <Form.Item name="encoding" label="파일 인코딩"><Select style={{ width: 160 }} options={[{ value: 'utf8', label: 'UTF-8' }, { value: 'ansi', label: '시스템 ANSI (CP949)' }]} /></Form.Item>
                <Form.Item name="enabled" label="사용" valuePropName="checked"><Switch /></Form.Item>
              </Space>
              <Form.Item name="description" label="설명"><Input /></Form.Item>
              <Form.Item name="prelude" label={p.shell === 'cli' ? '공통부: 항목보다 먼저 한 번 실행할 장비 명령 (# 줄은 주석)' : '공통부 (prelude): 모든 항목보다 먼저 실행되는 변수·함수·수집 코드'}><Input.TextArea rows={16} className="mono" /></Form.Item>
              {p.shell !== 'cli' && <Form.Item name="adapter" label="어댑터: 항목 결과를 매니저 마커(@@HS@@)로 출력하도록 재정의하는 코드"><Input.TextArea rows={10} className="mono" /></Form.Item>}
              {p.shell === 'cmd' && <Form.Item name="subroutines" label="서브루틴 (배치 :LABEL 함수, 스크립트 끝에 붙음)"><Input.TextArea rows={14} className="mono" /></Form.Item>}
            </Form>
          </Card>) },
        { key: 'help', label: '작성 방법', children: <Help shell={p.shell} /> },
      ]} />
      {item && <ItemEditor item={item} pack={p} judgeTypes={judgeTypes} canDelete={isMaster(user) || true} onClose={(ch) => { setItem(null); if (ch) load() }} />}
    </>
  )
}

function VarEditor({ vars, onSave }: { vars: Record<string, string>; onSave: (v: Record<string, string>) => void }) {
  const [v, setV] = useState(vars)
  useEffect(() => setV(vars), [JSON.stringify(vars)])
  if (!Object.keys(v).length) return <Typography.Text type="secondary">환경 변수가 없습니다</Typography.Text>
  return (
    <>
      {Object.entries(v).map(([k, val]) => (
        <div key={k} style={{ display: 'flex', gap: 8, marginBottom: 8, alignItems: 'center' }}>
          <code style={{ width: 160 }}>{k}</code>
          <Input value={val} onChange={(e) => setV({ ...v, [k]: e.target.value })} style={{ maxWidth: 420 }} />
        </div>
      ))}
      <Button type="primary" onClick={() => onSave(v)}>저장</Button>
    </>
  )
}

function ItemEditor({ item, pack, judgeTypes, onClose }: { item: any; pack: any; judgeTypes: Record<string, string>; canDelete: boolean; onClose: (c: boolean) => void }) {
  const { message } = App.useApp()
  const [form] = Form.useForm()
  const [targets, setTargets] = useState<any[]>([])
  const [testTarget, setTestTarget] = useState<number>()
  const [testRes, setTestRes] = useState<any>(null)
  const [testing, setTesting] = useState(false)
  const jt = Form.useWatch('judge_type', form)
  useEffect(() => { api('/api/targets').then((t) => setTargets(t.filter((x: any) => x.platform === pack.platform && x.approved))) }, [])
  const save = async () => {
    const v = await form.validateFields()
    if (item.id) await api(`/api/items/${item.id}`, { method: 'PATCH', body: v })
    else await api(`/api/packs/${pack.id}/items`, { body: v })
    message.success('저장했습니다'); onClose(true)
  }
  const test = async () => {
    if (!item.id) return message.warning('먼저 저장하세요')
    if (!testTarget) return message.warning('테스트할 서버를 선택하세요')
    setTesting(true); setTestRes(null)
    try { setTestRes(await api(`/api/items/${item.id}/test`, { body: { target_id: testTarget } })) } catch (e: any) { message.error(e.message) } finally { setTesting(false) }
  }
  const del = async () => { await api(`/api/items/${item.id}`, { method: 'DELETE' }); onClose(true) }
  const placeholder = pack.shell === 'sh'
    ? (jt === 'script' ? 'hdr XX-01 상 "항목명"\nev "증적 출력"\nif ...; then res 양호 "현황"; else res 취약 "현황"; fi' : 'grep -i "^PASS_MAX_DAYS" /etc/login.defs')
    : pack.shell === 'cmd' ? 'reg query "HKLM\\..." /v Value'
    : pack.shell === 'cli' ? 'show running-config | include ^service password-encryption\n(장비에서 실행할 show 명령, 한 줄에 하나)' : 'Get-ItemProperty -Path "HKLM:\\..."'
  return (
    <EditorDrawer size={900} onSave={save} title={item.id ? `${item.code || '공통 수집'} 편집` : '항목 추가'} onClose={() => onClose(false)}
      extra={<Space>{item.id && <Revisions entity="item" id={item.id} />}{item.id && <Popconfirm title="삭제할까요?" onConfirm={del}><Button danger>삭제</Button></Popconfirm>}</Space>}>
      <Form form={form} layout="vertical" initialValues={item}>
        <Space wrap>
          <Form.Item name="code" label="코드" rules={[{ required: item.kind !== 'shared' }]}><Input style={{ width: 120 }} disabled={item.kind === 'shared'} /></Form.Item>
          <Form.Item name="title" label="항목명" rules={[{ required: true }]}><Input style={{ width: 360 }} /></Form.Item>
          <Form.Item name="severity" label="중요도"><Select style={{ width: 80 }} options={['상', '중', '하'].map((v) => ({ value: v, label: v }))} /></Form.Item>
          <Form.Item name="category" label="분류"><Input style={{ width: 140 }} /></Form.Item>
          <Form.Item name="enabled" label="사용" valuePropName="checked"><Switch /></Form.Item>
        </Space>
        {item.kind !== 'shared' && (
          <Space wrap align="start">
            <Form.Item name="judge_type" label="판정 방식"><Select style={{ width: 340 }} options={Object.entries(judgeTypes).map(([k, v]) => ({ value: k, label: `${k} - ${v}` }))} /></Form.Item>
            {jt && !['script', 'manual'].includes(jt) && <Form.Item name="judge_expr" label="판정 기준" extra={jt === 'numeric' ? '예: <= 90' : jt === 'exit_code' ? '예: 0' : jt === 'builtin' ? '내장 규칙 이름[:기준값] 예: ios.n07:10 (세션 종료 10분), ios.n04:5' : '정규식'}><Input style={{ width: 360 }} className="mono" /></Form.Item>}
          </Space>
        )}
        <Form.Item name="body" label={pack.shell === 'cli' ? '장비 명령 (한 줄에 하나, show 명령만)' : '스크립트 본문'} extra={pack.shell === 'cli' ? '매니저가 SSH/Telnet 으로 접속해 페이징 해제·enable 후 실행합니다. 출력(### 명령 아래)을 판정 기준으로 평가하고, 비밀번호·커뮤니티 문자열은 가려서 저장합니다' : jt === 'script' ? '공통부의 함수(hdr/res, :HDR/:RES, It-Begin/It-End 등)를 사용해 직접 판정합니다' : '출력과 종료코드를 매니저가 판정 기준으로 평가합니다'}>
          <Input.TextArea rows={18} className="mono" placeholder={placeholder} />
        </Form.Item>
        <Form.Item name="description" label="점검 내용 설명"><Input.TextArea rows={2} /></Form.Item>
        <Form.Item name="remediation" label="조치 방법 (엑셀 리포트에 포함)"><Input.TextArea rows={3} /></Form.Item>
      </Form>
      {item.id && item.kind !== 'shared' && (
        <Card size="small" title="테스트 실행 (결과는 저장되지 않음)">
          <Space>
            <Select style={{ width: 320 }} placeholder="서버 선택" value={testTarget} onChange={setTestTarget} showSearch optionFilterProp="label"
              options={targets.map((t) => ({ value: t.id, label: `${t.name} (${t.os_name} ${t.os_version})` }))} />
            <Button icon={<PlayCircleOutlined />} loading={testing} onClick={test}>실행</Button>
          </Space>
          {testRes && (
            <div style={{ marginTop: 12 }}>
              <Tag color={STATUS[testRes.status]?.color}>{STATUS[testRes.status]?.label || testRes.status}</Tag> {testRes.detail} <span style={{ color: 'var(--scv-muted)' }}>({testRes.duration_ms}ms, exit {testRes.exit_code})</span>
              <pre className="evidence">{testRes.evidence || '(증적 없음)'}</pre>
              {testRes.stderr && <><Typography.Text type="danger">stderr</Typography.Text><pre className="evidence">{testRes.stderr}</pre></>}
            </div>
          )}
        </Card>
      )}
    </EditorDrawer>
  )
}

function Revisions({ entity, id }: { entity: string; id: number }) {
  const [rows, setRows] = useState<any[] | null>(null)
  const [view, setView] = useState<any>(null)
  return (
    <>
      <Button icon={<HistoryOutlined />} onClick={async () => setRows(await api(`/api/revisions/${entity}/${id}`))}>변경 이력</Button>
      <Modal open={!!rows} width={900} footer={null} title="변경 이력 (수정 직전 스냅샷)" onCancel={() => { setRows(null); setView(null) }}>
        <Table<any> tableLayout="fixed" size="small" rowKey="id" dataSource={rows || []} pagination={{ pageSize: 8 }} columns={[
          { title: '리비전', dataIndex: 'revision', width: 80 }, { title: '변경자', dataIndex: 'changed_by', align: 'left', render: renderName },
          { title: '시각', dataIndex: 'changed_at', render: fmt }, { title: '', render: (_, r) => <Button size="small" onClick={() => setView(r)}>보기</Button> },
        ]} />
        {view && <pre className="evidence">{Object.entries(view.snapshot).map(([k, v]) => `## ${k}\n${typeof v === 'string' ? v : JSON.stringify(v)}`).join('\n\n')}</pre>}
      </Modal>
    </>
  )
}

function Help({ shell }: { shell: string }) {
  if (shell === 'cli') return (
    <Card size="small">
      <Alert type="info" showIcon style={{ marginBottom: 12 }} title="네트워크 장비 팩은 스크립트가 아니라 장비에서 실행할 show 명령 목록입니다. 매니저가 SSH(또는 대상별로 허용한 Telnet)로 접속해 페이징을 끄고 enable 한 뒤 항목 명령을 실행합니다. 같은 명령은 한 번만 실행합니다." />
      <Typography.Title level={5}>항목 본문 (한 줄에 명령 하나)</Typography.Title>
      <pre className="evidence">{'show running-config | include ^service password-encryption\nshow running-config | section ^line vty'}</pre>
      <Typography.Title level={5}>판정 방식</Typography.Title>
      <Typography.Paragraph>builtin: 내장 규칙(ios.n01 ~ ios.n38). 판정 기준에 규칙 이름과 ':' 뒤 기준값을 적습니다 (예: ios.n07:10, ios.n04:5, ios.n13:16000).
        직접 만든 항목은 regex_match / regex_not_match / manual 을 쓸 수 있습니다 (출력 전체에 정규식 적용).</Typography.Paragraph>
      <Typography.Paragraph type="secondary">장비가 명령을 거부하면(% Invalid input 등) 해당 항목은 수동점검으로 표시됩니다. 비밀번호·해시·SNMP 커뮤니티 문자열은 판정 후 가려서 저장합니다.</Typography.Paragraph>
    </Card>
  )
  return (
    <Card size="small">
      <Alert type="info" showIcon style={{ marginBottom: 12 }} title="점검 시 매니저는 [공통부 + 어댑터 + 사용 중인 항목 본문 (+서브루틴)] 을 하나의 스크립트로 조립해 서버당 한 번 실행하고, 항목별 결과를 파싱해 저장합니다." />
      <Typography.Title level={5}>1) 스크립트 판정 (기존 방식)</Typography.Title>
      <pre className="evidence">{shell === 'sh' ? 'hdr NEW-01 중 "항목명"\nev "증적으로 남길 내용"\nif 조건; then\n  res 양호 "현황 요약"\nelse\n  res 취약 "현황 요약"\nfi'
        : shell === 'cmd' ? 'call :HDR NEW-01 중 "항목명"\n>>"%RPT%" echo   증적으로 남길 내용\nset "D=현황 요약"\ncall :RES NEW-01 중 양호'
        : 'It-Begin "NEW-01" "중" "항목명"\nEV "증적으로 남길 내용"\nIt-Add "대상" "양호" "현황 요약"\nIt-End "대상 목록"'}</pre>
      <Typography.Title level={5}>2) 매니저 판정 (간단한 명령 + 규칙)</Typography.Title>
      <Typography.Paragraph>판정 방식을 regex_match / regex_not_match / exit_code / numeric / manual 로 지정하면, 본문의 출력과 종료코드를 매니저가 평가합니다. 본문에는 명령만 작성하면 됩니다.</Typography.Paragraph>
      <Typography.Title level={5}>3) 마커 프로토콜</Typography.Title>
      <pre className="evidence">{'@@HS@@ BEGIN <코드>\n(증적)\n@@HS@@ RESULT <코드> <양호|취약|수동점검|N/A>\n@@HS@@ DETAIL <현황>\n@@HS@@ END <코드>'}</pre>
    </Card>
  )
}
