// 점검 결과에서 고른 항목을 자동 조치로 넘기는 창: 조치할 수 있는 항목·영향·기준값을 확인하고 미리보기를 만든다
import { useEffect, useMemo, useState, type Key } from 'react'
import { useNavigate } from 'react-router-dom'
import { Alert, App, Collapse, Form, Input, Modal, Spin, Table, Tag, Typography } from 'antd'
import { api } from '../api'
import { renderName } from './NameText'

const RISK: Record<string, string> = { 낮음: 'default', 중간: 'orange', 높음: 'red' }
export const RiskTag = ({ v }: { v: string }) => v ? <Tag color={RISK[v]} style={{ margin: 0 }}>{v}</Tag> : <>-</>

export default function FixPlan({ ids, onClose }: { ids: number[]; onClose: () => void }) {
  const { message } = App.useApp()
  const nav = useNavigate()
  const [form] = Form.useForm()
  const [p, setP] = useState<any>(null)
  const [sel, setSel] = useState<Key[]>([])
  const [name, setName] = useState('')
  const [busy, setBusy] = useState(false)
  useEffect(() => {
    api('/api/fixes/plan', { body: { result_ids: ids } })
      .then((x) => { setP(x); setSel(x.items.filter((i: any) => i.risk !== '높음').map((i: any) => i.key)) })
      .catch((e) => { message.error(e.message); onClose() })
  }, [])
  const chosen: any[] = useMemo(() => p?.items.filter((i: any) => sel.includes(i.key)) || [], [p, sel])
  const params = chosen.flatMap((i) => i.params.map((x: any) => ({ ...x, item: i })))
  const high = p?.items.filter((i: any) => i.risk === '높음' && !sel.includes(i.key)).length || 0

  const go = async () => {
    const v = await form.validateFields()
    setBusy(true)
    try {
      const r = await api('/api/fixes', { body: { result_ids: ids, items: sel, params: v.params || {}, name } })
      message.success('미리보기를 시작했습니다. 서버 설정은 아직 바뀌지 않습니다'); nav(`/fixes?id=${r.id}`)
    } catch (e: any) { message.error(e.message) } finally { setBusy(false) }
  }
  return (
    <Modal open centered width={1080} style={{ maxWidth: '96vw' }} title="자동 조치" onCancel={onClose} onOk={go} confirmLoading={busy}
      okText={`${chosen.length}개 항목 미리보기`} okButtonProps={{ disabled: !chosen.length }}
      styles={{ body: { maxHeight: '72vh', overflow: 'auto' } }}>
      {!p ? <Spin style={{ width: '100%', padding: 40 }} /> : <>
        <Typography.Paragraph>
          {p.items.length > 0
            ? <>서버 <b>{p.servers}</b>대에서 조치할 수 있는 항목이 <b>{p.items.length}</b>개 있습니다. 먼저 미리보기만 실행하며, 바뀔 내용을 확인한 뒤 적용합니다.</>
            : '고른 결과 중에 자동으로 조치할 수 있는 항목이 없습니다.'}
          {p.passed > 0 && ` 이미 양호이거나 담당자가 양호로 판정한 ${p.passed}건은 뺐습니다.`}
        </Typography.Paragraph>
        {high > 0 && <Alert type="warning" showIcon style={{ marginBottom: 12 }} message={`위험도가 높은 항목 ${high}개는 선택하지 않은 상태입니다. 영향을 읽고 필요한 것만 고르세요.`} />}
        {p.blocked.length > 0 && <Alert type="warning" showIcon style={{ marginBottom: 12 }}
          message={`지금 실행할 수 없어 건너뛸 서버 ${p.blocked.length}대: ${p.blocked.slice(0, 8).map((b: any) => `${b.name}(${b.why})`).join(', ')}${p.blocked.length > 8 ? ' …' : ''}`} />}
        {p.items.length > 0 && <Table<any> tableLayout="fixed" size="small" rowKey="key" dataSource={p.items} pagination={false} scroll={{ x: 940, y: 360 }}
          rowSelection={{ selectedRowKeys: sel, onChange: setSel }}
          columns={[
            { title: '코드', dataIndex: 'code', width: 90 },
            { title: '항목', dataIndex: 'title', align: 'left', width: 230, render: renderName },
            { title: '서버', dataIndex: 'servers', width: 70, render: (v) => `${v}대` },
            { title: '위험도', dataIndex: 'risk', width: 80, render: (v) => <RiskTag v={v} />, sorter: (a, b) => Object.keys(RISK).indexOf(a.risk) - Object.keys(RISK).indexOf(b.risk) },
            { title: '바뀌는 점과 영향', dataIndex: 'impact', align: 'left' },
          ]} />}
        <Form form={form} layout="vertical" style={{ marginTop: 16 }}>
          {params.length > 0 && <>
            <h3 className="section-heading">기준값 (보안가이드라인 기준으로 채워져 있습니다)</h3>
            <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fill, minmax(300px, 1fr))', columnGap: 16 }}>
              {params.map((x) => <Form.Item key={`${x.item.key}/${x.name}`} name={['params', x.item.pack_key, x.name]} initialValue={x.default}
                label={`${x.item.code} ${x.label}`} rules={[{ pattern: new RegExp(x.pattern), message: '사용할 수 없는 값입니다' }]}><Input /></Form.Item>)}
            </div>
          </>}
          {p.items.length > 0 && <Form.Item label="작업 이름"><Input maxLength={200} value={name} onChange={(e) => setName(e.target.value)} placeholder="입력하지 않으면 날짜와 시간으로 정합니다" /></Form.Item>}
        </Form>
        {p.manual.length > 0 && <Collapse size="small" items={[{ key: 'm', label: `자동 조치를 지원하지 않아 직접 조치해야 하는 항목 ${p.manual.length}개`,
          children: p.manual.map((m: any) => <div key={m.key}>{m.code} {m.title} <Typography.Text type="secondary">({m.servers}대)</Typography.Text></div>) }]} />}
      </>}
    </Modal>
  )
}
