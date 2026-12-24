import { useEffect, useMemo, useState } from 'react'
import { Button, Card, Col, Form, Radio, Row, Select, Space, Typography } from 'antd'
import {
  AppstoreOutlined, BarChartOutlined, FileExcelOutlined, OrderedListOutlined, WarningOutlined,
} from '@ant-design/icons'
import { api } from '../api'
import { useReport } from '../components/useReport'
import TargetPicker from '../components/TargetPicker'

const SHEETS = [
  { icon: <BarChartOutlined />, title: '① 요약', desc: '판정 분포, 서버별 양호율 차트' },
  { icon: <OrderedListOutlined />, title: '② 상세 결과', desc: '서버·항목별 판정, 증적, 조치 방법' },
  { icon: <AppstoreOutlined />, title: '③ 서버×항목 매트릭스', desc: '한눈에 보는 서버별 항목 판정표' },
  { icon: <WarningOutlined />, title: '④ 취약 항목 목록', desc: '조치가 필요한 취약 항목만 모음' },
]

export default function Reports() {
  const [form] = Form.useForm()
  const [jobs, setJobs] = useState<any[]>([])
  const [groups, setGroups] = useState<any[]>([])
  const [targets, setTargets] = useState<any[]>([])
  const { busy, run } = useReport()
  const scope = Form.useWatch('scope', form)
  const groupId = Form.useWatch('group_id', form)
  const targetIds: number[] | undefined = Form.useWatch('target_ids', form)
  useEffect(() => {
    api('/api/scans?size=100').then((r) => setJobs(r.items.filter((j: any) => j.status === 'done')))
    api('/api/groups').then(setGroups); api('/api/targets').then(setTargets)
  }, [])
  // 그룹을 고르면 서버 선택지도 그 그룹 서버만
  const groupTargets = useMemo(() => targets.filter((t) => !groupId || t.group_id === groupId), [targets, groupId])
  const count = targetIds?.length || groupTargets.length
  const go = async () => {
    const v = form.getFieldsValue()
    const q = new URLSearchParams()
    if (v.scope === 'job' && v.job_id) q.set('job_id', v.job_id)
    if (v.group_id) q.set('group_id', v.group_id)
    if (v.target_ids?.length) q.set('target_ids', v.target_ids.join(','))
    if (v.severity) q.set('severity', v.severity)
    await run(q.toString())
  }
  return (
    <>
      <div className="page-title"><h2>엑셀 리포트</h2></div>
      <Card title="리포트 조건">
        <Form form={form} layout="vertical" initialValues={{ scope: 'latest', group_id: '', severity: '', target_ids: [] }}>
          <Row gutter={16}>
            <Col xs={24} md={12} xl={6}>
              <Form.Item name="scope" label="범위">
                <Radio.Group optionType="button" buttonStyle="solid"
                  options={[{ value: 'latest', label: '서버별 최신 결과' }, { value: 'job', label: '특정 점검 작업' }]} />
              </Form.Item>
            </Col>
            {scope === 'job' && <Col xs={24} md={12} xl={6}>
              <Form.Item name="job_id" label="점검 작업"><Select showSearch optionFilterProp="label" placeholder="완료된 점검 작업 선택"
                options={jobs.map((j) => ({ value: j.id, label: `#${j.id} ${j.name}` }))} /></Form.Item>
            </Col>}
            <Col xs={24} md={12} xl={scope === 'job' ? 6 : 9}>
              <Form.Item name="group_id" label="그룹"><Select onChange={() => form.setFieldValue('target_ids', [])}
                options={[{ value: '', label: '전체 그룹' }, ...groups.map((g) => ({ value: g.id, label: g.name }))]} /></Form.Item>
            </Col>
            <Col xs={24} md={12} xl={scope === 'job' ? 6 : 9}>
              <Form.Item name="severity" label="중요도"><Select options={[{ value: '', label: '전체 (상·중·하)' }, ...['상', '중', '하'].map((v) => ({ value: v, label: v }))]} /></Form.Item>
            </Col>
            <Col span={24}>
              <Form.Item name="target_ids" label="서버">
                <TargetPicker targets={groupTargets} allLabel={groupId ? '그룹 전체 서버' : '전체 서버'} title="리포트에 넣을 서버 선택" />
              </Form.Item>
            </Col>
          </Row>
          <Space style={{ width: '100%', justifyContent: 'flex-end' }}>
            <Typography.Text type="secondary">포함 서버 <b>{count}</b>대</Typography.Text>
            <Button type="primary" size="large" icon={<FileExcelOutlined />} loading={busy} onClick={go}>엑셀 다운로드</Button>
          </Space>
        </Form>
      </Card>
      <Card title="시트 구성" style={{ marginTop: 16 }}>
        <Row gutter={[16, 16]}>
          {SHEETS.map((s) => (
            <Col key={s.title} xs={24} md={12} xl={6}>
              <Card size="small" style={{ height: '100%', background: 'var(--scv-subtle)' }}>
                <Space align="start">
                  <span style={{ fontSize: 22, color: 'var(--scv-accent)' }}>{s.icon}</span>
                  <span><b>{s.title}</b><br /><Typography.Text type="secondary">{s.desc}</Typography.Text></span>
                </Space>
              </Card>
            </Col>
          ))}
        </Row>
      </Card>
    </>
  )
}
