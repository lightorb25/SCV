import { renderName } from '../components/NameText'
import { useEffect, useMemo, useState } from 'react'
import { Card, Col, Empty, Progress, Row, Select, Statistic, Table, Tag } from 'antd'
import { useNavigate } from 'react-router-dom'
import { api, fmt, statusRank } from '../api'
import Chart from '../components/Chart'
import { useTheme } from '../theme'

// 의미 색상: 양호=녹색, 취약=적색, 수동=황색, N/A=회색, 오류=보라 (결과 표/엑셀과 동일)
const SC: Record<string, string> = { PASS: '#0aac23', FAIL: '#dc3c3d', MANUAL: '#fbb315', NA: '#9e9e9e', ERROR: '#6a1b9a' }
const SL: Record<string, string> = { PASS: '양호', FAIL: '취약', MANUAL: '수동점검', NA: 'N/A', ERROR: '오류' }

export default function Dashboard() {
  const [d, setD] = useState<any>(null)
  const [groups, setGroups] = useState<any[]>([])
  const [gid, setGid] = useState<number | undefined>()
  const { p } = useTheme()
  const nav = useNavigate()
  useEffect(() => { api('/api/groups').then(setGroups) }, [])
  useEffect(() => {
    const load = () => api('/api/dashboard' + (gid ? `?group_id=${gid}` : '')).then(setD)
    load()
    const t = setInterval(load, 30000)
    return () => clearInterval(t)
  }, [gid])

  const pie = useMemo(() => d && ({
    tooltip: { trigger: 'item', formatter: '{b}: {c}건 ({d}%)' },
    legend: { bottom: 0, type: 'scroll', itemWidth: 10, itemHeight: 10,
      formatter: (name: string) => {
        const key = Object.keys(SL).find(k => SL[k] === name) || name
        return `${name} ${d.summary.status[key]}`
      } },
    series: [{ type: 'pie', center: ['50%', '43%'], radius: ['42%', '72%'], padAngle: 1, itemStyle: { borderColor: p.chartBorder, borderWidth: 2 }, label: { show: false },
      data: Object.entries(d.summary.status).sort(([a], [b]) => statusRank(a) - statusRank(b)).map(([k, v]) => ({ name: SL[k] || k, value: v, itemStyle: { color: SC[k] } })) }],
  }), [d, p])
  const sev = useMemo(() => d && ({
    tooltip: { trigger: 'axis' }, grid: { left: 40, right: 20, top: 20, bottom: 30 },
    xAxis: { type: 'category', data: ['상', '중', '하'] }, yAxis: { type: 'value', minInterval: 1 },
    series: [{ type: 'bar', barMaxWidth: 32, itemStyle: { borderRadius: [4, 4, 0, 0] }, data: ['상', '중', '하'].map((k) => d.severity_fail[k]),
      color: '#dc3c3d', label: { show: true, position: 'top', color: p.chartText } }],
  }), [d, p])
  const trend = useMemo(() => d && ({
    tooltip: { trigger: 'axis' }, grid: { left: 40, right: 20, top: 20, bottom: 30 },
    xAxis: { type: 'category', data: d.trend.map((t: any) => fmt(t.date).slice(0, 13)) },
    yAxis: { type: 'value', min: 0, max: 100, axisLabel: { formatter: '{value}%' } },
    series: [{ type: 'line', name: '양호율', lineStyle: { width: 2 }, symbolSize: 8, data: d.trend.map((t: any) => t.rate), itemStyle: { color: p.primary }, areaStyle: { opacity: 0.08 } }],
  }), [d, p])

  if (!d) return null
  const s = d.summary
  return (
    <>
      <div className="page-title"><h2>대시보드</h2>
        <Select style={{ width: 200 }} value={gid ?? ''} onChange={(v) => setGid(v ? Number(v) : undefined)}
          options={[{ value: '', label: '전체 그룹' }, ...groups.map((g) => ({ value: g.id, label: g.name }))]} />
      </div>
      <Row gutter={[16, 16]} className="stat-grid">
        <Col span={8} xl={4}><Card className="stat-card"><Statistic title="전체 양호율" value={s.rate ?? '-'} suffix={s.rate != null ? '%' : ''} /></Card></Col>
        <Col span={8} xl={4}><Card className="stat-card"><Statistic title="대상 서버" value={s.targets} suffix={<small>/ 점검 {s.scanned}</small>} /></Card></Col>
        <Col span={8} xl={4}><Card className="stat-card"><Statistic title="에이전트 온라인" value={s.agents_online} suffix={<small>/ {s.agents}</small>} /></Card></Col>
        <Col span={8} xl={4}><Card className="stat-card clickable" onClick={() => nav('/targets?chip=stale')} style={{ cursor: 'pointer' }}>
          <Statistic title={`미점검 · ${s.stale_days}일 경과`} value={s.stale} styles={{ content: { color: s.stale ? '#fbb315' : undefined } }}
            suffix={<small>(미점검 {s.never})</small>} /></Card></Col>
        <Col span={8} xl={4}><Card className="stat-card"><Statistic title="취약 항목" value={s.status.FAIL || 0} styles={{ content: { color: '#dc3c3d' } }} /></Card></Col>
        <Col span={8} xl={4}><Card className="stat-card clickable" onClick={() => nav('/targets')} style={{ cursor: 'pointer' }}><Statistic title="승인 대기" value={s.pending} styles={{ content: { color: s.pending ? '#fbb315' : undefined } }} /></Card></Col>
      </Row>
      <Row gutter={[16, 16]} style={{ marginTop: 16 }}>
        <Col span={8}><Card title="판정 분포" size="small">{Object.keys(s.status).length ? <Chart option={pie} /> : <Empty />}</Card></Col>
        <Col span={8}><Card title="중요도별 취약 건수" size="small"><Chart option={sev} /></Card></Col>
        <Col span={8}><Card title="양호율 추이 (최근 90일)" size="small">{d.trend.length ? <Chart option={trend} /> : <Empty />}</Card></Col>
      </Row>
      <Row gutter={[16, 16]} style={{ marginTop: 16 }}>
        <Col span={24} xl={12}>
          <Card title="양호율 낮은 서버 Top 20" size="small">
            <Table<any> tableLayout="fixed" size="small" rowKey="id" pagination={false} scroll={{ x: 660, y: 330 }} dataSource={d.targets}
              onRow={(r) => ({ onClick: () => nav(`/results?target_id=${r.id}`), style: { cursor: 'pointer' } })}
              columns={[
                { title: '서버', dataIndex: 'name', align: 'left', render: renderName, width: 220 }, { title: 'OS', dataIndex: 'os', ellipsis: true }, { title: '그룹', dataIndex: 'group', align: 'left', render: renderName },
                { title: '양호율', dataIndex: 'rate', width: 160, render: (v) => v == null ? '-' : <Progress percent={v} size="small" strokeColor={v >= 90 ? '#0aac23' : v >= 70 ? '#fbb315' : '#dc3c3d'} /> },
                { title: '취약', dataIndex: 'fail', width: 60, render: (v) => <Tag color={v ? 'red' : 'default'}>{v}</Tag> },
              ]} />
          </Card>
        </Col>
        <Col span={24} xl={12}>
          <Card title="취약 서버가 많은 항목 Top 15" size="small">
            <Table<any> tableLayout="fixed" size="small" rowKey={(r) => r.pack + r.code} pagination={false} dataSource={d.top_fail_items} scroll={{ x: 660, y: 330 }}
              onRow={(r) => ({ onClick: () => nav(`/results?status=FAIL&q=${r.code}`), style: { cursor: 'pointer' } })}
              columns={[
                { title: '코드', dataIndex: 'code', width: 90 }, { title: '항목', dataIndex: 'title', align: 'left', render: renderName },
                { title: '중요도', dataIndex: 'severity', width: 70, render: (v) => <Tag color={v === '상' ? 'red' : v === '중' ? 'orange' : 'default'}>{v}</Tag> },
                { title: '취약 서버', dataIndex: 'fail', width: 90, render: (v, r) => `${v} / ${r.total}` },
              ]} />
          </Card>
        </Col>
      </Row>
      <Row gutter={[16, 16]} style={{ marginTop: 16 }}>
        <Col span={24} xl={12}>
          <Card title="그룹별 현황" size="small">
            <Table<any> tableLayout="fixed" size="small" rowKey="group" pagination={false} scroll={{ x: 660, y: 330 }} dataSource={d.by_group}
              columns={[
                { title: '그룹', dataIndex: 'group', align: 'left', render: renderName, sorter: (a, b) => a.group.localeCompare(b.group) },
                { title: '서버', dataIndex: 'servers', width: 70, sorter: (a, b) => a.servers - b.servers },
                { title: '점검됨', dataIndex: 'scanned', width: 80, render: (v, r) => <span style={{ color: v < r.servers ? '#fbb315' : undefined }}>{v}</span> },
                { title: '양호율', dataIndex: 'rate', width: 170, sorter: (a, b) => (a.rate ?? -1) - (b.rate ?? -1), defaultSortOrder: 'ascend',
                  render: (v) => v == null ? '-' : <Progress percent={v} size="small" strokeColor={v >= 90 ? '#0aac23' : v >= 70 ? '#fbb315' : '#dc3c3d'} /> },
                { title: '취약', dataIndex: 'fail', width: 70, sorter: (a, b) => a.fail - b.fail, render: (v) => <Tag color={v ? 'red' : 'default'}>{v}</Tag> },
              ]} />
          </Card>
        </Col>
        <Col span={24} xl={12}>
          <Card title={`오래 점검되지 않은 서버 (${s.stale}대)`} size="small"
            extra={s.stale > 0 && <a onClick={() => nav('/targets?chip=stale')}>전체 보기</a>}>
            <Table<any> tableLayout="fixed" size="small" rowKey="id" pagination={false} scroll={{ x: 660, y: 330 }} dataSource={d.stale}
              onRow={(r) => ({ onClick: () => nav(`/results?target_id=${r.id}`), style: { cursor: 'pointer' } })}
              columns={[
                { title: '서버', dataIndex: 'name', align: 'left', render: renderName, width: 220 }, { title: 'IP', dataIndex: 'ip', width: 130 },
                { title: '그룹', dataIndex: 'group', align: 'left', render: renderName, width: 120, ellipsis: true },
                { title: '마지막 점검', dataIndex: 'last_scan_at', width: 150, render: (v) => v ? fmt(v) : <Tag color="red">미점검</Tag> },
              ]} />
          </Card>
        </Col>
      </Row>
    </>
  )
}
