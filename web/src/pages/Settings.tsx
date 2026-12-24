import { useEffect, useState } from 'react'
import { App, Button, Card, Form, Input, InputNumber, Select, Switch, Tabs } from 'antd'
import { api } from '../api'

export default function SettingsPage() {
  const { message } = App.useApp()
  const [rows, setRows] = useState<any[]>([])
  const [form] = Form.useForm()
  const load = () => api('/api/settings').then((r) => { setRows(r); form.setFieldsValue(Object.fromEntries(r.map((x: any) => [x.key, x.value]))) })
  useEffect(() => { load() }, [])
  const save = async () => {
    await api('/api/settings', { method: 'PUT', body: form.getFieldsValue() })
    message.success('저장했습니다 (변경 내역은 감사 로그에 기록)'); load()
  }
  const cats = [...new Set(rows.map((r) => r.category))]
  const OPT_LABEL: Record<string, string> = { all: '전체 사용자', master: 'master 만', off: '사용 안 함' }
  const field = (r: any) => r.type === 'bool' ? <Switch /> : r.type === 'int' ? <InputNumber style={{ width: 200 }} /> :
    r.type === 'select' ? <Select style={{ width: 240 }} options={(r.options || []).map((o: string) => ({ value: o, label: OPT_LABEL[o] || o }))} /> :
    r.type === 'list' ? <Select mode="tags" style={{ width: '100%' }} tokenSeparators={['\n']} /> : <Input style={{ maxWidth: 520 }} />
  return (
    <>
      <div className="page-title"><h2>시스템 설정</h2><Button type="primary" onClick={save}>저장</Button></div>
      <Card>
        <Form form={form} layout="vertical">
          <Tabs items={cats.map((c) => ({
            key: c, label: c, forceRender: true, children: rows.filter((r) => r.category === c).map((r) => (
              <Form.Item key={r.key} name={r.key} label={r.label} extra={r.help} valuePropName={r.type === 'bool' ? 'checked' : 'value'}>{field(r)}</Form.Item>
            )),
          }))} />
        </Form>
      </Card>
    </>
  )
}
