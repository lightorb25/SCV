import { useState } from 'react'
import { Alert, Button, Card, Form, Input, Typography } from 'antd'
import { api } from '../api'

export default function SetupPage({ onDone }: { onDone: () => void }) {
  const [err, setErr] = useState('')
  const submit = async (v: any) => {
    if (v.password !== v.password2) return setErr('비밀번호 확인이 일치하지 않습니다')
    try { await api('/api/setup', { body: v }); onDone() } catch (e: any) { setErr(e.message) }
  }
  return (
    <div style={{ display: 'flex', justifyContent: 'center', paddingTop: '10vh' }}>
      <Card title="초기 설정" style={{ width: 480 }}>
        <Typography.Paragraph type="secondary">
          처음 실행되었습니다. 최고 권한(master) 계정을 만들고 기본 정보를 입력하세요. 이후 모든 설정은 웹 화면의 [시스템 설정]에서 변경합니다.
        </Typography.Paragraph>
        {err && <Alert type="error" title={err} showIcon style={{ marginBottom: 16 }} />}
        <Form layout="vertical" onFinish={submit} initialValues={{ manager_public_url: window.location.origin }}>
          <Form.Item name="username" label="master 아이디" rules={[{ required: true }]}><Input /></Form.Item>
          <Form.Item name="display_name" label="이름"><Input /></Form.Item>
          <Form.Item name="password" label="비밀번호" rules={[{ required: true }]} extra="10자 이상, 대/소문자·숫자·특수문자 중 3종 이상"><Input.Password /></Form.Item>
          <Form.Item name="password2" label="비밀번호 확인" rules={[{ required: true }]}><Input.Password /></Form.Item>
          <Form.Item name="manager_public_url" label="매니저 외부 접속 주소" extra="에이전트가 접속할 주소입니다"><Input /></Form.Item>
          <Form.Item name="org_name" label="기관/조직명"><Input /></Form.Item>
          <Button type="primary" htmlType="submit" block>설정 완료</Button>
        </Form>
      </Card>
    </div>
  )
}
