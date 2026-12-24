import { useState } from 'react'
import { Alert, Button, Card, Form, Input } from 'antd'
import { LockOutlined, UserOutlined, SafetyOutlined } from '@ant-design/icons'
import { api, ApiError, setToken, type User } from '../api'
import Logo from '../components/Logo'
import { useTheme } from '../theme'
import { BRAND_FULL, BRAND_SHORT } from '../brand'

export default function LoginPage({ onLogin }: { onLogin: (u: User) => void }) {
  const [err, setErr] = useState('')
  const [needOtp, setNeedOtp] = useState(false)
  const [busy, setBusy] = useState(false)
  const { p } = useTheme()
  const submit = async (v: any) => {
    setBusy(true); setErr('')
    try {
      const r = await api('/api/auth/login', { body: v })
      setToken(r.token)
      onLogin(r.user)
    } catch (e) {
      const ae = e as ApiError
      if (ae.data?.otp_required) { setNeedOtp(true); setErr('') } else setErr(ae.message)
    } finally { setBusy(false) }
  }
  return (
    <div style={{ display: 'flex', minHeight: '100vh', padding: '24px 12px', boxSizing: 'border-box', background: p.loginBg }}>
      <Card style={{ width: 380, maxWidth: '100%', margin: 'auto' }}>
        <div style={{ textAlign: 'center', marginBottom: 20 }}>
          <div style={{ display: 'inline-block' }}><Logo size={64} /></div>
          <div style={{ fontSize: 26, fontWeight: 800, letterSpacing: 2, color: p.loginBrand, marginTop: 8 }}>{BRAND_SHORT}</div>
          <div style={{ color: 'var(--scv-muted)' }}>{BRAND_FULL}</div>
        </div>
        {err && <Alert type="error" title={err} showIcon style={{ marginBottom: 16 }} />}
        <Form onFinish={submit} layout="vertical">
          <Form.Item name="username" rules={[{ required: true, message: '아이디를 입력하세요' }]}>
            <Input prefix={<UserOutlined />} placeholder="아이디" autoFocus />
          </Form.Item>
          <Form.Item name="password" rules={[{ required: true, message: '비밀번호를 입력하세요' }]}>
            <Input.Password prefix={<LockOutlined />} placeholder="비밀번호" />
          </Form.Item>
          {needOtp && (
            <Form.Item name="otp" rules={[{ required: true, message: 'OTP 코드를 입력하세요' }]}>
              <Input prefix={<SafetyOutlined />} placeholder="OTP 6자리" maxLength={6} autoFocus />
            </Form.Item>
          )}
          <Button type="primary" htmlType="submit" block loading={busy}>로그인</Button>
        </Form>
      </Card>
    </div>
  )
}
