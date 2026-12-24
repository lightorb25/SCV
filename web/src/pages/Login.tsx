import { useEffect, useState } from 'react'
import { Alert, Button, Card, Form, Input, Result } from 'antd'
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
  const [mode, setMode] = useState<'login' | 'signup' | 'done'>('login')
  const [signupOn, setSignupOn] = useState(false)
  useEffect(() => { api('/api/auth/signup').then((r) => setSignupOn(r.enabled)).catch(() => {}) }, [])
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
      <Card style={{ width: mode === 'signup' ? 440 : 380, maxWidth: '100%', margin: 'auto' }}>
        <div style={{ textAlign: 'center', marginBottom: 20 }}>
          <div style={{ display: 'inline-block' }}><Logo size={64} /></div>
          <div style={{ fontSize: 26, fontWeight: 800, letterSpacing: 2, color: p.loginBrand, marginTop: 8 }}>{BRAND_SHORT}</div>
          <div style={{ color: 'var(--scv-muted)' }}>{BRAND_FULL}</div>
        </div>
        {mode === 'signup' && <Signup onDone={() => setMode('done')} onCancel={() => setMode('login')} />}
        {mode === 'done' && <Result status="success" title="가입 신청이 접수되었습니다"
          subTitle="master 가 승인하면 로그인할 수 있습니다. 처음 로그인할 때 OTP 를 등록합니다."
          extra={<Button type="primary" onClick={() => setMode('login')}>로그인 화면으로</Button>} />}
        {mode === 'login' && <>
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
        {signupOn && <div style={{ textAlign: 'center', marginTop: 12 }}>
          <Button type="link" onClick={() => { setErr(''); setMode('signup') }}>회원가입 신청</Button>
        </div>}
        </>}
      </Card>
    </div>
  )
}

function Signup({ onDone, onCancel }: { onDone: () => void; onCancel: () => void }) {
  const [form] = Form.useForm()
  const [err, setErr] = useState('')
  const [busy, setBusy] = useState(false)
  const submit = async (v: any) => {
    setBusy(true); setErr('')
    try { await api('/api/auth/signup', { body: v }); onDone() }
    catch (e) { setErr((e as ApiError).message) }
    finally { setBusy(false) }
  }
  return (
    <>
      {err && <Alert type="error" title={err} showIcon style={{ marginBottom: 12 }} />}
      <Form form={form} onFinish={submit} layout="vertical" requiredMark={false}>
        <Form.Item name="username" label="아이디" extra="영문·숫자·. _ - 로 3~32자"
          rules={[{ required: true, pattern: /^[A-Za-z0-9._-]{3,32}$/, message: '영문·숫자·. _ - 로 3~32자' }]}><Input autoFocus /></Form.Item>
        <Form.Item name="display_name" label="이름" rules={[{ required: true, message: '이름을 입력하세요' }]}><Input /></Form.Item>
        <Form.Item name="password" label="비밀번호" rules={[{ required: true, message: '비밀번호를 입력하세요' }]}
          extra="비밀번호 정책(길이·문자 종류)은 시스템 설정을 따릅니다"><Input.Password /></Form.Item>
        <Form.Item name="password2" label="비밀번호 확인" dependencies={['password']} rules={[{ required: true, message: '한 번 더 입력하세요' },
          ({ getFieldValue }) => ({ validator: (_, v) => !v || v === getFieldValue('password') ? Promise.resolve() : Promise.reject(new Error('비밀번호가 다릅니다')) })]}>
          <Input.Password /></Form.Item>
        <div style={{ display: 'flex', gap: 12 }}>
          <Form.Item name="dept" label="소속 (부서)" style={{ flex: 1 }}><Input /></Form.Item>
          <Form.Item name="contact" label="연락처" style={{ flex: 1 }}><Input placeholder="이메일 또는 전화" /></Form.Item>
        </div>
        <Form.Item name="reason" label="신청 사유" extra="담당 서버·그룹을 적어 주면 승인할 때 참고합니다"><Input.TextArea rows={2} maxLength={500} /></Form.Item>
        <Button type="primary" htmlType="submit" block loading={busy}>가입 신청</Button>
        <Button type="link" block onClick={onCancel} style={{ marginTop: 4 }}>로그인으로 돌아가기</Button>
      </Form>
    </>
  )
}
