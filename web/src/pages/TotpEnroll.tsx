import { useEffect, useState } from 'react'
import { Alert, App, Button, Card, Input, Space, Typography } from 'antd'
import { QRCodeSVG } from 'qrcode.react'
import { api } from '../api'
import Logo from '../components/Logo'
import { useTheme } from '../theme'

// OTP 필수 대상인데 아직 등록하지 않은 사용자: 등록을 마치기 전엔 다른 화면 접근 차단.
export default function TotpEnroll({ onDone, logout }: { onDone: () => void; logout: () => void }) {
  const { message } = App.useApp()
  const [otp, setOtp] = useState<any>(null)
  const [code, setCode] = useState('')
  const [busy, setBusy] = useState(false)
  const { p } = useTheme()
  useEffect(() => { api('/api/auth/totp/setup', { method: 'POST' }).then(setOtp).catch((e) => message.error(e.message)) }, [])
  const enable = async () => {
    setBusy(true)
    try { await api('/api/auth/totp/enable', { body: { secret: otp.secret, code } }); message.success('2단계 인증을 등록했습니다'); onDone() }
    catch (e: any) { message.error(e.message || 'OTP 코드가 올바르지 않습니다') }
    finally { setBusy(false) }
  }
  return (
    <div style={{ display: 'flex', justifyContent: 'center', alignItems: 'center', minHeight: '100vh', background: p.loginBg }}>
      <Card style={{ width: 420 }} title={<Space><Logo size={24} /> 2단계 인증(OTP) 등록</Space>}>
        <Alert type="info" showIcon style={{ marginBottom: 16 }}
          title="보안 정책에 따라 OTP 등록이 필요합니다. 등록을 마쳐야 시스템을 사용할 수 있습니다." />
        <Typography.Paragraph type="secondary">
          Google Authenticator, Microsoft Authenticator 등 OTP 앱으로 아래 QR 을 스캔한 뒤, 앱에 표시되는 6자리 코드를 입력하세요.
        </Typography.Paragraph>
        {otp ? (
          <Space direction="vertical" align="center" style={{ width: '100%' }}>
            <QRCodeSVG value={otp.uri} size={190} />
            <code style={{ fontSize: 12 }}>{otp.secret}</code>
            <Space.Compact style={{ width: '100%', marginTop: 8 }}>
              <Input maxLength={6} value={code} onChange={(e) => setCode(e.target.value.replace(/\D/g, ''))}
                onPressEnter={enable} placeholder="6자리 코드" autoFocus />
              <Button type="primary" loading={busy} onClick={enable}>등록</Button>
            </Space.Compact>
          </Space>
        ) : <Typography.Text type="secondary">준비 중…</Typography.Text>}
        <div style={{ textAlign: 'center', marginTop: 16 }}><Button type="link" onClick={logout}>로그아웃</Button></div>
      </Card>
    </div>
  )
}
