import { useState } from 'react'
import { Alert, App, Button, Card, Col, Form, Input, Row, Space, Typography } from 'antd'
import { QRCodeSVG } from 'qrcode.react'
import { api, setToken } from '../api'
import { useAuth } from '../auth'
import { PALETTES, THEMES, useTheme, type ThemeName } from '../theme'

export default function Account() {
  const { user, setUser } = useAuth()
  const { message } = App.useApp()
  const [pw] = Form.useForm()
  const [otp, setOtp] = useState<any>(null)
  const [code, setCode] = useState('')
  const th = useTheme()
  const pickTheme = async (n: ThemeName) => {
    th.setName(n)
    setUser(await api('/api/auth/theme', { method: 'PUT', body: { theme: n } }))
    message.success('테마를 바꿨습니다 (이 계정에 저장되어 다른 PC 에서도 유지)')
  }
  const changePw = async () => {
    const v = await pw.validateFields()
    if (v.new !== v.new2) return message.error('새 비밀번호 확인이 일치하지 않습니다')
    const r = await api('/api/auth/password', { body: { current: v.current, new: v.new } })
    setToken(r.token); setUser(await api('/api/auth/me')); pw.resetFields(); message.success('비밀번호를 변경했습니다')
  }
  const enable = async () => { await api('/api/auth/totp/enable', { body: { secret: otp.secret, code } }); setOtp(null); setUser(await api('/api/auth/me')); message.success('OTP 를 사용합니다') }
  return (
    <>
      <div className="page-title"><h2>내 계정</h2></div>
      {user?.must_change_password && <Alert type="warning" showIcon title="초기 비밀번호입니다. 비밀번호를 변경하세요." style={{ marginBottom: 16 }} />}
      <Row gutter={16}>
        <Col xs={24} lg={12}><Card title="비밀번호 변경" style={{ height: "100%" }}>
          <Form form={pw} layout="vertical">
            <Form.Item name="current" label="현재 비밀번호" rules={[{ required: true }]}><Input.Password /></Form.Item>
            <Form.Item name="new" label="새 비밀번호" rules={[{ required: true }]}><Input.Password /></Form.Item>
            <Form.Item name="new2" label="새 비밀번호 확인" rules={[{ required: true }]}><Input.Password /></Form.Item>
            <Button type="primary" onClick={changePw}>변경</Button>
          </Form>
        </Card></Col>
        <Col xs={24} lg={12}><Card title="2단계 인증 (OTP)" style={{ height: "100%" }}>
          {user?.totp_enabled ? <Typography.Text>OTP 사용 중입니다. 해제는 master 에게 요청하세요.</Typography.Text> : otp ? (
            <Space direction="vertical">
              <Typography.Text>Google Authenticator 등 OTP 앱으로 스캔한 뒤 코드를 입력하세요.</Typography.Text>
              <QRCodeSVG value={otp.uri} size={180} />
              <code>{otp.secret}</code>
              <Space><Input maxLength={6} value={code} onChange={(e) => setCode(e.target.value)} placeholder="6자리 코드" /><Button type="primary" onClick={enable}>등록</Button></Space>
            </Space>
          ) : <Button onClick={async () => setOtp(await api('/api/auth/totp/setup', { method: 'POST' }))}>OTP 등록</Button>}
        </Card></Col>
      </Row>
      <Card title="화면 테마" style={{ marginTop: 16 }}>
        <Row gutter={[16, 16]}>
          {THEMES.map((t) => {
            const pl = PALETTES[t.value]; const on = th.name === t.value
            return (
              <Col key={t.value} xs={24} md={8}>
                <div onClick={() => pickTheme(t.value)} role="button" tabIndex={0}
                  onKeyDown={(e) => { if (e.key === 'Enter') pickTheme(t.value) }}
                  style={{ cursor: 'pointer', borderRadius: 10, padding: 12,
                    border: on ? `2px solid ${pl.primary}` : '2px solid var(--scv-border, rgba(128,128,128,.25))' }}>
                  {/* 미리보기: 메뉴 + 상단 + 본문 */}
                  <div style={{ display: 'flex', height: 86, borderRadius: 6, overflow: 'hidden', border: '1px solid rgba(128,128,128,.25)' }}>
                    <div style={{ width: 46, background: pl.siderBg, padding: 6 }}>
                      {[0, 1, 2].map((i) => <div key={i} style={{ height: 6, marginBottom: 6, borderRadius: 3, background: i === 1 ? pl.primary : (pl.sider === 'dark' ? 'rgba(255,255,255,.25)' : 'rgba(0,0,0,.12)') }} />)}
                    </div>
                    <div style={{ flex: 1, background: pl.pageBg, display: 'flex', flexDirection: 'column' }}>
                      <div style={{ height: 14, background: pl.dark ? '#141414' : '#fff', borderBottom: '1px solid rgba(128,128,128,.2)' }} />
                      <div style={{ flex: 1, padding: 8, display: 'flex', gap: 6 }}>
                        {[0, 1].map((i) => <div key={i} style={{ flex: 1, borderRadius: 4, background: pl.dark ? '#141414' : '#fff', border: '1px solid rgba(128,128,128,.15)' }} />)}
                      </div>
                    </div>
                  </div>
                  <div style={{ marginTop: 10 }}><Typography.Text strong>{t.label}</Typography.Text>{on && <Typography.Text type="success"> · 사용 중</Typography.Text>}</div>
                  <Typography.Text type="secondary">{t.desc}</Typography.Text>
                </div>
              </Col>
            )
          })}
        </Row>
      </Card>
    </>
  )
}
