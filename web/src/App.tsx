import { useEffect, useState } from 'react'
import { Navigate, Route, Routes, useLocation, useNavigate } from 'react-router-dom'
import { Avatar, Badge, Button, Dropdown, Layout, Menu, Spin, Tag, Typography, theme as antTheme } from 'antd'
import {
  MenuFoldOutlined, MenuUnfoldOutlined, AppstoreOutlined, AuditOutlined, CloudServerOutlined, DashboardOutlined, FileExcelOutlined, FileProtectOutlined,
  FileSearchOutlined, LogoutOutlined, PlayCircleOutlined, SafetyCertificateOutlined, SettingOutlined, TeamOutlined,
  ToolOutlined, UserOutlined, HistoryOutlined, BgColorsOutlined, CloudUploadOutlined, LockOutlined, ApiOutlined, CheckOutlined, ThunderboltOutlined,
} from '@ant-design/icons'
import { api, setToken, setUnauthorizedHandler, getToken, ROLE_LABEL, type User } from './api'
import { AuthCtx, isAdmin, isMaster } from './auth'
import Logo from './components/Logo'
import { THEMES, useTheme, type ThemeName } from './theme'
import LoginPage from './pages/Login'
import SetupPage from './pages/Setup'
import Dashboard from './pages/Dashboard'
import Targets from './pages/Targets'
import Packs from './pages/Packs'
import PackDetail from './pages/PackDetail'
import Scans from './pages/Scans'
import ScanDetail from './pages/ScanDetail'
import Results from './pages/Results'
import Reports from './pages/Reports'
import ShellPage from './pages/Shell'
import ShellSessions from './pages/ShellSessions'
import Users from './pages/Users'
import SettingsPage from './pages/Settings'
import AuditPage from './pages/Audit'
import Account from './pages/Account'
import AgentsPage from './pages/Agents'
import TlsPage from './pages/Tls'
import ApiTokensPage from './pages/ApiTokens'
import DeployPage from './pages/Deploy'
import FixesPage from './pages/Fixes'
import TotpEnroll from './pages/TotpEnroll'
import { BRAND_FULL, BRAND_SHORT, BRAND_TITLE } from './brand'

const { Sider, Header, Content } = Layout

export default function App() {
  const [collapsed, setCollapsed] = useState(false)
  const [user, setUser] = useState<User | null>(null)
  const [loading, setLoading] = useState(true)
  const [needsSetup, setNeedsSetup] = useState(false)
  const nav = useNavigate()
  const loc = useLocation()
  const th = useTheme()
  const { token } = antTheme.useToken()
  // 로그인한 사용자에 저장된 테마를 적용 (다른 PC 에서 로그인해도 유지)
  useEffect(() => { if (user?.theme && user.theme !== th.name) th.setName(user.theme as ThemeName) }, [user?.theme])
  const changeTheme = async (n: ThemeName) => {
    th.setName(n)
    try { const u = await api('/api/auth/theme', { method: 'PUT', body: { theme: n } }); setUser(u) } catch { /* 화면에는 이미 적용 */ }
  }

  const logout = async () => {
    try { await api('/api/auth/logout', { method: 'POST' }) } catch { /* 이미 만료 */ }
    setToken('')
    setUser(null)
    nav('/login')
  }

  useEffect(() => {
    setUnauthorizedHandler(() => { setToken(''); setUser(null) })
    ;(async () => {
      try {
        const s = await api('/api/setup/status')
        setNeedsSetup(s.needs_setup)
        if (!s.needs_setup && getToken()) setUser(await api('/api/auth/me'))
      } catch { /* 로그인 필요 */ }
      setLoading(false)
    })()
  }, [])

  // master: 가입 승인 대기 건수 (메뉴 배지)
  const [pending, setPending] = useState(0)
  useEffect(() => {
    if (user?.role !== 'master' || user.need_totp_setup) return
    const f = () => api('/api/users/pending-count').then((r) => setPending(r.count)).catch(() => {})
    f(); const t = setInterval(f, 60000)
    window.addEventListener('scv:pending-changed', f)
    return () => { clearInterval(t); window.removeEventListener('scv:pending-changed', f) }
  }, [user?.role, user?.need_totp_setup])

  // 세션 연장: 활동 중이면 10분마다 토큰 갱신
  useEffect(() => {
    if (!user) return
    const t = setInterval(async () => {
      try { const r = await api('/api/auth/refresh', { method: 'POST' }); setToken(r.token) } catch { /* */ }
    }, 10 * 60 * 1000)
    return () => clearInterval(t)
  }, [user])

  if (loading) return <Spin style={{ marginTop: '40vh', width: '100%' }} size="large" />
  if (needsSetup) return <SetupPage onDone={() => { setNeedsSetup(false); nav('/login') }} />
  if (!user) return <LoginPage onLogin={(u) => { setUser(u); nav(u.must_change_password ? '/account' : '/') }} />
  // OTP 필수 대상인데 아직 등록 안 한 사용자는 등록을 마치기 전까지 다른 화면 차단
  if (user.need_totp_setup) return <TotpEnroll onDone={async () => setUser(await api('/api/auth/me'))} logout={logout} />

  const inspect = { // 점검 그룹
    key: 'g-inspect', icon: <SafetyCertificateOutlined />, label: '점검',
    children: [
      { key: '/targets', icon: <CloudServerOutlined />, label: '대상 서버' },
      { key: '/scans', icon: <PlayCircleOutlined />, label: '점검 실행' },
      { key: '/results', icon: <FileSearchOutlined />, label: '점검 결과' },
      { key: '/reports', icon: <FileExcelOutlined />, label: '엑셀 리포트' },
      isMaster(user) && { key: '/fixes', icon: <ThunderboltOutlined />, label: '자동 조치' },
      isMaster(user) && { key: '/deploy', icon: <CloudUploadOutlined />, label: '보안 설정 배포' },
      isMaster(user) && { key: '/packs', icon: <ToolOutlined />, label: '점검 항목 관리' },
    ].filter(Boolean),
  }
  const logs = isMaster(user) && { // 로그 그룹 (master 전용: 관리자는 쉘·감사 로그 모두 불가)
    key: 'g-logs', icon: <FileProtectOutlined />, label: '로그',
    children: [
      { key: '/audit', icon: <AuditOutlined />, label: '감사 로그' },
      { key: '/shell-sessions', icon: <HistoryOutlined />, label: '쉘 접속 로그' },
    ],
  }
  // 설정 그룹: master 는 전체, 관리자는 에이전트만 (서버 API 도 같은 기준으로 막음)
  const config = isAdmin(user) && {
    key: 'g-config', icon: <Badge dot={isMaster(user) && pending > 0} offset={[4, 0]}><SettingOutlined /></Badge>, label: '설정',
    children: [
      isMaster(user) && { key: '/users', icon: <TeamOutlined />, label: <span>사용자 관리 {pending > 0 && <Badge count={pending} size="small" style={{ marginLeft: 4 }} />}</span> },
      { key: '/agents', icon: <AppstoreOutlined />, label: '에이전트' },
      isMaster(user) && { key: '/settings', icon: <ToolOutlined />, label: '시스템 설정' },
      isMaster(user) && { key: '/tls', icon: <LockOutlined />, label: 'TLS 인증서' },
      isMaster(user) && { key: '/api-tokens', icon: <ApiOutlined />, label: 'API 토큰' },
    ].filter(Boolean),
  }
  const items = [
    { key: '/', icon: <DashboardOutlined />, label: '대시보드' },
    inspect, logs, config,
  ].filter(Boolean) as any[]
  const flat: any[] = []
  const walk = (arr: any[]) => arr.forEach((i) => { if (i.key?.startsWith('/')) flat.push(i); if (i.children) walk(i.children) })
  walk(items)
  const selected = flat.filter((i) => i.key === '/' ? loc.pathname === '/' : loc.pathname.startsWith(i.key)).map((i) => i.key)
  const openKeys = [inspect, logs, config].filter(Boolean).filter((g: any) => g.children.some((c: any) => selected.includes(c.key))).map((g: any) => g.key)

  const section = items.find(item => item.key === openKeys[0])
  const page = flat.find(item => item.key === selected[0])
  const toggleLabel = collapsed ? '메뉴 펼치기' : '메뉴 접기'

  return (
    <AuthCtx.Provider value={{ user, setUser, logout }}>
      <Layout style={{ minHeight: '100vh' }}>
        <Sider className="navigation" collapsed={collapsed} onBreakpoint={setCollapsed} width={210} theme={th.p.sider} breakpoint="lg" collapsedWidth={60}
          style={th.name === 'white' ? { borderRight: `1px solid ${token.colorBorderSecondary}` } : undefined}>
          <div onClick={() => nav('/')} title={BRAND_TITLE}
            style={{ display: 'flex', alignItems: 'center', gap: 10, color: th.p.brand, padding: '16px 16px', cursor: 'pointer' }}>
            <Logo size={30} />
            <span className="brand-label" style={{ lineHeight: 1.1 }}>
              <strong style={{ fontSize: 17, letterSpacing: 1 }}>{BRAND_SHORT}</strong>
              <br /><span style={{ fontSize: 9, color: th.p.brandSub, letterSpacing: 0.2 }}>{BRAND_FULL}</span>
            </span>
          </div>
          <Menu theme={th.p.sider} style={{ borderInlineEnd: "none" }} mode="inline" selectedKeys={selected} defaultOpenKeys={openKeys} items={items} onClick={(e) => nav(e.key)} />
        </Sider>
        <Layout>
          <Header style={{ background: token.colorBgContainer, borderBottom: `1px solid ${token.colorBorderSecondary}`, padding: '0 20px', display: 'flex', justifyContent: 'flex-end', alignItems: 'center' }}>
            <div className="location">
              <Button type="text" icon={collapsed ? <MenuUnfoldOutlined /> : <MenuFoldOutlined />}
                title={toggleLabel} aria-label={toggleLabel} aria-expanded={!collapsed} onClick={() => setCollapsed(!collapsed)} />
              {section && <Typography.Text type="secondary">{section.label}　/</Typography.Text>}
              <Typography.Text strong>{page?.label ?? (loc.pathname === '/account' ? '내 계정' : '원격 쉘')}</Typography.Text>
            </div>
            <Dropdown menu={{
              items: [
                { key: 'account', icon: <UserOutlined />, label: '내 계정 (비밀번호/OTP/테마)', onClick: () => nav('/account') },
                { key: 'theme', icon: <BgColorsOutlined />, label: '화면 테마', children: THEMES.map((t) => ({
                  key: 'theme-' + t.value, label: t.label, icon: t.value === th.name ? <CheckOutlined /> : <span style={{ display: 'inline-block', width: 14 }} />,
                  onClick: () => changeTheme(t.value),
                })) },
                { key: 'logout', icon: <LogoutOutlined />, label: '로그아웃', onClick: logout },
              ],
            }}>
              <span className="user-menu">
                <Avatar size="small" icon={<UserOutlined />} /> <Typography.Text strong ellipsis={{ tooltip: true }}>{user.display_name || user.username}</Typography.Text>{' '}
                <Tag color={user.role === 'master' ? 'red' : user.role === 'admin' ? 'blue' : 'default'}>{ROLE_LABEL[user.role]}</Tag>
              </span>
            </Dropdown>
          </Header>
          <Content style={{ padding: 20 }}>
            <Routes>
              <Route path="/" element={<Dashboard />} />
              <Route path="/targets" element={<Targets />} />
              <Route path="/scans" element={<Scans />} />
              <Route path="/scans/:id" element={<ScanDetail />} />
              <Route path="/results" element={<Results />} />
              <Route path="/reports" element={<Reports />} />
              <Route path="/shell/:id" element={<ShellPage />} />
              <Route path="/account" element={<Account />} />
              {isMaster(user) && <Route path="/fixes" element={<FixesPage />} />}
              {isMaster(user) && <Route path="/deploy" element={<DeployPage />} />}
              {isMaster(user) && <Route path="/packs" element={<Packs />} />}
              {isMaster(user) && <Route path="/packs/:id" element={<PackDetail />} />}
              {isMaster(user) && <Route path="/shell-sessions" element={<ShellSessions />} />}
              {isMaster(user) && <Route path="/users" element={<Users />} />}
              {isAdmin(user) && <Route path="/agents" element={<AgentsPage />} />}
              {isMaster(user) && <Route path="/settings" element={<SettingsPage />} />}
              {isMaster(user) && <Route path="/tls" element={<TlsPage />} />}
              {isMaster(user) && <Route path="/api-tokens" element={<ApiTokensPage />} />}
              {isMaster(user) && <Route path="/audit" element={<AuditPage />} />}
              <Route path="*" element={<Navigate to="/" />} />
            </Routes>
          </Content>
        </Layout>
      </Layout>
    </AuthCtx.Provider>
  )
}
