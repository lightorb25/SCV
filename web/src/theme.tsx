import { createContext, useContext, useEffect, useMemo, useState, type ReactNode } from 'react'
import { ConfigProvider, theme as antTheme } from 'antd'
import koKR from 'antd/locale/ko_KR'

// 테마 3종: classic(현재 테마) / white(화이트) / dark(다크)
export type ThemeName = 'classic' | 'white' | 'dark'
export const THEMES: { value: ThemeName; label: string; desc: string }[] = [
  { value: 'classic', label: '현재 테마', desc: '남색 메뉴 + 밝은 화면' },
  { value: 'white', label: '화이트 테마', desc: '메뉴까지 모두 밝은 화면' },
  { value: 'dark', label: '다크 테마', desc: '어두운 화면 (야간·관제실용)' },
]

type Palette = {
  dark: boolean; sider: 'dark' | 'light'; siderBg: string; brand: string; brandSub: string
  primary: string; pageBg: string; loginBg: string; loginBrand: string; chartText: string; chartBorder: string; muted: string; subtle: string
  selBg: string; selHover: string; hoverBg: string  // 표 선택 행: 글자가 잘 보이는 옅은 색
}
export const PALETTES: Record<ThemeName, Palette> = {
  classic: { dark: false, sider: 'dark', siderBg: '#001529', brand: '#ffffff', brandSub: '#9fb3d4', primary: '#1f3864',
    pageBg: '#f5f6f8', loginBg: 'linear-gradient(135deg,#1f3864,#2e5597)', loginBrand: '#1f3864', chartText: '#333', chartBorder: '#fff',
    muted: 'rgba(0,0,0,0.45)', subtle: '#fafbfd', selBg: '#eaf1fb', selHover: '#dfe9f8', hoverBg: '#f5f8fc' },
  white: { dark: false, sider: 'light', siderBg: '#ffffff', brand: '#1f3864', brandSub: '#6b7a90', primary: '#2257c5',
    pageBg: '#f7f8fa', loginBg: 'linear-gradient(135deg,#eef3fb,#dce6f5)', loginBrand: '#1f3864', chartText: '#333', chartBorder: '#fff',
    muted: 'rgba(0,0,0,0.45)', subtle: '#f7f9fc', selBg: '#e9f0fd', selHover: '#dce7fc', hoverBg: '#f5f8fe' },
  dark: { dark: true, sider: 'dark', siderBg: '#0d1117', brand: '#e6edf7', brandSub: '#7d8ba1', primary: '#4f7fd9',
    pageBg: '#0a0d12', loginBg: 'linear-gradient(135deg,#0a0d12,#1b2537)', loginBrand: '#c9d6f0', chartText: '#c9d1d9', chartBorder: '#141414',
    muted: 'rgba(255,255,255,0.45)', subtle: '#161b22', selBg: '#16233a', selHover: '#1c2c48', hoverBg: '#141a24' },
}

const KEY = 'scv_theme'
const isTheme = (v: any): v is ThemeName => v === 'classic' || v === 'white' || v === 'dark'
const ThemeCtx = createContext<{ name: ThemeName; p: Palette; setName: (n: ThemeName) => void }>({
  name: 'classic', p: PALETTES.classic, setName: () => {},
})
export const useTheme = () => useContext(ThemeCtx)

export function ThemeProvider({ children }: { children: ReactNode }) {
  const saved = localStorage.getItem(KEY)
  const [name, setNameState] = useState<ThemeName>(isTheme(saved) ? saved : 'classic')
  const setName = (n: ThemeName) => { if (isTheme(n)) { localStorage.setItem(KEY, n); setNameState(n) } }
  const p = PALETTES[name]
  useEffect(() => {
    document.body.dataset.theme = name
    const s = document.body.style
    s.background = p.pageBg
    s.setProperty('--scv-muted', p.muted)
    s.setProperty('--scv-subtle', p.subtle)
    s.setProperty('--scv-accent', p.primary)
    s.setProperty('--scv-sel', p.selBg)
    s.setProperty('--scv-border', p.dark ? '#303946' : '#e1e6ee')
    s.setProperty('--scv-surface', p.dark ? '#141414' : '#fff')
    s.colorScheme = p.dark ? 'dark' : 'light'
  }, [name])
  const cfg = useMemo(() => ({
    algorithm: p.dark ? antTheme.darkAlgorithm : antTheme.defaultAlgorithm,
    token: { colorPrimary: p.primary, controlHeight: 36, controlHeightSM: 28, borderRadius: 8, colorBgLayout: p.pageBg },
    components: { Table: { cellPaddingBlockSM: 11, cellPaddingInlineSM: 10, rowSelectedBg: p.selBg, rowSelectedHoverBg: p.selHover, rowHoverBg: p.hoverBg }, Layout: { siderBg: p.siderBg, triggerBg: p.siderBg }, Menu: p.dark ? { darkItemBg: p.siderBg, darkSubMenuItemBg: '#090c10' } : {} },
  }), [name])
  return (
    <ThemeCtx.Provider value={{ name, p, setName }}>
      <ConfigProvider locale={koKR} theme={cfg}>{children}</ConfigProvider>
    </ThemeCtx.Provider>
  )
}
