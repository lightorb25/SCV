import { useEffect, useRef, useState } from 'react'
import { useNavigate, useParams } from 'react-router-dom'
import { Alert, App, Button, Form, Input, Modal, Space, Tag, Typography } from 'antd'
import { Terminal } from '@xterm/xterm'
import { FitAddon } from '@xterm/addon-fit'
import '@xterm/xterm/css/xterm.css'
import NameText from '../components/NameText'
import { api } from '../api'
import { useAuth } from '../auth'

export default function ShellPage() {
  const { id } = useParams()
  const { user } = useAuth()
  const { message } = App.useApp()
  const nav = useNavigate()
  const [target, setTarget] = useState<any>(null)
  const [auth, setAuth] = useState(true)
  const [state, setState] = useState<'idle' | 'connecting' | 'open' | 'closed'>('idle')
  const [info, setInfo] = useState<any>(null)
  const [closeMsg, setCloseMsg] = useState('')
  const box = useRef<HTMLDivElement>(null)
  const term = useRef<Terminal | null>(null)
  const ws = useRef<WebSocket | null>(null)
  const leaving = useRef(false)
  const [form] = Form.useForm()
  // 쉘이 끝나면 들어오기 전 화면(대상 서버)으로 돌아감
  const goBack = () => { leaving.current = true; if (window.history.length > 1) nav(-1); else nav('/targets') }

  useEffect(() => { api('/api/targets').then((ts) => setTarget(ts.find((t: any) => String(t.id) === id))) }, [id])
  useEffect(() => () => { leaving.current = true; ws.current?.close(); term.current?.dispose() }, [])

  const connect = async () => {
    const v = await form.validateFields()
    const t = new Terminal({ cursorBlink: true, fontSize: 13, fontFamily: 'Consolas, "D2Coding", monospace', scrollback: 5000, convertEol: false })
    const fit = new FitAddon()
    t.loadAddon(fit)
    let tk: string
    try {
      tk = (await api('/api/shell/ticket', { body: { target_id: Number(id), ...v, cols: 120, rows: 32 } })).ticket
    } catch (e: any) { message.error(e.message); return }
    setAuth(false); setState('connecting')
    term.current?.dispose()
    term.current = t
    setTimeout(() => { if (box.current) { t.open(box.current); fit.fit(); t.focus() } }, 0)
    const proto = location.protocol === 'https:' ? 'wss' : 'ws'
    const s = new WebSocket(`${proto}://${location.host}/ws/shell?ticket=${encodeURIComponent(tk)}`)
    ws.current = s
    let lineMode = false
    let line = ''
    let lastMsg = ''
    s.onmessage = (ev) => {
      const m = JSON.parse(ev.data)
      if (m.type === 'ready') {
        lineMode = m.line_mode; setInfo(m); setState('open')
        t.writeln(`\x1b[33m[${m.target}] ${m.notice}${m.line_mode ? ' (줄 단위 입력 모드)' : ''}\x1b[0m`)
        s.send(JSON.stringify({ type: 'resize', cols: t.cols, rows: t.rows }))
      } else if (m.type === 'output') t.write(m.data)
      else if (m.type === 'blocked') t.writeln(`\r\n\x1b[41;97m ${m.message} \x1b[0m`)
      else if (m.type === 'error' || m.type === 'closed') { t.writeln(`\r\n\x1b[31m${m.message}\x1b[0m`); setCloseMsg(m.message); lastMsg = m.message }
    }
    s.onclose = () => {
      setState('closed')
      if (leaving.current) return
      message.info(lastMsg || '원격 쉘 세션이 종료되었습니다')
      setTimeout(goBack, 1200)
    }
    t.onData((d) => {
      if (s.readyState !== WebSocket.OPEN) return
      if (!lineMode) { s.send(JSON.stringify({ type: 'input', data: d })); return }
      // 줄 단위 모드 (Windows cmd): 로컬 에코 + 편집 후 Enter 시 전송
      for (const ch of d) {
        if (ch === '\r') { t.write('\r\n'); s.send(JSON.stringify({ type: 'input', data: line })); line = '' }
        else if (ch === '\x7f' || ch === '\b') { if (line.length) { line = line.slice(0, -1); t.write('\b \b') } }
        else if (ch === '\x03') { line = ''; t.write('^C\r\n') }
        else if (ch >= ' ') { line += ch; t.write(ch) }
      }
    })
    const onResize = () => { fit.fit(); if (s.readyState === WebSocket.OPEN) s.send(JSON.stringify({ type: 'resize', cols: t.cols, rows: t.rows })) }
    window.addEventListener('resize', onResize)
    s.addEventListener('close', () => window.removeEventListener('resize', onResize))
  }

  return (
    <>
      <div className="page-title">
        <h2 style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
          <NameText value={target ? `원격 쉘 - ${target.name}` : '원격 쉘'} />
          {target && <Typography.Text type="secondary" style={{ fontSize: 14, flexShrink: 0, maxWidth: '45%' }}>
            <NameText value={`(${target.ip}, ${target.os_name} ${target.os_version})`} />
          </Typography.Text>}
        </h2>
        <Space>
          {state === 'open' && <Tag color="green">연결됨 · 세션 #{info?.session_id}</Tag>}
          {state === 'open' && <Button danger onClick={() => ws.current?.close()}>연결 종료</Button>}
        </Space>
      </div>
      <Alert type="warning" showIcon style={{ marginBottom: 12 }} title="이 화면의 모든 입력·출력은 감사 목적으로 기록되며, 차단 정책에 해당하는 명령은 실행되지 않습니다." />
      {closeMsg && state === 'closed' && <Alert type="info" title={closeMsg} style={{ marginBottom: 8 }} />}
      <div className="term-wrap"><div ref={box} style={{ height: '100%' }} /></div>
      <Modal open={auth} title="원격 쉘 접속" okText="접속" onOk={connect} onCancel={goBack} forceRender>
        <Typography.Paragraph type="secondary">접속 사유와 이 세션의 모든 작업 내역이 [쉘 접속 기록]에 남습니다.</Typography.Paragraph>
        <Form form={form} layout="vertical">
          <Form.Item name="reason" label="접속 사유" rules={[{ required: true, whitespace: true, message: '접속 사유를 입력하세요' }]}><Input.TextArea autoFocus rows={2} placeholder="예: UNIX-02 취약 조치 확인 (Enter: 접속, Shift+Enter: 줄바꿈)"
            onPressEnter={(e) => { if (!e.shiftKey) { e.preventDefault(); connect() } }} /></Form.Item>
        </Form>
      </Modal>
    </>
  )
}
