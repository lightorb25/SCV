// TLS 인증서 (master 전용): 매니저 HTTPS 인증서 확인·교체
import { useEffect, useState } from 'react'
import { Alert, App, Button, Card, Descriptions, Popconfirm, Space, Tag, Typography, Upload } from 'antd'
import { SafetyCertificateOutlined, UploadOutlined } from '@ant-design/icons'
import { api, fmt } from '../api'

export default function TlsPage() {
  const { message, modal } = App.useApp()
  const [tls, setTls] = useState<any>(null)
  const [files, setFiles] = useState<{ cert?: File; key?: File }>({})
  const load = () => api('/api/tls').then(setTls).catch(() => setTls({ enabled: false }))
  useEffect(() => { load() }, [])
  const upload = async () => {
    if (!files.cert || !files.key) { message.error('인증서와 개인키 파일을 모두 고르세요'); return }
    const fd = new FormData(); fd.append('cert', files.cert); fd.append('key', files.key)
    const r = await api('/api/tls', { form: fd })
    modal.success({ title: '인증서를 저장했습니다', content: r.message, width: 560 }); setFiles({}); load()
  }
  const days = tls?.not_after ? Math.floor((new Date(tls.not_after).getTime() - Date.now()) / 864e5) : null
  return (
    <>
      <div className="page-title"><h2>TLS 인증서</h2></div>
      <Card title={<Space><SafetyCertificateOutlined />현재 인증서</Space>}>
        {!tls ? null : tls.enabled ? <Descriptions size="small" column={1} bordered items={[
          { label: '주체', children: tls.subject }, { label: '발급자', children: tls.issuer },
          { label: '만료', children: <Space>{fmt(tls.not_after)}{days != null && <Tag color={days < 0 ? 'red' : days < 30 ? 'orange' : 'green'}>{days < 0 ? '만료됨' : `${days}일 남음`}</Tag>}</Space> },
          { label: 'SHA-256 지문', children: <Typography.Text code copyable>{tls.sha256}</Typography.Text> },
        ]} /> : <Typography.Text type="secondary">개발 모드 (HTTP): 인증서가 설정되어 있지 않습니다.</Typography.Text>}
        <Typography.Paragraph type="secondary" style={{ marginTop: 12, marginBottom: 0 }}>
          에이전트 설치 명령·설치 패키지에는 이 지문이 들어 있어, 에이전트는 이 인증서를 쓰는 매니저에만 접속합니다.
        </Typography.Paragraph>
      </Card>
      <Card title="인증서 교체" style={{ marginTop: 16 }}>
        <Alert type="warning" showIcon style={{ marginBottom: 12 }} message="교체하면 매니저를 재시작해야 적용되고, 이미 설치된 에이전트는 지문이 바뀌어 다시 등록해야 합니다."
          description="기존 에이전트는 설치 명령을 HS_REENROLL=1 로 다시 실행하거나 새 설치 패키지로 재설치하세요. 교체 내역은 감사 로그에 남습니다." />
        <Space wrap>
          <Upload accept=".pem,.crt,.cer" beforeUpload={(f) => { setFiles((x) => ({ ...x, cert: f })); return false }} maxCount={1}
            onRemove={() => setFiles((x) => ({ ...x, cert: undefined }))}><Button icon={<UploadOutlined />}>인증서 (PEM)</Button></Upload>
          <Upload accept=".pem,.key" beforeUpload={(f) => { setFiles((x) => ({ ...x, key: f })); return false }} maxCount={1}
            onRemove={() => setFiles((x) => ({ ...x, key: undefined }))}><Button icon={<UploadOutlined />}>개인키 (PEM)</Button></Upload>
          <Popconfirm title="인증서를 교체할까요? 기존 에이전트는 재등록이 필요합니다." onConfirm={upload} okButtonProps={{ danger: true }}>
            <Button type="primary" disabled={!files.cert || !files.key}>교체</Button>
          </Popconfirm>
        </Space>
      </Card>
    </>
  )
}
