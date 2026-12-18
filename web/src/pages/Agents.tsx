import { Tabs } from 'antd'
import { Enroll, Releases } from './Targets'
import { isMaster, useAuth } from '../auth'

export default function AgentsPage() {
  const { user } = useAuth()
  const items = [
    { key: 'e', label: '에이전트 설치', children: <Enroll /> },
    isMaster(user) && { key: 'r', label: '에이전트 업데이트', children: <Releases /> },
  ].filter(Boolean) as any[]
  return <><div className="page-title"><h2>에이전트</h2></div><Tabs items={items} destroyOnHidden /></>
}
