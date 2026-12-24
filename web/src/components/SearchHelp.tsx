import { Popover, Typography } from 'antd'
import { QuestionCircleOutlined } from '@ant-design/icons'

const RULES: [string, string, string][] = [
  ['띄어쓰기', '모두 포함 (AND)', 'centos 취약'],
  ['|', '하나라도 포함 (OR)', 'centos|rocky'],
  ['"…"', '띄어쓰기까지 그대로', '"root 원격"'],
  ['-', '제외', '-양호  -"테스트 서버"'],
]

// 검색창 옆 ? 아이콘: 검색 규칙 안내
export default function SearchHelp({ fields }: { fields?: string }) {
  const content = (
    <div style={{ maxWidth: 360 }}>
      <table style={{ borderCollapse: 'collapse', width: '100%' }}>
        <tbody>
          {RULES.map(([k, d, ex]) => (
            <tr key={k}>
              <td style={{ padding: '3px 10px 3px 0', whiteSpace: 'nowrap' }}><b>{k}</b></td>
              <td style={{ padding: '3px 10px 3px 0', whiteSpace: 'nowrap' }}>{d}</td>
              <td style={{ padding: '3px 0' }}><code>{ex}</code></td>
            </tr>
          ))}
        </tbody>
      </table>
      <Typography.Paragraph type="secondary" style={{ margin: '8px 0 0', fontSize: 12 }}>
        예: <code>centos|rocky 취약 -"테스트"</code> → centos 또는 rocky 이면서 취약이 들어 있고, 테스트는 없는 행<br />
        대소문자는 구분하지 않고, 단어 일부만 맞아도 찾습니다.
        {fields && <><br />검색 대상: {fields}</>}
      </Typography.Paragraph>
    </div>
  )
  return (
    <Popover title="검색 규칙" content={content} trigger={['hover', 'click']} placement="bottomLeft">
      <QuestionCircleOutlined aria-label="검색 규칙" style={{ color: 'var(--scv-muted)', cursor: 'help', fontSize: 16 }} />
    </Popover>
  )
}
