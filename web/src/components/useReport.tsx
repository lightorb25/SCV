import { useState } from 'react'
import { App } from 'antd'
import { downloadReport } from '../api'

/** 엑셀 리포트 받기 버튼용: 생성 중 진행 메시지를 보여 주고, 다른 화면으로 옮겨도 끝나면 자동으로 내려받는다 */
export function useReport() {
  const { message } = App.useApp()
  const [busy, setBusy] = useState(false)
  const run = async (qs: string) => {
    const key = 'excel-report'
    setBusy(true)
    message.loading({ key, content: '엑셀 리포트를 만들고 있습니다… 서버가 많으면 시간이 걸립니다. 다른 화면으로 옮겨도 다 되면 내려받습니다.', duration: 0 })
    try {
      await downloadReport(qs, (sec) => message.loading({ key, content: `엑셀 리포트를 만들고 있습니다… ${Math.round(sec)}초 (다른 화면으로 옮겨도 다 되면 내려받습니다)`, duration: 0 }))
      message.success({ key, content: '엑셀 리포트를 내려받았습니다' })
    } catch (e: any) {
      message.error({ key, content: e?.message || '리포트 생성 실패' })
    } finally { setBusy(false) }
  }
  return { busy, run }
}
