import type { ReactNode } from 'react'
import { Button, Drawer, Modal, Space, type ModalProps } from 'antd'
import { CloseOutlined, SaveOutlined } from '@ant-design/icons'

type Actions = {
  onClose: () => void
  onSave?: () => void
  label?: ReactNode
  busy?: boolean
  extra?: ReactNode
}

function EditorActions({ onClose, onSave, label = '저장', busy, extra }: Actions) {
  return (
    <Space className="editor-actions">
      {extra}
      {onSave && <Button type="primary" icon={<SaveOutlined aria-hidden />} loading={busy} onClick={onSave}>{label}</Button>}
      <Button icon={<CloseOutlined aria-hidden />} onClick={onClose}>닫기</Button>
    </Space>
  )
}

// Only the body scrolls. Save and close remain next to the title.
export function EditorDrawer({ title, size, children, ...actions }: Actions & {
  title: ReactNode; size: number; children: ReactNode
}) {
  return (
    <Drawer open size={size} className="editor-drawer" title={title} closable={false}
      onClose={actions.onClose} extra={<EditorActions {...actions} />}>
      {children}
    </Drawer>
  )
}

type EditorModalProps = Pick<ModalProps, 'open' | 'width' | 'title' | 'forceRender' | 'children' | 'confirmLoading' | 'okText'> & {
  onOk: () => void
  onCancel: () => void
}

export function EditorModal({ title, onOk, onCancel, confirmLoading, okText, children, ...props }: EditorModalProps) {
  return (
    <Modal centered className="editor-modal" width={600} {...props} closable={false} footer={null} onCancel={onCancel}
      title={<div className="editor-heading">
        <span>{title}</span>
        <EditorActions onClose={onCancel} onSave={onOk} label={okText} busy={confirmLoading} />
      </div>}>
      {children}
    </Modal>
  )
}
