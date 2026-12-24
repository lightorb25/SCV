import { createContext, useContext } from 'react'
import type { User } from './api'

export const AuthCtx = createContext<{ user: User | null; setUser: (u: User | null) => void; logout: () => void }>({
  user: null, setUser: () => {}, logout: () => {},
})
export const useAuth = () => useContext(AuthCtx)
export const isAdmin = (u: User | null) => !!u && (u.role === 'admin' || u.role === 'master')
export const isMaster = (u: User | null) => u?.role === 'master'
