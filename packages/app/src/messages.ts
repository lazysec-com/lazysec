/** What the program tells its page. Types only: the page takes nothing else from here. */
import type { Event } from '@lazysec/api'

export type State = { id: string; name: string; address: string; port: number; state: 'connecting' | 'online' | 'offline' | 'refused'; text: string; worker: string; api: string; mode: string; right: string; can: string[]; docker: string; nginxLog: string; containers: number; read: string[]; blocked: number; suspects: number; lines: number; updates: string; since: number }
export type Seen = Event & { server: string }
export type News = { type: 'event'; event: Seen } | { type: 'server'; server: State } | { type: 'removed'; id: string } | { type: 'page'; page: string }
