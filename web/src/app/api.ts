/** Everything the page asks from lazysec on this computer. */
import type { Abuse, AddonInfo, Nginx, PortInfo, Ports, Refusals, Site, Allowed, AllowedName, Change, Decision, Event, Exception, Group, History, Limit, Lookup, ModuleInfo, Preview, Range, Rule, Score, Suspect } from '../../../packages/api/src/index.ts'
import type { News, Seen, State } from '../../../packages/app/src/messages.ts'
export type { Abuse, AddonInfo, Nginx, PortInfo, Ports, Refusals, Site, Allowed, AllowedName, Change, Decision, Event, Exception, Group, History, Limit, ModuleInfo, News, Preview, Range, Rule, Score, Seen, State, Suspect }

export type Start = { new: boolean; here: boolean; session: boolean; locked: boolean; shortest: number; page: string }
export type Answer = { server: string; ok: boolean; text: string }
export type Each<T> = { server: string; text: string; list: T[] }[]
export type Lists = Each<Decision>
export type Part = { server: string; text: string; found: History | null }
export type Found = { server: string; text: string; found: Lookup | null }
export class Refused extends Error { constructor(readonly status: number, message: string) { super(message) } }

const KEPT = 'lazysec-session'
/** Not a cookie: other programs on the same computer would receive that too. */
export const session = {
  get: () => { try { return localStorage.getItem(KEPT) ?? '' } catch { return '' } },
  set: (t: string) => { try { if (t) localStorage.setItem(KEPT, t); else localStorage.removeItem(KEPT) } catch {} },
}
const request = async (path: string, method: string, body?: unknown, signal?: AbortSignal) => {
  const token = session.get()
  let r: Response
  try { r = await fetch(path, { method, signal, headers: { ...(token ? { authorization: `Bearer ${token}` } : {}), ...(body === undefined ? {} : { 'content-type': 'application/json' }) }, body: body === undefined ? undefined : JSON.stringify(body) }) } catch { throw new Refused(0, 'lazysec does not answer. Does it still run?') }
  if (!r.ok) throw new Refused(r.status, ((await r.json().catch(() => ({}))) as { error?: string }).error ?? `Error ${r.status}`)
  return r
}
export const get = async <T>(path: string) => (await request(path, 'GET')).json() as Promise<T>
export const send = async <T = unknown>(path: string, body: unknown = {}, method = 'POST', signal?: AbortSignal) => (await request(path, method, body, signal)).json() as Promise<T>

/** One JSON value per line, until the connection ends. */
export async function live(tell: (n: News | { type: 'start'; page: string; servers: State[]; events: Seen[] } | { type: 'alive' }) => void, signal: AbortSignal) {
  const quiet = new AbortController(); let timer = setTimeout(() => quiet.abort(), 40000)
  try {
    const reader = (await request('/api/live', 'GET', undefined, AbortSignal.any([signal, quiet.signal]))).body!.pipeThrough(new TextDecoderStream()).getReader(); let rest = ''
    for (;;) {
      const { done, value } = await reader.read()
      if (done) return
      clearTimeout(timer); timer = setTimeout(() => quiet.abort(), 40000)
      const lines = (rest + value).split('\n'); rest = lines.pop()!
      for (const l of lines) if (l) tell(JSON.parse(l))
    }
  } finally { clearTimeout(timer) }
}
