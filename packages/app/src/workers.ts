/** Connections to the workers. Keeps the newest events of all servers and comes back after every break. */
import { API, type Decision, type Event, type Hello } from '@lazysec/api'
import type { News, Seen, State } from './messages.ts'
import type { Server } from './vault.ts'

export class Problem extends Error { constructor(readonly status: number, message: string) { super(message) } }

const KEEP = 500, LARGEST = 8_000_000, LINE = 65536, SILENT = 40000
// A worker that was taken over can send anything: every field is checked, shortened and freed of invisible characters.
const text = (v: unknown, most = 300) => typeof v === 'string' ? v.replace(/\p{C}/gu, ' ').slice(0, most) : ''
const number = (v: unknown) => typeof v === 'number' && Number.isSafeInteger(v) && v >= 0 ? v : 0
const texts = (v: unknown, most = 50) => Array.isArray(v) ? v.slice(0, most).map(x => text(x, 60)) : []
export const cleanEvent = (v: unknown): Event => {
  const e = (v ?? {}) as Record<string, unknown>, fields = typeof e.fields === 'object' && e.fields ? Object.entries(e.fields).slice(0, 20) : []
  return { id: number(e.id), at: number(e.at), module: text(e.module, 60), event: text(e.event, 60), ip: text(e.ip, 50), rules: texts(e.rules), text: text(e.text, 500), fields: Object.fromEntries(fields.map(([k, x]) => [text(k, 40), text(x, 500)])) }
}
export const cleanDecision = (v: unknown): Decision => {
  const d = (v ?? {}) as Record<string, unknown>
  return { id: number(d.id), ip: text(d.ip, 50), at: number(d.at), until: number(d.until), rule: text(d.rule, 60), reason: text(d.reason), state: text(d.state, 20) as Decision['state'], why: text(d.why) }
}

const one = (v: unknown) => (v ?? {}) as Record<string, unknown>
/** What one server has to show: each list with exactly these fields. */
export const CLEAN: Record<string, (v: unknown) => unknown> = {
  rules: v => { const r = one(v); return { id: text(r.id, 60), module: text(r.module, 60), explain: text(r.explain), action: text(r.action, 10), original: text(r.original, 10), limit: text(r.limit, 60), today: number(r.today) } },
  modules: v => { const m = one(v), state = text(m.state, 10); return { name: text(m.name, 60), description: text(m.description), state: ['on', 'off', 'suggested', 'missing'].includes(state) ? state : 'broken', found: text(m.found), own: m.own === true, rules: number(m.rules), today: number(m.today), protects: m.protects === true, fixed: m.fixed === true, text: text(m.text) } },
  limits: v => { const l = one(v); return { id: text(l.id, 60), module: text(l.module, 60), explain: text(l.explain), count: number(l.count), within: number(l.within) } },
  allowed: v => { const a = one(v); return { id: number(a.id), ip: text(a.ip, 50), name: text(a.name, 80), at: number(a.at), by: text(a.by, 60) } },
  changes: v => { const c = one(v); return { id: number(c.id), at: number(c.at), by: text(c.by, 60), what: text(c.what) } },
}

async function small(r: Response): Promise<string> {
  const parts: Uint8Array[] = []; let size = 0
  for await (const p of r.body ?? []) { size += p.length; if (size > LARGEST) throw new Problem(502, 'The worker sent too much'); parts.push(p) }
  return Buffer.concat(parts).toString()
}
const explain = (e: unknown) => {
  if (e instanceof Problem) return e.message
  const { name, code } = e as { name?: string; code?: string }
  return name === 'TimeoutError' ? 'No answer. Is Tailscale on, here and on the server?' : code === 'ConnectionRefused' ? 'The server answers, but the worker does not run' : 'Cannot be reached. Is Tailscale on, here and on the server?'
}

/** One request to a worker. Never follows a redirect: the key goes to this address only. */
export async function ask(s: Pick<Server, 'address' | 'port' | 'key'>, path: string, init: { method?: string; body?: unknown } = {}): Promise<unknown> {
  let r: Response, body: string
  try {
    r = await fetch(`http://${s.address}:${s.port}${path}`, {
      method: init.method ?? 'GET', redirect: 'error', signal: AbortSignal.timeout(10000), body: init.body === undefined ? undefined : JSON.stringify(init.body),
      headers: { authorization: `Bearer ${s.key}`, ...(init.body === undefined ? {} : { 'content-type': 'application/json' }) },
    })
    body = await small(r)
  } catch (e) { throw new Problem(502, explain(e)) }
  let v: unknown
  try { v = JSON.parse(body) } catch { throw new Problem(502, 'This is not a lazysec worker') }
  if (r.ok) return v
  throw new Problem(r.status === 401 ? 401 : r.status, r.status === 401 ? 'The worker does not know this key. Was it removed there?' : text((v as { error?: unknown })?.error) || `The worker answered ${r.status}`)
}
export async function hello(s: Pick<Server, 'address' | 'port' | 'key'>): Promise<Hello> {
  const h = await ask(s, '/v1/hello') as Record<string, unknown>, api = text(h?.api, 20), major = Number(api.split('.')[0])
  if (!/^\d+\.\d+$/.test(api)) throw new Problem(502, 'This is not a lazysec worker')
  if (major !== API.major) throw new Problem(502, major > API.major ? 'This worker is newer. Update lazysec on this computer' : 'This worker is too old. Update it: sudo lazysec-worker update')
  return { worker: text(h.worker, 20), api, server: text(h.server, 60), mode: h.mode === 'block' ? 'block' : 'watch', can: texts(h.can, 100), right: text(h.right, 10) as Hello['right'] }
}

class Link {
  state: State
  private stop = new AbortController()
  private last: number | undefined
  constructor(readonly server: Server, private tell: (n: News) => void) {
    const { id, name, address, port } = server
    this.state = { id, name, address, port, state: 'connecting', text: '', worker: '', api: '', mode: '', right: '', can: [], blocked: 0, lines: 0, updates: '', docker: '', containers: 0, read: [], since: Date.now() }
    void this.run()
  }
  close() { this.stop.abort() }
  private set(change: Partial<State>) {
    if (this.stop.signal.aborted) return
    const since = change.state && change.state !== this.state.state ? Date.now() : this.state.since, next = { ...this.state, ...change, since }
    if (JSON.stringify(next) === JSON.stringify(this.state)) return
    this.state = next; this.tell({ type: 'server', server: next })
  }
  async refresh() {
    const s = await ask(this.server, '/v1/status') as Record<string, any>
    this.set({ mode: s?.mode === 'block' ? 'block' : 'watch', blocked: number(s?.blocked), lines: number(s?.lines), updates: text(s?.updates?.setting, 10), docker: text(s?.docker?.state, 10), containers: number(s?.docker?.containers), read: (Array.isArray(s?.sources) ? s.sources.slice(0, 1000) : []).filter((x: any) => x?.state === 'reading' && String(x?.name).startsWith('container ')).slice(0, 100).map((x: any) => text(x.name, 120).slice(10)) })
  }
  private event(v: unknown) {
    const e = cleanEvent(v)
    if (!e.id || (this.last !== undefined && e.id <= this.last)) return
    this.last = e.id
    if (!this.stop.signal.aborted) this.tell({ type: 'event', event: { ...e, server: this.server.id } })
  }
  private async run() {
    for (let wait = 1000; !this.stop.signal.aborted;) {
      let timer: ReturnType<typeof setInterval> | undefined
      try {
        const { worker, api, mode, right, can } = await hello(this.server)
        await this.refresh()
        if (this.last === undefined) {
          const list = await ask(this.server, '/v1/events?limit=100')
          for (const e of (Array.isArray(list) ? list : []).slice(0, 100).reverse()) this.event(e)
          this.last ??= 0
        }
        this.set({ state: 'online', text: '', worker, api, mode, right, can })
        timer = setInterval(() => void this.refresh().catch(() => {}), 15000)
        const started = Date.now()
        await this.listen()
        if (Date.now() - started > 30000) wait = 1000
      } catch (e) {
        if (this.stop.signal.aborted) return
        this.set({ state: e instanceof Problem && e.status === 401 ? 'refused' : 'offline', text: explain(e) })
      } finally { clearInterval(timer) }
      await Bun.sleep(wait + Math.random() * 500)
      wait = Math.min(wait * 2, 30000)
    }
  }
  /** Reads live events until the connection ends. The worker gives a sign of life every 15 seconds. */
  private async listen() {
    const quiet = new AbortController(); let timer = setTimeout(() => quiet.abort(), SILENT)
    try {
      const r = await fetch(`http://${this.server.address}:${this.server.port}/v1/events/live`, { redirect: 'error', signal: AbortSignal.any([this.stop.signal, quiet.signal]), headers: { authorization: `Bearer ${this.server.key}`, 'last-event-id': String(this.last ?? 0) } })
      if (!r.ok || !r.body) throw new Problem(r.status, r.status === 401 ? 'The worker does not know this key. Was it removed there?' : `The live view answered ${r.status}`)
      const decoder = new TextDecoder(); let rest = ''
      for await (const part of r.body) {
        clearTimeout(timer); timer = setTimeout(() => quiet.abort(), SILENT)
        const lines = (rest + decoder.decode(part, { stream: true })).split('\n'); rest = lines.pop()!
        if (rest.length > LINE) throw new Problem(502, 'The worker sent a line that is too long')
        for (const l of lines) if (l.startsWith('data: ') && l.length <= LINE) { let v; try { v = JSON.parse(l.slice(6)) } catch { continue } this.event(v) }
      }
    } finally { clearTimeout(timer) }
  }
}

export class Workers {
  private links = new Map<string, Link>()
  private listeners = new Set<(n: News) => void>()
  private events: Seen[] = []
  tell = (n: News) => {
    if (n.type === 'event') { this.events.push(n.event); if (this.events.length > KEEP * 1.2) this.events = this.newest() }
    for (const l of this.listeners) l(n)
  }
  /** In the order in which they happened, whichever server answered first. */
  newest() { return this.events.sort((a, b) => a.at - b.at).slice(-KEEP) }
  add(s: Server) { this.links.get(s.id)?.close(); this.links.set(s.id, new Link(s, this.tell)) }
  remove(id: string) { this.links.get(id)?.close(); this.links.delete(id); this.events = this.events.filter(e => e.server !== id); this.tell({ type: 'removed', id }) }
  states() { return [...this.links.values()].map(l => l.state) }
  get(id: string) { const l = this.links.get(id); if (!l) throw new Problem(404, 'There is no such server'); return l }
  listen(l: (n: News) => void) { this.listeners.add(l); return () => { this.listeners.delete(l) } }
  close() { for (const l of this.links.values()) l.close(); this.links.clear(); this.events = [] }

  /** The same on several servers. Each answers for itself. */
  each(ids: string[], work: (s: Server) => Promise<unknown>) {
    return Promise.all(ids.map(async id => {
      const link = this.get(id)
      try { await work(link.server); void link.refresh().catch(() => {}); return { server: id, ok: true, text: '' } } catch (e) { return { server: id, ok: false, text: explain(e) } }
    }))
  }
}
