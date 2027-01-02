/** Connections to the workers. Keeps the newest events of all servers and comes back after every break. */
import { API, type Abuse, type Decision, type Event, type Hello, type History, type Lookup, type Nginx, Ports, type Preview, type Refusals, type Score, type Suspect } from '@lazysec/api'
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

const cleanSuspect = (v: unknown): Suspect => {
  const s = one(v), level = text(s.level, 10)
  return { ip: text(s.ip, 50), level: level === 'check' || level === 'wrong' ? level : 'look', first: number(s.first), last: number(s.last), text: text(s.text, 800), rules: texts(s.rules, 20), attacks: number(s.attacks), passed: number(s.passed), blocked: s.blocked === true }
}
const list = (v: unknown, most: number) => Array.isArray(v) ? v.slice(0, most) : []
export const cleanLookup = (v: unknown): Lookup => {
  const l = one(v), state = text(l.state, 10)
  return {
    ip: text(l.ip, 50), state: ['blocked', 'listed', 'allowed'].includes(state) ? state as Lookup['state'] : '', text: text(l.text), until: number(l.until), events: number(l.events),
    rules: list(l.rules, 50).map(r => ({ id: text(one(r).id, 60), explain: text(one(r).explain), count: number(one(r).count) })), decisions: list(l.decisions, 20).map(cleanDecision),
    suspect: l.suspect ? cleanSuspect(l.suspect) : null, score: typeof l.score === 'number' ? number(l.score) : null, listed: l.listed === true, reported: number(l.reported), careful: text(l.careful), range: text(l.range),
  }
}
export const cleanScore = (v: unknown): Score => { const s = one(v); return { score: number(s.score), reports: number(s.reports), people: number(s.people), last: text(s.last, 40), use: text(s.use, 120), provider: text(s.provider, 120), domain: text(s.domain, 120), country: text(s.country, 10), tor: s.tor === true } }
export const cleanAbuse = (v: unknown): Abuse => {
  const a = one(v)
  return { key: a.key === true, report: a.report === true, list: a.list === true, daily: number(a.daily), attack: number(a.attack), other: number(a.other), used: number(a.used), problem: text(a.problem), listed: number(a.listed), fetched: number(a.fetched), stopped: number(a.stopped), skipped: list(a.skipped, 1000).map(x => text(x, 50)), reported: list(a.reported, 100).map(r => ({ ip: text(one(r).ip, 50), at: number(one(r).at), text: text(one(r).text) })) }
}
export const cleanPreview = (v: unknown): Preview => {
  const p = one(v)
  return { since: number(p.since), events: number(p.events), total: number(p.total), stopped: number(p.stopped), added: number(p.added), gone: number(p.gone), list: list(p.list, 500).map(x => { const f = one(x), change = text(f.change, 10); return { ip: text(f.ip, 50), first: number(f.first), times: number(f.times), stopped: number(f.stopped), passed: number(f.passed), reason: text(f.reason), change: change === 'new' || change === 'gone' ? change : 'same' } }) }
}

export const cleanHistory = (v: unknown): History => {
  const h = one(v)
  return {
    since: number(h.since), until: number(h.until), from: number(h.from), complete: h.complete === true, unread: number(h.unread), total: number(h.total), chart: list(h.chart, 100).map(number), different: number(h.different), more: h.more === true,
    list: list(h.list, 1000).map(x => { const r = one(x); return { ...(number(r.id) ? { id: number(r.id) } : {}), at: number(r.at), module: text(r.module, 60), event: text(r.event, 60), ip: text(r.ip, 50), site: text(r.site), named: r.named === true, path: text(r.path), status: text(r.status, 5), method: text(r.method, 20), took: number(r.took), rules: texts(r.rules), text: text(r.text, 500) } }),
    groups: list(h.groups, 1000).map(x => { const g = one(x); return { key: text(g.key), count: number(g.count), visitors: number(g.visitors), first: number(g.first), last: number(g.last), rules: texts(g.rules, 10), sites: list(g.sites, 10).map(s => text(s)), statuses: texts(g.statuses, 10) } }),
  }
}

export const cleanNginx = (v: unknown): Nginx => {
  const n = one(v), state = text(n.state, 10)
  return {
    state: ['ok', 'waiting', 'problem'].includes(state) ? state as Nginx['state'] : 'off', text: text(n.text, 600), at: number(n.at), closed: text(n.closed), fresh: n.fresh === true, friends: number(n.friends),
    rules: texts(n.rules),
    sites: list(n.sites, 2000).map(x => { const s = one(x); return { name: text(s.name, 253), names: list(s.names, 50).map(y => text(y, 253)), private: s.private === true, ready: s.ready === true, problem: text(s.problem), own: s.own === true, forwards: s.forwards === true } }),
    repairs: list(n.repairs, 20).map(x => ({ at: number(one(x).at), site: text(one(x).site, 253) })),
  }
}
export const cleanPorts = (v: unknown): Ports => {
  const p = one(v), state = text(p.state, 10)
  return {
    state: state === 'ok' || state === 'problem' ? state : 'missing', text: text(p.text), links: texts(p.links, 20), friends: number(p.friends), tailscale: p.tailscale === true, until: number(p.until),
    list: list(p.list, 2000).map(x => { const o = one(x); return { port: number(o.port), protocols: texts(o.protocols, 2), service: text(o.service), what: text(o.what, 60), fixed: text(o.fixed), private: o.private === true, trial: o.trial === true } }),
  }
}
export const cleanRefusals = (v: unknown): Refusals => { const r = one(v); return { since: number(r.since), total: number(r.total), passed: number(r.passed), list: list(r.list, 200).map(x => { const g = one(x); return { rule: text(g.rule, 60), site: text(g.site), path: text(g.path), count: number(g.count), passed: number(g.passed), last: number(g.last) } }) } }

const one = (v: unknown) => (v ?? {}) as Record<string, unknown>
/** What one server has to show: each list with exactly these fields. */
export const CLEAN: Record<string, (v: unknown) => unknown> = {
  rules: v => { const r = one(v); return { id: text(r.id, 60), module: text(r.module, 60), explain: text(r.explain), action: text(r.action, 10), original: text(r.original, 10), limit: text(r.limit, 60), limits: texts(r.limits), today: number(r.today), refused: r.refused === true } },
  modules: v => { const m = one(v), state = text(m.state, 10); return { name: text(m.name, 60), description: text(m.description), state: ['on', 'off', 'suggested', 'missing'].includes(state) ? state : 'broken', found: text(m.found), own: m.own === true, rules: number(m.rules), today: number(m.today), protects: m.protects === true, fixed: m.fixed === true, text: text(m.text) } },
  limits: v => { const l = one(v); return { id: text(l.id, 60), module: text(l.module, 60), explain: text(l.explain), count: number(l.count), within: number(l.within), hours: number(l.hours), suspect: number(l.suspect) } },
  allowed: v => { const a = one(v); return { id: number(a.id), ip: text(a.ip, 50), name: text(a.name, 80), at: number(a.at), by: text(a.by, 60), private: a.private === true } },
  names: v => { const n = one(v); return { id: number(n.id), host: text(n.host, 253), ips: texts(n.ips, 10), looked: number(n.looked), problem: text(n.problem), name: text(n.name, 80), at: number(n.at), by: text(n.by, 60), private: n.private === true } },
  addons: v => { const a = one(v), state = text(a.state, 10); return { name: text(a.name, 60), title: text(a.title), description: text(a.description), state: state === 'on' || state === 'off' ? state : 'missing', version: text(a.version, 20), text: text(a.text) } },
  ranges: v => { const r = one(v); return { id: number(r.id), net: text(r.net, 50), at: number(r.at), until: number(r.until), reason: text(r.reason) } },
  exceptions: v => { const x = one(v); return { id: number(x.id), rule: text(x.rule, 60), site: text(x.site), at: number(x.at), by: text(x.by, 60) } },
  suspects: v => cleanSuspect(v),
  decisions: v => cleanDecision(v),
  blocks: v => cleanDecision(v),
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
export async function ask(s: Pick<Server, 'address' | 'port' | 'key'>, path: string, init: { method?: string; body?: unknown; wait?: number; signal?: AbortSignal } = {}): Promise<unknown> {
  let r: Response, body: string
  try {
    r = await fetch(`http://${s.address}:${s.port}${path}`, {
      method: init.method ?? 'GET', redirect: 'error', signal: AbortSignal.any([AbortSignal.timeout(init.wait ?? 10000), ...(init.signal ? [init.signal] : [])]), body: init.body === undefined ? undefined : JSON.stringify(init.body),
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
    this.state = { id, name, address, port, state: 'connecting', text: '', worker: '', api: '', mode: '', right: '', can: [], blocked: 0, lines: 0, updates: '', docker: '', nginxLog: '', containers: 0, read: [], suspects: 0, since: Date.now() }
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
    this.set({ mode: s?.mode === 'block' ? 'block' : 'watch', blocked: number(s?.blocked), suspects: number(s?.suspects), lines: number(s?.lines), updates: text(s?.updates?.setting, 10), docker: text(s?.docker?.state, 10), nginxLog: text(s?.nginx_log, 10), containers: number(s?.docker?.containers), read: (Array.isArray(s?.sources) ? s.sources.slice(0, 1000) : []).filter((x: any) => x?.state === 'reading' && String(x?.name).startsWith('container ')).slice(0, 100).map((x: any) => text(x.name, 120).slice(10)) })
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
