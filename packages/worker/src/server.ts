/** The HTTP API: only on this server and its Tailscale address, and only with a key. */
import { networkInterfaces } from 'node:os'
import { API, ROUTES, may, openapi, problem, type Event, type Hello, type Right, type Route, type RouteName } from '@lazysec/api'
import { writeFileSync } from 'node:fs'
import type { Blocker } from './blocker.ts'
import type { Catalog } from './catalog.ts'
import { VERSION } from './build.ts'
import type { Engine } from './engine.ts'
import { LOOPBACK, TAILSCALE, address, inside, network, visitor, type Net } from './ip.ts'
import type { Key, Keys } from './keys.ts'
import type { Store } from './store.ts'
import type { Sources } from './sources.ts'

const QUEUE = 4_000_000, HEARTBEAT = 15000, MOST_VIEWERS = 50, REPLAY = 50_000

/** The Tailscale address of this server. Both the name of the interface and the range must fit. */
export function tailscaleAddress(all = networkInterfaces()): string | undefined {
  for (const [name, list] of Object.entries(all)) if (/^tailscale[0-9]*$/.test(name)) for (const a of list ?? []) if (a.family === 'IPv4' && mayListen(a.address)) return a.address
}
/** There is deliberately no setting that changes this. */
export const mayListen = (ip: string) => ip === '127.0.0.1' || inside(ip, [TAILSCALE[0]!])
export const ownAddresses = (): Net[] => Object.values(networkInterfaces()).flat().map(a => network(a!.address.split('%')[0]!)).filter(n => !!n)

class Refusal extends Error { constructor(readonly status: number, message: string) { super(message) } }
type Viewer = { key: Key; all: boolean; stream: ReadableStreamDefaultController<Uint8Array> }
const text = new TextEncoder()
const message = (e: Event) => `${e.id === undefined ? '' : `id: ${e.id}\n`}data: ${JSON.stringify(e)}\n\n`

export class Api {
  private servers = new Map<string, ReturnType<typeof Bun.serve>>()
  private viewers = new Set<Viewer>()
  private wrong = new Map<string, { count: number; since: number }>()
  private timers: ReturnType<typeof setInterval>[] = []
  private started = Date.now()
  private told = ''
  sources: Sources | undefined
  blocker: Blocker | undefined
  catalog: Catalog | undefined
  private version = 0
  private asked = 0
  /** How updates stand, and how to ask for one. Undefined if this build cannot update itself. */
  updates: { setting: string; state: () => unknown; request: string } | undefined
  constructor(private engine: Engine, private store: Store, private keys: Keys, readonly port: number, private name: string, private tailscale: boolean, private find = tailscaleAddress) {
    this.listen('127.0.0.1')
    this.place()
    this.timers.push(setInterval(() => this.place(), 5000), setInterval(() => this.check(), 1000), setInterval(() => this.beat(), HEARTBEAT))
  }

  private listen(hostname: string) {
    if (!mayListen(hostname)) throw new Error(`Refused: ${hostname} is neither this server itself nor a Tailscale address`)
    this.servers.set(hostname, Bun.serve({
      hostname, port: this.port, idleTimeout: 0, maxRequestBodySize: 16384, development: false,
      fetch: async (request, server) => {
        try { return await this.answer(request, server.requestIP(request)?.address ?? '') } catch (e) {
          if (e instanceof Refusal) return Response.json({ error: e.message }, { status: e.status })
          console.error('API:', e)
          return Response.json({ error: 'Something went wrong in the worker; see its log' }, { status: 500 })
        }
      },
    }))
  }
  /** Tailscale may start later than the worker, or change its address. */
  private place() {
    const want = this.tailscale ? this.find() : undefined
    for (const [host, server] of this.servers) if (host !== '127.0.0.1' && host !== want) { server.stop(true); this.servers.delete(host); console.log(`No longer listening on ${host}`) }
    if (!want || this.servers.has(want)) return
    try { this.listen(want); console.log(`Listening on http://${want}:${this.port}`); this.told = '' } catch (e) {
      const why = (e as Error).message
      if (why !== this.told) console.error(`Cannot listen on ${want}: ${this.told = why}`)
    }
  }
  listening() { return [...this.servers.keys()].map(h => `${h}:${this.port}`) }

  /** Starts to read what was switched on, and stops reading the rest. */
  private apply() {
    const on = this.catalog?.active()
    if (!on || (on.length === this.engine.modules.length && on.every((m, i) => m === this.engine.modules[i]))) return this.engine.reload()
    this.engine.use(on); this.sources?.use()
  }
  /** A removed key also ends its open connections. */
  private check() {
    this.keys.refresh()
    const version = this.store.version()
    if (version !== this.version) { this.version = version; this.apply(); void this.blocker?.sync() } // changed by a command
    for (const v of this.viewers) if (!this.keys.valid(v.key)) this.end(v)
    for (const [ip, w] of this.wrong) if (w.since < Date.now() - 60000) this.wrong.delete(ip)
  }
  private beat() { for (const v of this.viewers) this.send(v, text.encode(': alive\n\n')) }
  private end(v: Viewer) { this.viewers.delete(v); try { v.stream.close() } catch {} }
  private send(v: Viewer, data: Uint8Array) {
    // A viewer that cannot keep up is disconnected, so memory stays limited. It comes back and asks for what it missed.
    try { if ((v.stream.desiredSize ?? 0) <= 0) this.end(v); else v.stream.enqueue(data) } catch { this.viewers.delete(v) }
  }
  publish = (events: Event[]) => {
    if (!this.viewers.size || !events.length) return
    const recorded = events.filter(e => e.id !== undefined)
    const short = recorded.length ? text.encode(recorded.map(message).join('')) : undefined
    let long: Uint8Array | undefined
    for (const v of this.viewers) {
      if (v.all) this.send(v, long ??= text.encode(events.map(message).join('')))
      else if (short) this.send(v, short)
    }
  }

  private who(request: Request, peer: string): Key {
    const ip = address(peer) ?? ''
    // The firewall of some systems lets other networks reach a Tailscale address; nobody from there gets an answer.
    if (!inside(ip, LOOPBACK) && !inside(ip, TAILSCALE)) throw new Refusal(403, 'Only through Tailscale or from the server itself')
    if (request.headers.has('origin')) throw new Refusal(403, 'Web pages cannot use this API')
    const wrong = this.wrong.get(ip)
    if (wrong && wrong.count >= 10) throw new Refusal(429, 'Too many wrong keys. Try again in a minute')
    const given = /^Bearer (lzs_[A-Za-z0-9_-]{43})$/.exec(request.headers.get('authorization') ?? '')?.[1], key = given && this.keys.find(given)
    if (key) { this.wrong.delete(ip); return key }
    if (this.wrong.size < 10000) this.wrong.set(ip, { count: (wrong?.count ?? 0) + 1, since: wrong?.since ?? Date.now() })
    if ((wrong?.count ?? 0) === 9) console.error(`10 requests without a valid key from ${ip}`)
    throw new Refusal(401, 'A valid key is needed: Authorization: Bearer lzs_...')
  }

  private async answer(request: Request, peer: string): Promise<Response> {
    const key = this.who(request, peer), url = new URL(request.url)
    let other = false
    for (const [name, route] of Object.entries(ROUTES) as [RouteName, Route][]) {
      const values = match(route.path, url.pathname)
      if (!values) continue
      if (route.method !== request.method) { other = true; continue }
      if (!may(key.right, route.right)) throw new Refusal(403, `The key "${key.name}" may only read${key.right === 'block' ? ', block and unblock' : ''}`)
      const given: Record<string, string | number | undefined> = {}
      for (const p of route.parameters ?? []) {
        const raw = p.in === 'path' ? values[p.name] : url.searchParams.get(p.name) ?? undefined
        if (raw === undefined) continue
        const value = p.schema.type === 'integer' ? (/^[0-9]{1,15}$/.test(raw) ? Number(raw) : raw) : raw, wrong = problem(p.schema, value, p.name)
        if (wrong) throw new Refusal(400, wrong)
        given[p.name] = value
      }
      let body: Record<string, unknown> = {}
      if (route.body) {
        try { body = await request.json() as Record<string, unknown> } catch { throw new Refusal(400, 'The body must be JSON') }
        const wrong = problem(route.body, body)
        if (wrong) throw new Refusal(400, wrong)
      }
      const result = route.stream ? this.live(key, given.all === 'true', request.headers.get('last-event-id')) : await this.do(name, key, given, body)
      return result instanceof Response ? result : Response.json(result ?? { ok: true }, { headers: { 'cache-control': 'no-store' } })
    }
    throw new Refusal(other ? 405 : 404, other ? 'This address does not do that' : 'There is nothing here. See /v1/openapi.json')
  }

  private async do(name: RouteName, key: Key, given: Record<string, string | number | undefined>, body: Record<string, unknown>): Promise<unknown> {
    const now = Date.now(), { engine, store } = this, change = (what: string, work: () => void) => { store.together(() => { work(); store.changed(key.name, what, now) }); engine.reload() }
    switch (name) {
      case 'hello': return { worker: VERSION, api: `${API.major}.${API.minor}`, server: this.name, mode: engine.mode, can: (Object.entries(ROUTES) as [string, Route][]).filter(([, r]) => may(key.right, r.right)).map(([n]) => n), right: key.right satisfies Right } satisfies Hello
      case 'status': return {
        mode: engine.mode, firewall: { state: this.blocker?.firewall.state ?? 'off', text: this.blocker?.firewall.text ?? '' }, blocked: store.blocks(now).length, updates: { setting: this.updates?.setting ?? 'off', ...(this.updates?.state() as object | undefined) }, started: this.started, listening: this.listening(), viewers: this.viewers.size, memory: process.memoryUsage.rss(), ...engine.stats,
        modules: engine.modules.map(m => m.name), sources: this.sources?.states() ?? [], docker: { ...(this.sources?.docker ?? { state: 'missing', text: '' }), containers: this.sources?.containers.length ?? 0 },
      }
      case 'events': return store.events({ ...given, ip: given.ip === undefined ? undefined : address(String(given.ip)) ?? '', limit: Number(given.limit ?? 100) })
      case 'decisions': return store.decisions()
      case 'blocks': return store.blocks(now)
      case 'block': {
        const ip = address(String(body.ip)), why = ip && engine.protected(ip, now)
        if (!ip) throw new Refusal(400, 'This is not an IP address')
        if (engine.mode !== 'block' || !this.blocker) throw new Refusal(409, 'This server only watches. Blocking is turned on in its config.toml')
        if (why && (why.always || body.force !== true)) throw new Refusal(409, `Not blocked: ${why.why}${why.always ? '' : '. Send "force": true if you are sure'}`)
        store.changed(key.name, `blocked ${visitor(ip)}`, now)
        if (!await this.blocker.block(visitor(ip), Number(body.hours ?? 24), String(body.reason ?? ''), key.name)) throw new Refusal(503, `Saved, but the firewall has a problem: ${this.blocker.firewall.text}`)
        return
      }
      case 'unblock': {
        const ip = address(String(given.ip).split('/')[0]!), ended = ip && this.blocker ? await this.blocker.unblock([network(visitor(ip))!], `unblocked by ${key.name}`) : []
        if (!ended.length) throw new Refusal(404, 'This address is not blocked')
        store.changed(key.name, `unblocked ${ended.join(', ')}`, now)
        return
      }
      case 'allowed': return store.allowed()
      case 'allow': {
        const [ip, size] = String(body.ip).split('/'), net = network(String(body.ip)), one = address(ip!)
        if (!net || !one) throw new Refusal(400, 'This is not an IP address or network')
        if (net.to - net.from >= (net.v === 4 ? 1n << 24n : 1n << 96n)) throw new Refusal(400, 'This network is too large')
        change(`allowed ${body.ip} (${body.name})`, () => { if (!store.allow(size === undefined ? one : `${one}/${size}`, String(body.name), key.name, now)) throw new Refusal(400, 'This is already on the list') })
        await this.blocker?.unblock([net], `allowed by ${key.name}`)
        return
      }
      case 'disallow': change(`removed allowed address ${store.allowed().find(a => a.id === Number(given.id))?.ip ?? ''}`, () => { if (!store.disallow(Number(given.id))) throw new Refusal(404, 'There is no such entry') }); return
      case 'rules': return engine.listRules(now)
      case 'rule': {
        const rule = engine.rules.get(String(given.id))
        if (!rule) throw new Refusal(404, 'There is no such rule')
        const action = body.action === 'original' || body.action === rule.action ? undefined : body.action
        return change(`rule ${rule.id} set to ${action ?? `${rule.action} (original)`}`, () => store.set('rule', rule.id, action))
      }
      case 'modules': return this.catalog?.list(now) ?? []
      case 'module': {
        if (!this.catalog?.modules.some(m => m.name === given.id)) throw new Refusal(404, 'There is no such module')
        try { this.catalog.switch(String(given.id), body.on === true, key.name, now) } catch (e) { throw new Refusal(409, (e as Error).message) }
        return this.apply()
      }
      case 'limits': return engine.listLimits()
      case 'limit': {
        const limit = engine.limits.get(String(given.id)), count = Number(body.count), within = Number(body.within)
        if (!limit) throw new Refusal(404, 'There is no such limit')
        return change(`limit ${limit.id} set to ${count} in ${within} seconds`, () => store.set('limit', limit.id, limit.count === count && limit.within === within ? undefined : { count, within }))
      }
      case 'update':
        if (!this.updates) throw new Refusal(409, 'This build cannot update itself')
        if (now - this.asked < 60000) throw new Refusal(429, 'Somebody asked less than a minute ago. The result is in /v1/status')
        this.asked = now
        // The worker has no right to change itself. An empty file asks the update service to look; it decides everything else.
        try { writeFileSync(this.updates.request, '', { flag: 'wx' }) } catch (e) { if ((e as { code?: string }).code !== 'EEXIST') throw e }
        store.changed(key.name, 'asked for an update', now)
        return
      case 'changes': return store.changes()
      case 'openapi': return openapi(VERSION)
      case 'live': throw new Error('handled before')
    }
  }

  private live(key: Key, all: boolean, last: string | null): Response {
    if (this.viewers.size >= MOST_VIEWERS) throw new Refusal(429, 'Too many open live views')
    let after = last !== null && /^[0-9]{1,15}$/.test(last) ? Number(last) : undefined
    const store = this.store, viewer = {} as Viewer
    return new Response(new ReadableStream<Uint8Array>({
      start: stream => {
        Object.assign(viewer, { key, all, stream })
        stream.enqueue(text.encode(': connected\n\n'))
        // Nothing can happen between reading the missed events and joining the live ones.
        for (let n = 0; after !== undefined && n < REPLAY; n += 1000) {
          const missed = store.events({ after, limit: 1000 })
          if (missed.length) { stream.enqueue(text.encode(missed.map(message).join(''))); after = missed.at(-1)!.id }
          if (missed.length < 1000) { this.viewers.add(viewer); return }
        }
        if (after === undefined) this.viewers.add(viewer)
        else stream.close() // more than one answer should hold: the viewer asks again from where it is
      },
      cancel: () => { this.viewers.delete(viewer) },
    }, new ByteLengthQueuingStrategy({ highWaterMark: QUEUE })), { headers: { 'content-type': 'text/event-stream', 'cache-control': 'no-store' } })
  }

  close() { for (const t of this.timers) clearInterval(t); for (const v of this.viewers) this.end(v); for (const s of this.servers.values()) s.stop(true) }
}

function match(pattern: string, path: string): Record<string, string> | undefined {
  const a = pattern.split('/'), b = path.split('/'), out: Record<string, string> = {}
  if (a.length !== b.length) return
  for (const [i, p] of a.entries()) {
    if (p.startsWith('{')) { try { out[p.slice(1, -1)] = decodeURIComponent(b[i]!) } catch { return } } else if (p !== b[i]) return
  }
  return out
}
