/** Serves the page and answers it. The page never gets the key of a worker. */
import { randomBytes } from 'node:crypto'
import { existsSync, readFileSync, statSync } from 'node:fs'
import { networkInterfaces } from 'node:os'
import { extname, join, normalize } from 'node:path'
import { HOST_NAME, ROUTES, inside, network, inviteProblem, overlap, isTailscale, problem, readInvite, type Invite, type Net, type Schema } from '@lazysec/api'
import type { News } from './messages.ts'
import { SHORTEST, type Vault } from './vault.ts'
import { ask, CLEAN, cleanAbuse, cleanHistory, cleanLookup, cleanNginx, cleanPorts, cleanPreview, cleanRefusals, cleanScore, hello, Problem, Workers } from './workers.ts'

/** The Tailscale address of this computer: on Linux the interface is called tailscale0, on a Mac utun and a number. */
export function tailscaleAddress(all = networkInterfaces()): string | undefined {
  for (const [name, list] of Object.entries(all)) if (/^(tailscale|utun)[0-9]*$/.test(name)) for (const a of list ?? []) if (a.family === 'IPv4' && isTailscale(a.address)) return a.address
}

/** Why lazysec does not listen on an address, or undefined. It always listens on 127.0.0.1 too. */
export function bindProblem(address: string, https: boolean): string | undefined {
  if (address === 'tailscale' || address === '127.0.0.1' || isTailscale(address)) return
  const p = /^\d{1,3}(\.\d{1,3}){3}$/.test(address) ? address.split('.').map(Number) : [], [a, b] = p as [number, number]
  if (p.length !== 4 || p.some((n, i) => n > 255 || String(n) !== address.split('.')[i])) return '--bind must be an address of this computer, such as 100.64.0.1, or the word tailscale'
  if (!(a === 10 || (a === 172 && b >= 16 && b < 32) || (a === 192 && b === 168))) return `${address} could be reached from the internet, so lazysec does not listen there`
  if (!https) return `On ${address} others in the same network could read your password. Use your Tailscale address, or add --name, --cert and --key`
}

const SESSION = 12 * 3600_000, TOKEN = /^Bearer ([A-Za-z0-9_-]{43})$/
const TYPES: Record<string, string> = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript; charset=utf-8', '.css': 'text/css; charset=utf-8', '.svg': 'image/svg+xml', '.png': 'image/png', '.ico': 'image/x-icon', '.webmanifest': 'application/manifest+json', '.woff2': 'font/woff2' }
const SAFE = {
  'content-security-policy': "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; font-src 'self'; connect-src 'self'; manifest-src 'self'; base-uri 'self'; form-action 'none'; frame-ancestors 'none'",
  'x-content-type-options': 'nosniff', 'referrer-policy': 'no-referrer', 'x-frame-options': 'DENY', 'cross-origin-opener-policy': 'same-origin', 'cross-origin-resource-policy': 'same-origin',
}
const IP = { type: 'string', pattern: '^[0-9a-fA-F.:]{2,45}(/64)?$' } as const, IDS: Schema = { type: 'array', items: { type: 'string', pattern: '^[0-9a-f]{12}$' } }
/** The same as the worker accepts. */
const SEARCH = { type: 'object', properties: { ...Object.fromEntries(ROUTES.history.parameters.map(p => [p.name, p.schema])), server: { type: 'string', pattern: '^([0-9a-f]{12})?$' } } as Record<string, Schema> } as const
const NAME_OF = { type: 'string', pattern: '^[a-z0-9-]{1,60}$' } as const
const COUNT = { type: 'integer', minimum: 1, maximum: 10000 } as const, HOURS = { type: 'integer', minimum: 1, maximum: 720 } as const, PERCENT = { type: 'integer', minimum: 1, maximum: 100 } as const
const ABUSE = { type: 'object', properties: { key: { type: 'string', pattern: '^([A-Za-z0-9]{20,200})?$' }, report: { type: 'boolean' }, list: { type: 'boolean' }, daily: { type: 'integer', minimum: 1, maximum: 100000 }, attack: PERCENT, other: PERCENT } } as const
const PASSWORD: Schema = { type: 'object', required: ['password'], properties: { password: { type: 'string', maxLength: 500 } } }

export type Options = { port: number; web: string; dev?: boolean; bind?: string; name?: string; cert?: string; key?: string }
export class App {
  private servers: ReturnType<typeof Bun.serve>[] = []
  private sessions = new Map<string, { used: number; streams: Set<() => void> }>()
  private wrong = new Map<string, { count: number; since: number }>()
  private queue: Promise<unknown> = Promise.resolve()
  private waiting = 0
  private timers: ReturnType<typeof setInterval>[] = []
  private build = ''
  readonly workers = new Workers()
  readonly addresses: string[] = []
  private far = false
  private told = false
  private remote: { address: string; stamp: string } | undefined

  constructor(private vault: Vault, private o: Options) {
    const early = o.bind && bindProblem(o.bind, !!o.name)
    if (early) throw new Error(early)
    this.servers.push(Bun.serve({ ...this.common(true), hostname: '127.0.0.1', port: o.port }))
    this.addresses.push(`http://localhost:${o.port}`)
    this.far = !!o.name || (!!o.bind && o.bind !== '127.0.0.1')
    if (this.far) { this.place(); if (o.name) this.addresses.push(`https://${o.name}:${o.port}`); else if (this.remote) this.addresses.push(`http://${this.remote.address}:${o.port}`) }
    this.look()
    this.timers.push(setInterval(() => this.look(), o.dev ? 400 : 10000), setInterval(() => {
      const now = Date.now()
      for (const [t, s] of this.sessions) if (!s.streams.size && s.used < now - SESSION) this.sessions.delete(t)
      for (const [ip, w] of this.wrong) if (w.since < now - 60000) this.wrong.delete(ip)
      if (this.far) try { this.place() } catch (e) { console.error((e as Error).message) }
    }, 10000))
  }
  /** Which build of the page there is, from the names of its files. An open page of another build loads itself again. */
  private look() {
    let files: string[] = []
    try { files = [...readFileSync(join(this.o.web, 'index.html'), 'utf8').matchAll(/\b(?:main|styles)-[A-Z0-9]{8}\.(?:js|css)/g)].map(m => m[0]) } catch {}
    const build = [...new Set(files)].sort().join(' ')
    if (!build || build === this.build || !files.every(f => existsSync(join(this.o.web, f)))) return // also while it is being written
    this.build = build; this.workers.tell({ type: 'page', page: build })
  }
  private common(here: boolean, address = '') {
    const o = this.o, names = here ? [`localhost:${o.port}`, `127.0.0.1:${o.port}`] : [`${o.name ?? address}:${o.port}`], scheme = here || !o.name ? 'http://' : 'https://'
    return {
      idleTimeout: 0, maxRequestBodySize: 16384, development: false as const,
      fetch: async (request: Request, server: { requestIP(r: Request): { address: string } | null }) => {
        let r: Response
        try {
          // The names are fixed, so a website cannot point its own name here and read the answers.
          if (!names.includes(request.headers.get('host') ?? '')) throw new Problem(421, 'Unknown address')
          const origin = request.headers.get('origin')
          if (origin !== null && !(origin.startsWith(scheme) && names.includes(origin.slice(scheme.length)))) throw new Problem(403, 'Other websites cannot use this')
          const peer = server.requestIP(request)?.address ?? ''
          // Some systems let their local network reach the Tailscale address. That way nothing is encrypted.
          if (isTailscale(address) && !isTailscale(peer) && peer !== '127.0.0.1') throw new Problem(403, 'Only through Tailscale')
          r = await this.answer(request, here, peer)
        } catch (e) {
          if (!(e instanceof Problem)) console.error('Problem:', e)
          r = Response.json({ error: e instanceof Problem ? e.message : 'Something went wrong in lazysec; see its window' }, { status: e instanceof Problem ? e.status : 500 })
        }
        for (const [k, v] of Object.entries(SAFE)) r.headers.set(k, v)
        if (!r.headers.has('cache-control')) r.headers.set('cache-control', 'no-store')
        return r
      },
    }
  }
  /** The address for other devices, with HTTPS if there is a certificate. Again when the address or the certificate changes. */
  private place() {
    const { bind = 'tailscale', name, cert, key, port } = this.o, address = bind === 'tailscale' || bind === '127.0.0.1' ? tailscaleAddress() : bind
    if (name && (!cert || !key)) throw new Error('A name needs --cert and --key')
    if (!address) { if (!this.remote && !this.told) { this.told = true; console.error('Tailscale is off, so other devices cannot open lazysec yet') } return }
    const stamp = cert && key ? `${statSync(cert).mtimeMs} ${statSync(key).mtimeMs}` : ''
    if (this.remote?.address === address && this.remote.stamp === stamp) return
    const tls = cert && key ? { cert: readFileSync(cert), key: readFileSync(key) } : undefined
    if (this.servers.length > 1) void this.servers.pop()!.stop(true)
    this.servers.push(Bun.serve({ ...this.common(false, address), hostname: address, port, ...(tls ? { tls } : {}) }))
    this.remote = { address, stamp }
  }

  /** One password at a time: each costs 64 MB. */
  private inTurn<T>(work: () => Promise<T>): Promise<T> {
    if (this.waiting >= 5) throw new Problem(429, 'Too many at once. Try again')
    this.waiting++
    const next = this.queue.then(work).finally(() => { this.waiting-- })
    this.queue = next.catch(() => {})
    return next
  }
  private session() { const token = randomBytes(32).toString('base64url'); this.sessions.set(token, { used: Date.now(), streams: new Set() }); return { token } }
  private end(token: string) { const s = this.sessions.get(token); this.sessions.delete(token); for (const close of s?.streams ?? []) close() }

  private endAll() { for (const t of [...this.sessions.keys()]) this.end(t); this.workers.close() }

  private async answer(request: Request, here: boolean, peer: string): Promise<Response> {
    const url = new URL(request.url), path = url.pathname, method = request.method
    if (!path.startsWith('/api/')) return this.page(path, method)
    const body = async (schema: Schema) => {
      let v: unknown
      try { v = await request.json() } catch { throw new Problem(400, 'The body must be JSON') }
      const wrong = problem(schema, v)
      if (wrong) throw new Problem(400, wrong)
      return v as Record<string, any>
    }
    const given = TOKEN.exec(request.headers.get('authorization') ?? '')?.[1], session = given ? this.sessions.get(given) : undefined, fresh = session && (session.streams.size > 0 || session.used > Date.now() - SESSION)
    if (path === '/api/state' && method === 'GET') return Response.json({ new: !this.vault.exists, here, session: !!fresh, locked: !this.vault.open, page: this.build, shortest: SHORTEST })
    if (path === '/api/setup' && method === 'POST') {
      if (!here) throw new Problem(403, 'Choose the first password on the computer that runs lazysec')
      const { password } = await body(PASSWORD)
      if (password.length < SHORTEST) throw new Problem(400, `The password needs at least ${SHORTEST} characters`)
      if (this.vault.exists) throw new Problem(409, 'There is a password already')
      await this.inTurn(() => this.vault.create(password))
      return Response.json(this.session())
    }
    if (path === '/api/login' && method === 'POST') {
      const { password } = await body(PASSWORD), w = this.wrong.get(peer) ?? { count: 0, since: Date.now() }
      if (!this.vault.exists) throw new Problem(409, 'There is no password yet')
      if (w.count >= 5) throw new Problem(429, 'Too many wrong passwords. Try again in a minute')
      w.count++; this.wrong.set(peer, w) // counted before the check, so many at once do not get more tries
      const was = this.vault.open
      if (!await this.inTurn(() => this.vault.unlock(password))) throw new Problem(401, 'This password is not right')
      this.wrong.delete(peer)
      if (!was && !this.workers.states().length) for (const s of this.vault.servers) this.workers.add(s)
      return Response.json(this.session())
    }
    if (path === '/api/reset' && method === 'POST') {
      // Without a password, so only here: whoever uses this computer could remove the file as well.
      if (!here) throw new Problem(403, 'This is only possible on the computer that runs lazysec')
      await body({ type: 'object', required: ['confirm'], properties: { confirm: { type: 'string', enum: ['remove all servers'] } } })
      await this.inTurn(async () => { this.endAll(); this.vault.reset() })
      return Response.json({ ok: true })
    }
    if (!fresh || !this.vault.open) throw new Problem(401, 'Log in first')
    session.used = Date.now()

    const id = /^\/api\/servers\/([0-9a-f]{12})(?:\/([a-z]+))?$/.exec(path)
    switch (`${method} ${id ? `/api/servers/ID${id[2] ? '/' + id[2] : ''}` : path}`) {
      case 'POST /api/logout': this.end(given!); return Response.json({ ok: true })
      case 'POST /api/lock': this.endAll(); this.vault.lock(); return Response.json({ ok: true })
      case 'GET /api/live': return this.live(given!)
      case 'POST /api/servers': {
        const b = await body({ type: 'object', properties: { text: { type: 'string', maxLength: 600 }, name: { type: 'string' }, address: { type: 'string' }, port: { type: 'integer' }, key: { type: 'string' } } })
        const invite = b.text === undefined ? { name: b.name, address: b.address, port: b.port, key: b.key } as Invite : readInvite(b.text)
        if (typeof invite === 'string') throw new Problem(400, invite)
        const wrong = inviteProblem(invite)
        if (wrong) throw new Problem(400, wrong)
        const h = await hello(invite)
        let server
        try { server = this.vault.add(invite) } catch (e) { throw new Problem(409, (e as Error).message) }
        this.workers.add(server)
        return Response.json({ id: server.id, right: h.right })
      }
      case 'DELETE /api/servers/ID': if (!this.vault.remove(id![1]!)) throw new Problem(404, 'There is no such server'); this.workers.remove(id![1]!); return Response.json({ ok: true })
      case 'GET /api/decisions': case 'GET /api/blocks': case 'GET /api/suspects': case 'GET /api/ranges': {
        const what = path.slice(5), out = await Promise.all(this.workers.states().map(async s => {
          if (s.state === 'online' && !s.can.includes(what)) return { server: s.id, text: '', list: [] } // an older worker
          try { const list = await ask(this.workers.get(s.id).server, `/v1/${what}`); return { server: s.id, text: '', list: (Array.isArray(list) ? list : []).slice(0, 500).map(CLEAN[what]!) } } catch (e) { return { server: s.id, text: (e as Error).message, list: [] } }
        }))
        return Response.json(out)
      }
      case 'POST /api/lookup': {
        const b = await body({ type: 'object', required: ['ip'], properties: { ip: IP } }), ip = b.ip.split('/')[0]
        return Response.json(await Promise.all(this.workers.states().filter(s => s.state === 'online' && s.can.includes('lookup')).map(async s => {
          try { return { server: s.id, text: '', found: cleanLookup(await ask(this.workers.get(s.id).server, `/v1/lookup/${encodeURIComponent(ip)}`)) } } catch (e) { return { server: s.id, text: (e as Error).message, found: null } }
        })))
      }
      case 'POST /api/history': {
        const { server, ...q } = await body(SEARCH), query = new URLSearchParams(Object.fromEntries(Object.entries(q).filter(([k]) => k in SEARCH.properties).map(([k, v]) => [k, String(v)]))).toString()
        return Response.json(await Promise.all(this.workers.states().filter(s => s.state === 'online' && (!server || s.id === server)).map(async s => {
          if (!s.can.includes('history')) return { server: s.id, text: 'This needs worker 0.8 or newer', found: null }
          // A search that the page no longer waits for also ends on the server.
          try { return { server: s.id, text: '', found: cleanHistory(await ask(this.workers.get(s.id).server, `/v1/history?${query}`, { wait: 40000, signal: request.signal })) } } catch (e) { return { server: s.id, text: (e as Error).message, found: null } }
        })))
      }
      case 'POST /api/standing': {
        const b = await body({ type: 'object', required: ['ips'], properties: { ips: { type: 'array', items: IP } } }), ips = [...new Set<string>(b.ips)].slice(0, 500)
        return Response.json(Object.fromEntries(await Promise.all(this.workers.states().filter(s => s.state === 'online').map(async s => {
          const { blocked, allowed } = await this.standing(s.id), one = (ip: string) => { const n = network(ip); return !n ? '' : blocked.some(b => overlap(b, n)) ? 'blocked' : inside(ip.split('/')[0]!, allowed) ? 'allowed' : '' }
          return [s.id, Object.fromEntries(ips.map(ip => [ip, one(ip)]).filter(x => x[1]))] as const
        }))))
      }
      case 'POST /api/block': {
        const b = await body({ type: 'object', required: ['ip', 'servers', 'hours'], properties: { ip: IP, servers: IDS, hours: { type: 'integer', minimum: 1, maximum: 8760 }, forever: { type: 'boolean' }, reason: { type: 'string', maxLength: 200 } } })
        return Response.json(await this.workers.each(this.some(b.servers), s => {
          // An older worker would ignore "forever" and block for some hours only.
          if (b.forever && !this.workers.get(s.id).state.can.includes('history')) throw new Problem(409, 'Forever needs worker 0.8 or newer')
          return ask(s, '/v1/blocks', { method: 'POST', body: { ip: b.ip.split('/')[0], hours: b.hours, reason: b.reason ?? '', ...(b.forever ? { forever: true } : {}) } })
        }))
      }
      // One key for several servers. It goes straight to them: this program does not keep it.
      case 'POST /api/abuse': {
        const b = await body({ ...ABUSE, required: ['servers', 'key', 'daily'], properties: { ...ABUSE.properties, servers: IDS } })
        return Response.json(await this.workers.each(this.some(b.servers), s => ask(s, '/v1/abuse', { method: 'PATCH', body: { key: b.key, daily: b.daily } })))
      }
      case 'POST /api/unblock': {
        const b = await body({ type: 'object', required: ['ip', 'servers'], properties: { ip: IP, servers: IDS } })
        return Response.json(await this.workers.each(this.some(b.servers), s => ask(s, `/v1/blocks/${encodeURIComponent(b.ip)}`, { method: 'DELETE' })))
      }
    }
    // One server. The worker checks the right of the key again, and every value.
    if (id?.[2]) {
      const link = this.workers.get(id[1]!), what = id[2], clean = CLEAN[what], go = async (path: string, method: string, v?: unknown, wait?: number) => { await ask(link.server, path, { method, body: v, wait }); void link.refresh().catch(() => {}); return Response.json({ ok: true }) }
      const same = (c: (v: unknown) => unknown) => async (path: string, method: string, v?: unknown, wait?: number) => Response.json(c(await ask(link.server, path, { method, body: v, wait })))
      if (method === 'GET' && what === 'abuse') return same(cleanAbuse)('/v1/abuse', 'GET')
      if (method === 'GET' && what === 'nginx') return same(cleanNginx)('/v1/nginx', 'GET')
      if (method === 'GET' && what === 'ports') return same(cleanPorts)('/v1/ports', 'GET')
      if (method === 'GET' && what === 'refusals') return same(cleanRefusals)('/v1/nginx/refusals', 'GET', undefined, 30000)
      if (method === 'GET' && clean) { const list = await ask(link.server, `/v1/${what}`); return Response.json((Array.isArray(list) ? list : []).slice(0, 1000).map(clean)) }
      if (method === 'POST') switch (what) {
        case 'rule': { const b = await body({ type: 'object', required: ['id', 'action'], properties: { id: NAME_OF, action: { type: 'string', enum: ['block', 'watch', 'off', 'original'] } } }); return go(`/v1/rules/${b.id}`, 'PATCH', { action: b.action }, 15000) }
        case 'module': { const b = await body({ type: 'object', required: ['id', 'on'], properties: { id: NAME_OF, on: { type: 'boolean' } } }); return go(`/v1/modules/${b.id}`, 'PATCH', { on: b.on }, 15000) }
        case 'limit': { const b = await body({ type: 'object', required: ['id', 'count', 'within'], properties: { id: NAME_OF, count: { type: 'integer', minimum: 1, maximum: 10000 }, within: { type: 'integer', minimum: 10, maximum: 86400 }, hours: HOURS, suspect: COUNT } }), { id, ...rest } = b; return go(`/v1/limits/${id}`, 'PATCH', rest) }
        case 'preview': { const b = await body({ type: 'object', properties: { limits: { type: 'array', items: { type: 'object', required: ['id', 'count', 'within'], properties: { id: NAME_OF, count: COUNT, within: { type: 'integer', minimum: 10, maximum: 86400 }, hours: HOURS, suspect: COUNT } } } } }); return same(cleanPreview)('/v1/preview', 'POST', b, 120000) }
        case 'score': { const b = await body({ type: 'object', required: ['ip'], properties: { ip: IP } }); return same(cleanScore)(`/v1/lookup/${encodeURIComponent(b.ip)}/score`, 'POST') }
        case 'checked': { const b = await body({ type: 'object', required: ['ip'], properties: { ip: IP } }); return go(`/v1/suspects/${encodeURIComponent(b.ip)}/checked`, 'POST') }
        case 'retract': { const b = await body({ type: 'object', required: ['ip'], properties: { ip: IP } }); return go(`/v1/reports/${encodeURIComponent(b.ip)}`, 'DELETE') }
        case 'endrange': { const b = await body({ type: 'object', required: ['id'], properties: { id: { type: 'integer' } } }); return go(`/v1/ranges/${b.id}`, 'DELETE') }
        case 'allowname': { const b = await body({ type: 'object', required: ['host', 'name'], properties: { host: { type: 'string', pattern: HOST_NAME }, name: { type: 'string', maxLength: 80 } } }); return go('/v1/names', 'POST', b) }
        case 'disallowname': { const b = await body({ type: 'object', required: ['id'], properties: { id: { type: 'integer' } } }); return go(`/v1/names/${b.id}`, 'DELETE') }
        case 'abuse': { const b = await body(ABUSE); return go('/v1/abuse', 'PATCH', b) }
        case 'allow': { const b = await body({ type: 'object', required: ['ip', 'name'], properties: { ip: { type: 'string', pattern: '^[0-9a-fA-F.:]{2,45}(/[0-9]{1,3})?$' }, name: { type: 'string', maxLength: 80 } } }); return go('/v1/allowed', 'POST', { ip: b.ip, name: b.name }) }
        case 'disallow': { const b = await body({ type: 'object', required: ['id'], properties: { id: { type: 'integer' } } }); return go(`/v1/allowed/${b.id}`, 'DELETE') }
        case 'except': { const b = await body({ type: 'object', required: ['rule', 'site'], properties: { rule: NAME_OF, site: { type: 'string', pattern: '^[A-Za-z0-9._:-]{1,253}$' } } }); return go('/v1/exceptions', 'POST', { rule: b.rule, site: b.site }, 15000) }
        case 'endexception': { const b = await body({ type: 'object', required: ['id'], properties: { id: { type: 'integer' } } }); return go(`/v1/exceptions/${b.id}`, 'DELETE', undefined, 15000) }
        // The worker answers when Nginx really does it, which can take some seconds.
        case 'nginx': { const b = await body({ type: 'object', required: ['fresh'], properties: { fresh: { type: 'boolean' } } }); return go('/v1/nginx', 'PATCH', b, 15000) }
        case 'site': { const b = await body({ type: 'object', required: ['name', 'private'], properties: { name: { type: 'string', pattern: '^[!-~]{0,253}$', maxLength: 253 }, private: { type: 'boolean' }, force: { type: 'boolean' } } }); return go('/v1/nginx/sites', 'PATCH', b, 15000) }
        case 'mayopen': { const b = await body({ type: 'object', required: ['id', 'private'], properties: { id: { type: 'integer' }, private: { type: 'boolean' }, host: { type: 'boolean' } } }); return go(`/v1/${b.host ? 'names' : 'allowed'}/${b.id}`, 'PATCH', { private: b.private }, 15000) }
        case 'port': { const b = await body({ type: 'object', required: ['port', 'private'], properties: { port: { type: 'integer', minimum: 1, maximum: 65535 }, private: { type: 'boolean' } } }); return go('/v1/ports', 'PATCH', b) }
        case 'confirmports': return go('/v1/ports/confirm', 'POST')
        case 'update': return go('/v1/update', 'POST')
      }
    }
    throw new Problem(404, 'There is nothing here')
  }
  /** Who is blocked or allowed there, asked again after a few seconds. */
  private known = new Map<string, { at: number; lists: Promise<{ blocked: Net[]; allowed: Net[] }> }>()
  private standing(id: string) {
    const old = this.known.get(id)
    if (old && old.at > Date.now() - 1500) return old.lists
    const server = this.workers.get(id).server, get = async (what: string, most: number): Promise<any[]> => { try { const l = await ask(server, `/v1/${what}`); return Array.isArray(l) ? l.slice(0, most) : [] } catch { return [] } }
    const lists = Promise.all([get('blocks', 50000), get('allowed', 2000), get('names', 500)]).then(([b, a, n]) => {
      const nets = (l: unknown[]) => l.map(x => typeof x === 'string' ? network(x) : undefined).filter(x => !!x)
      return { blocked: nets(b.map(x => x?.ip)), allowed: nets([...a.map(x => x?.ip), ...n.flatMap(x => Array.isArray(x?.ips) ? x.ips.slice(0, 10) : [])]) }
    })
    this.known.set(id, { at: Date.now(), lists })
    return lists
  }
  private some(ids: string[]) { const list = [...new Set(ids)]; if (!list.length) throw new Problem(400, 'Choose at least one server'); for (const i of list) this.workers.get(i); return list }

  /** First everything there is, then what changes. */
  private live(token: string): Response {
    const session = this.sessions.get(token)!, text = new TextEncoder()
    if (session.streams.size >= 10) throw new Problem(429, 'Too many open windows')
    let close = () => {}
    return new Response(new ReadableStream<Uint8Array>({
      start: c => {
        const send = (v: unknown) => { try { if ((c.desiredSize ?? 0) <= 0) close(); else c.enqueue(text.encode(JSON.stringify(v) + '\n')) } catch { close() } }
        const stop = this.workers.listen((n: News) => send(n)), beat = setInterval(() => send({ type: 'alive' }), 15000)
        close = () => { stop(); clearInterval(beat); session.streams.delete(close); session.used = Date.now(); try { c.close() } catch {} }
        session.streams.add(close)
        send({ type: 'start', page: this.build, servers: this.workers.states(), events: this.workers.newest() })
      },
      cancel: () => close(),
    }, new ByteLengthQueuingStrategy({ highWaterMark: 4_000_000 })), { headers: { 'content-type': 'application/x-ndjson' } })
  }

  private async page(path: string, method: string): Promise<Response> {
    if (method !== 'GET' && method !== 'HEAD') throw new Problem(405, 'Only to read')
    let name: string
    try { name = normalize(decodeURIComponent(path)) } catch { throw new Problem(400, 'This address is not valid') }
    const type = TYPES[extname(name)], file = Bun.file(join(this.o.web, type && !name.includes('\0') ? name : 'index.html'))
    if (!await file.exists()) throw new Problem(404, type ? 'There is nothing here' : 'The page is not built yet')
    // Files with a fingerprint in their name never change.
    return new Response(file, { headers: { 'content-type': type ?? TYPES['.html']!, 'cache-control': /-[A-Z0-9]{8}\.(js|css)$/.test(name) ? 'private, max-age=31536000, immutable' : 'no-cache' } })
  }
  close() { for (const t of this.timers) clearInterval(t); for (const t of [...this.sessions.keys()]) this.end(t); this.workers.close(); this.vault.lock(); for (const s of this.servers) void s.stop(true) }
}
