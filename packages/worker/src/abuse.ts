/** AbuseIPDB, with the owner's own key: asks about visitors that already attacked, reports clear attacks, and keeps its list of the worst addresses.
 *  Only an address is sent, and in a report a fixed text: never a website, a path or a name. */
import type { Abuse as Facts, Decision, Score } from '@lazysec/api'
import { BUILD } from './build.ts'
import type { Blocker } from './blocker.ts'
import type { Doubt, Engine } from './engine.ts'
import { address, inside, INTERNAL, PROXIES, SEARCH, SHARED, visitor, type Net } from './ip.ts'
import type { Store } from './store.ts'

const HOUR = 3600000, DAY = 24 * HOUR, KEEP = 3 * DAY, WEB_ATTACK = '21', WAITING = 1000
type Settings = { key: string; report: boolean; list: boolean; daily: number; attack: number; other: number; skip: string[] }
const USUAL: Settings = { key: '', report: true, list: true, daily: 200, attack: 25, other: 75, skip: [] }
type State = { day: string; used: number; pause: number; problem: string; fetched: number; next: number }
type Answer = { data?: any; problem: string; wait: number }
const number = (v: unknown) => typeof v === 'number' && Number.isSafeInteger(v) && v >= 0 ? v : 0
const text = (v: unknown) => typeof v === 'string' ? v.replace(/\p{C}/gu, ' ').slice(0, 120) : ''

export class Abuse {
  private timer: ReturnType<typeof setInterval>
  private waiting = new Map<string, Doubt>()
  private asking = 0
  private loading = false
  private problem = '' // the last one that was told
  private closed = false
  constructor(private engine: Engine, private store: Store, private blocker: Blocker, private own: () => Net[], private crawler: (ip: string) => Promise<string | undefined>, private url = BUILD.abuse) {
    engine.doubtful = d => this.doubt(d)
    blocker.confirmed = d => void this.report(d)
    blocker.worst = () => this.worst()
    this.timer = setInterval(() => void this.tick(), 10000)
  }
  close() { this.closed = true; clearInterval(this.timer); this.engine.doubtful = undefined; this.blocker.confirmed = undefined; this.blocker.worst = undefined }

  settings(): Settings { const own = Object.fromEntries(this.store.settings<object>('abuse')) as Partial<Settings>; return { ...USUAL, ...own } }
  private state(now = Date.now()): State {
    const s: State = { day: '', used: 0, pause: 0, problem: '', fetched: 0, next: 0, ...this.store.settings<object>('abuse').get('state') }, today = new Date(now).toISOString().slice(0, 10)
    return s.day === today ? s : { ...s, day: today, used: 0 } // their limits start again at midnight UTC
  }
  private save(change: Partial<State>) { this.store.set('abuse', 'state', { ...this.state(), ...change }) }
  private spend() { this.save({ used: this.state().used + 1 }) }
  private ready() { const s = this.state(), o = this.settings(); return !!o.key && Date.now() > s.pause && s.used < o.daily }

  /** One request. The key goes to this address only, so a redirect is never followed. */
  private async call(method: string, name: string, fields: Record<string, string>, key = this.settings().key, most = 1_000_000): Promise<Answer> {
    const values = new URLSearchParams(fields).toString(), post = method === 'POST'
    try {
      const r = await fetch(`${this.url}/${name}${post ? '' : `?${values}`}`, { method, redirect: 'manual', signal: AbortSignal.timeout(most > 1_000_000 ? 30000 : 6000), headers: { key, accept: 'application/json', 'user-agent': 'lazysec-worker', ...(post ? { 'content-type': 'application/x-www-form-urlencoded' } : {}) }, ...(post ? { body: values } : {}) })
      if (r.status === 401) return { problem: 'AbuseIPDB does not accept the key', wait: HOUR }
      if (r.status === 429) { const wait = Number(r.headers.get('retry-after')); return { problem: 'the daily number of this AbuseIPDB account is used up', wait: Math.min(Math.max((wait || 0) * 1000, 15 * 60000), DAY) } }
      if (!r.ok) return { problem: `AbuseIPDB answers ${r.status}`, wait: r.status >= 500 ? 5 * 60000 : 0 }
      const parts: Uint8Array[] = []; let size = 0
      for await (const p of r.body ?? []) { size += p.length; if (size > most) throw new Error('too much'); parts.push(p) }
      const data = JSON.parse(Buffer.concat(parts).toString())?.data
      if (data === undefined || data === null) throw new Error('no data')
      return { data, problem: '', wait: 0 }
    } catch { return { problem: 'AbuseIPDB cannot be reached', wait: 5 * 60000 } }
  }
  private trouble(a: Answer) {
    if (a.problem && a.problem !== this.problem) console.error(`${a.problem}. Everything else still works`)
    this.problem = a.problem
    this.save({ problem: a.problem, ...(a.wait ? { pause: Date.now() + a.wait } : {}) })
  }

  /** A visitor that attacked, but not enough to be blocked for it alone. */
  private doubt(d: Doubt) {
    if (!this.settings().key || this.engine.spared(d.event.ip)) return
    const score = this.known(d.event.ip)
    if (score !== undefined) return this.decide(d, score)
    if (this.waiting.size >= WAITING || this.waiting.has(d.who)) { const w = this.waiting.get(d.who); if (w && d.attack) this.waiting.set(d.who, d); return }
    this.waiting.set(d.who, d)
    if (this.asking < 5) void this.ask()
  }
  private known(ip: string) { return this.listed().has(ip) ? 100 : this.store.score(ip, Date.now() - DAY) }
  private decide(d: Doubt, score: number) {
    const o = this.settings()
    if (score >= (d.attack ? o.attack : o.other)) this.engine.confirm(d, `AbuseIPDB says ${score}%`)
  }
  private busy = new Set<string>()
  private async ask() {
    this.asking++
    try {
      for (;;) {
        const all = [...this.waiting.values()].filter(d => !this.busy.has(d.who)), d = all.find(d => d.attack) ?? all[0] // attackers first
        if (!d || this.closed) return
        if (!this.ready()) { this.waiting.clear(); return }
        this.busy.add(d.who)
        try {
          if (await this.crawler(d.event.ip).catch(() => undefined) || this.closed) continue
          if (!this.ready()) return this.waiting.clear() // others asked meanwhile
          this.spend()
          const a = await this.call('GET', 'check', { ipAddress: d.event.ip, maxAgeInDays: '90' }), score = a.data?.abuseConfidenceScore
          if (this.closed) return
          if (a.problem || this.state().problem) this.trouble(a)
          if (typeof score !== 'number' || !(score >= 0 && score <= 100)) continue
          this.store.setScore(d.event.ip, Math.round(score), Date.now())
          this.decide(this.waiting.get(d.who) ?? d, score)
        } finally { this.waiting.delete(d.who); this.busy.delete(d.who) }
      }
    } catch (e) { console.error('AbuseIPDB:', (e as Error).message) } finally { this.asking-- }
  }

  /** What a report says, from fixed words of the modules. Empty: not clear enough to tell the world. */
  describe(ip: string, now: number) {
    const ids = new Set(this.store.events({ ip, since: now - DAY, limit: 2000 }).flatMap(e => e.rules)), found = [...new Set([...ids].map(id => this.engine.rules.get(id)).filter(r => r && r.report && r.attack === 'clear' && this.engine.action(r) === 'block').map(r => r!.report))].sort()
    return found.length ? `Automated probing of a web server for ${found.slice(0, 6).join(', ')}.` : ''
  }
  private async report(d: Decision & { address: string }) {
    const now = Date.now(), o = this.settings()
    if (!o.report || d.state !== 'blocked' || !this.ready() || inside(d.address, SHARED) || this.store.reportedAt(d.address) > now - DAY) return
    const comment = this.describe(d.address, now)
    if (!comment) return
    this.spend()
    const a = await this.call('POST', 'report', { ip: d.address, categories: WEB_ATTACK, comment })
    if (this.closed) return
    if (a.problem || this.state().problem) this.trouble(a)
    if (a.data) this.store.setReported(d.address, now, comment)
  }

  /** Every few seconds; cheap when there is nothing to do. */
  async tick(now = Date.now()) {
    const o = this.settings(), s = this.state(now)
    if (this.loading || !o.key || !o.list || !this.blocker.on || now < s.next) return
    this.loading = true
    try {
      const a = await this.call('GET', 'blacklist', { limit: '10000' }, o.key, 10_000_000)
      if (this.closed) return
      const ips = new Set((Array.isArray(a.data) ? a.data : []).slice(0, 20000).map((x: any) => typeof x?.ipAddress === 'string' ? address(x.ipAddress) : undefined).filter((ip): ip is string => !!ip && !inside(ip, INTERNAL)))
      if (!ips.size) { const problem = a.problem || 'the list was empty'; console.error(`The AbuseIPDB list was not renewed: ${problem}`); return this.save({ problem, next: now + Math.max(3 * HOUR, a.wait) }) }
      // Listed addresses that visited lately and are a search engine stay reachable.
      const seen = [...new Set(this.store.events({ since: now - DAY, limit: 100000 }).map(e => e.ip))].filter(ip => ips.has(ip)).slice(0, 500), engines: string[] = []
      await Promise.all(Array.from({ length: 10 }, async () => { for (let ip; (ip = seen.pop());) if (await this.crawler(ip).catch(() => undefined)) engines.push(ip) }))
      if (this.closed) return
      for (const ip of engines) ips.delete(ip)
      this.store.setListed([...ips]); this.all = undefined
      this.save({ fetched: now, next: now + DAY, problem: '' })
      console.log(`AbuseIPDB list renewed: ${ips.size} addresses`)
      await this.blocker.sync()
    } catch (e) { console.error('AbuseIPDB list:', (e as Error).message); this.save({ next: now + 3 * HOUR }) } finally { this.loading = false }
  }
  private all: { at: number; ips: Set<string> } | undefined
  private chosen = { stamp: '', ips: [] as string[] }
  /** What belongs in the firewall now: the list without everything that must stay reachable. Addresses change owners, so an old list is dropped. */
  worst(now = Date.now()) {
    const o = this.settings(), s = this.state(now)
    if (!o.key || !o.list || !this.blocker.on || s.fetched < now - KEEP) return this.chosen = { stamp: '', ips: [] }
    const spared = [...this.engine.allowed, ...this.own()], stamp = `${s.fetched} ${this.store.trustedSince(now - 7 * DAY).length} ${o.skip.join()} ${spared.map(n => `${n.from}-${n.to}`).join()}`
    if (stamp === this.chosen.stamp) return this.chosen
    if (this.all?.at !== s.fetched) this.all = { at: s.fetched, ips: new Set(this.store.listed()) }
    const not = [...spared, ...INTERNAL, ...PROXIES, ...SHARED, ...SEARCH], skip = new Set(o.skip), trusted = new Set(this.store.trustedSince(now - 7 * DAY))
    return this.chosen = { stamp, ips: [...this.all.ips].filter(ip => !skip.has(ip) && !trusted.has(visitor(ip)) && !inside(ip, not)) }
  }
  private have = { stamp: '', ips: new Set<string>() }
  private listed() { const w = this.worst(); if (this.have.stamp !== w.stamp) this.have = { stamp: w.stamp, ips: new Set(w.ips) }; return this.have.ips }
  has(ip: string) { return this.listed().has(ip) }
  /** Never block this address through the list again. */
  async skip(ip: string) { this.store.set('abuse', 'skip', [...new Set([...this.settings().skip, ip])].slice(-1000)); await this.blocker.sync() }

  async change(c: Partial<Omit<Settings, 'skip'>>): Promise<string> {
    if (c.key) {
      const a = await this.call('GET', 'check', { ipAddress: '127.0.0.1', maxAgeInDays: '1' }, c.key)
      if (a.problem) return `${a.problem[0]!.toUpperCase()}${a.problem.slice(1)}. Nothing was changed`
      this.store.together(() => { this.spend(); this.save({ next: 0, pause: 0, problem: '' }) })
    }
    for (const k of ['key', 'report', 'list', 'daily', 'attack', 'other'] as const) if (c[k] !== undefined) this.store.set('abuse', k, c[k] === USUAL[k] ? undefined : c[k])
    if (c.daily !== undefined) this.save({ pause: 0 })
    void this.tick().then(() => this.blocker.sync())
    return ''
  }
  facts(): Facts {
    const { key, skip, ...o } = this.settings(), s = this.state()
    return { key: !!key, ...o, used: s.used, problem: key ? s.problem : '', listed: this.worst().ips.length, fetched: s.fetched, stopped: this.blocker.firewall.stopped, skipped: skip, reported: this.store.reported() }
  }
  score(ip: string) { return this.store.score(ip, Date.now() - DAY) ?? null }

  /** Asked by hand. */
  async look(ip: string): Promise<Score | string> {
    if (!this.settings().key) return 'There is no AbuseIPDB key on this server yet'
    if (inside(ip, INTERNAL)) return 'This is an internal address'
    if (inside(ip, this.engine.allowed) || inside(ip, this.own())) return 'This address is on your allowed list, so others are not asked about it'
    this.spend()
    const a = await this.call('GET', 'check', { ipAddress: ip, maxAgeInDays: '90' }), d = a.data
    if (a.problem || typeof d?.abuseConfidenceScore !== 'number') { this.trouble(a); return a.problem ? `${a.problem[0]!.toUpperCase()}${a.problem.slice(1)}` : 'AbuseIPDB sent something else than a score' }
    this.save({ pause: 0, problem: '' }); this.store.setScore(ip, number(d.abuseConfidenceScore), Date.now())
    return { score: number(d.abuseConfidenceScore), reports: number(d.totalReports), people: number(d.numDistinctUsers), last: text(d.lastReportedAt), use: text(d.usageType), provider: text(d.isp), domain: text(d.domain), country: text(d.countryCode), tor: d.isTor === true }
  }
  async retract(ip: string): Promise<string> {
    if (!this.settings().key) return 'There is no AbuseIPDB key on this server'
    this.spend()
    const a = await this.call('DELETE', 'clear-address', { ipAddress: ip })
    if (a.problem) return `${a.problem[0]!.toUpperCase()}${a.problem.slice(1)}`
    this.store.retracted(ip)
    return ''
  }
}
