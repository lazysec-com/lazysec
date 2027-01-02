/** Decides what an event means: which rules match, and when there were too many. */
import type { Action, Amount, Decision, Event, Limit, Range, Rule } from '@lazysec/api'
import { INTERNAL, LOOPBACK, PROXIES, SHARED, TAILSCALE, inside, network, overlap, range, visitor, type Net } from './ip.ts'
import type { LimitKind, Module, RuleKind } from './modules.ts'
import { clean, matches, readLine, type Found } from './read.ts'
import type { Store } from './store.ts'
import { mask, People } from './suspects.ts'

export type Line = { text: string; at?: number }
const HOUR = 3600000, DAY = 24 * HOUR, TRUST = 7 * DAY
export const siteName = (host: string) => host.toLowerCase().replace(/:\d+$/, '').replace(/\.$/, '')
const LOCAL = INTERNAL.filter(n => !TAILSCALE.some(t => overlap(n, t)))
export const MOST_COUNTERS = 50_000
/** How `why` begins when DNS proved that it is one. */
export const SEARCH_ENGINE = 'a search engine: '
/** Built in: attacks that block an address of a network that attacked together, and for how long that network is watched. */
const NEIGHBOURS: LimitKind = { id: 'neighbours', module: 'lazysec', count: 1, within: DAY / 1000, hours: 24, suspect: 0, distinct: null, explain: 'attacks from an address whose neighbours (the same /24) attacked with it' }
/** So many missing pages and the like make it worth asking others about a visitor. */
const FEW = 5
/** A visitor that did something, but not enough to be blocked for it alone. */
export type Doubt = { rule: RuleKind; event: Event; who: string; attack: boolean; reason: string }
/** ips: who it was, if several visitors are counted together. */
type Counter = { times: number[]; values: string[]; ips?: string[] }

export class Engine {
  rules = new Map<string, RuleKind>()
  limits = new Map<string, LimitKind>()
  actions = new Map<string, Action>()
  changedLimits = new Map<string, Partial<Amount>>()
  ranges = new Map<string, Range>()
  allowed: Net[] = []
  /** Rule and website, for rules that are turned off there. */
  private excepted = new Set<string>()
  counters = new Map<string, Counter>()
  stats = { lines: 0, unknown: 0, recorded: 0 }
  /** For each log file of Nginx: does it say which website was asked for? */
  private named = new Map<string, boolean>()
  /** How many of the last requests to a website came through a proxy, as far as the log names the website. */
  private ways = new Map<string, { all: number; through: number }>()
  private way(site: string, ip: string) {
    let w = this.ways.get(site)
    if (!w) { if (this.ways.size >= 2000) return; this.ways.set(site, w = { all: 0, through: 0 }) }
    if (w.all >= 200) { w.all /= 2; w.through /= 2 }
    w.all++; if (inside(ip, PROXIES) || inside(ip, LOCAL)) w.through++
  }
  /** True if most visitors of a website seem to come through a proxy: then its address is all that Nginx sees. */
  behindProxy(names: string[]) { const all = names.map(n => this.ways.get(n)).filter(w => !!w), n = all.reduce((a, w) => a + w.all, 0); return n >= 10 && all.reduce((a, w) => a + w.through, 0) > n / 2 }
  get nginxLog() { const all = [...this.named.values()]; return !all.length ? '' : all.includes(true) ? 'on' : 'off' }

  /** Called after a visitor was blocked, or would have been. */
  decided: ((d: Decision & { address: string }) => void) | undefined
  private fresh: (Decision & { address: string })[] = []
  /** Called for visitors that others may know more about. */
  doubtful: ((d: Doubt) => void) | undefined
  private doubts: Doubt[] = []
  readonly people: People

  constructor(public modules: Module[], readonly store: Store, private own: () => Net[] = () => [], readonly mode: 'watch' | 'block' = 'watch') {
    this.people = new People(store)
    this.use(modules)
  }
  /** Which modules are switched on. */
  use(modules: Module[]) {
    this.modules = modules
    this.rules = new Map(modules.flatMap(m => m.rules).map(r => [r.id, r]))
    this.limits = new Map([...modules.flatMap(m => m.limits), NEIGHBOURS].map(l => [l.id, l]))
    this.reload()
  }
  reload() {
    this.actions = this.store.settings<Action>('rule')
    this.changedLimits = this.store.settings<Partial<Amount>>('limit')
    this.allowed = [...this.store.allowed().map(a => a.ip), ...this.store.names().flatMap(n => n.ips.map(visitor))].map(ip => network(ip)).filter(n => !!n)
    this.excepted = new Set(this.store.exceptions().map(x => `${x.rule} ${x.site}`))
    this.ranges = new Map(this.store.ranges(Date.now()).map(r => [r.net, r]))
  }
  action(rule: RuleKind) { return this.actions.get(rule.id) ?? rule.action }
  limit(l: LimitKind): Amount { const { count, within, hours, suspect } = { ...l, ...this.changedLimits.get(l.id) }; return { count, within, hours, suspect } }

  /** Why this address is never blocked automatically, or ''. */
  spared(ip: string, now = Date.now()): string { return this.protected(ip, now)?.why ?? '' }
  /** always: not even by hand, because it could cut off the server or its owner. */
  protected(ip: string, now: number): { why: string; always: boolean } | undefined {
    // A block covers all of `who`: for IPv6 a whole /64, in which this server or an allowed address can be too.
    const who = network(visitor(ip))!, touches = (nets: Net[]) => nets.some(n => overlap(n, who))
    if (inside(ip, LOOPBACK)) return { why: 'this server itself, or an application behind a local proxy', always: true }
    if (touches(this.own())) return { why: 'an address of this server', always: true }
    if (inside(ip, TAILSCALE)) return { why: 'an address in your Tailscale network', always: true }
    if (inside(ip, INTERNAL)) return { why: 'an internal address, perhaps a local proxy', always: true }
    if (touches(this.allowed)) return { why: 'on the allowed list', always: true }
    if (this.store.trusted(visitor(ip), now - TRUST)) return { why: 'logged in over SSH in the last 7 days', always: false }
    if (inside(ip, PROXIES)) return { why: "one of Cloudflare's servers, shared by many visitors", always: false }
    return
  }

  /** Nginx chooses the website by the same name that it writes down, so nobody gets around a rule by sending another one. */
  private here(rule: RuleKind, host: string | undefined) { return !this.excepted.size || !host || !this.excepted.has(`${rule.id} ${siteName(host)}`) }
  /** Rules that fit. Those that only look for something new fit every time here. */
  hits(module: Module, found: Found, at: number): RuleKind[] {
    return module.rules.filter(r => r.events.has(found.kind.name) && this.action(r) !== 'off' && this.here(r, found.fields.host) && matches(r.where, r.unless, found.fields) && !(r.unlessBrowser && this.people.browses(found.ip, at)))
  }

  /** Handles lines of one source and saves how far it got in the same step, so nothing is counted twice or skipped. */
  take(module: Module, lines: Line[], now: number, source?: string, position?: string): Event[] {
    const out: Event[] = []
    this.fresh = []; this.doubts = []
    // Where there is no host name in the log, its own log file stands for a website.
    const place = source?.replace(/^\S+ (.*\/)?/, '') ?? ''
    this.store.together(() => {
      for (const line of lines) {
        this.stats.lines++
        const found = readLine(module, line.text)
        if (!found) { this.stats.unknown++; continue }
        if (found.kind.web && module.name === 'nginx' && source?.startsWith('nginx /')) this.named.set(source, !!found.fields.host)
        if (found.kind.web && found.fields.host) this.way(siteName(found.fields.host).slice(0, 253), found.ip)
        // A log cannot be from the future; a wrong time must not hide an event.
        const at = Math.min(found.at ?? line.at ?? now, now)
        const hit = this.hits(module, found, at)
          .filter(r => !r.firstTime.length || this.store.isNew(r.id, JSON.stringify(r.firstTime.map(f => f === 'ip' ? found.ip : found.fields[f] ?? '')).slice(0, 1000), at))
        if (found.kind.trusts) this.store.trust(visitor(found.ip), at)
        if (found.kind.web) this.people.note(found, hit.filter(r => r.attack !== 'none'), at, clean(found.fields.host || place, 100), () => !!this.spared(found.ip, now))
        const e: Event = {
          at, module: module.name, event: found.kind.name, ip: found.ip, rules: hit.map(r => r.id), text: found.text,
          fields: Object.fromEntries(found.kind.keep.map(k => [k, clean(found.fields[k] ?? '')])),
        }
        if (hit.length) {
          e.id = this.store.addEvent(e)
          this.stats.recorded++
          this.judge(hit, e, now, true)
        }
        out.push(e)
      }
      if (source !== undefined && position !== undefined) this.store.setPosition(source, position)
    })
    this.tell()
    return out
  }
  private tell() { for (const d of this.fresh.splice(0)) this.decided?.(d); if (this.doubtful) for (const d of this.doubts.splice(0)) this.doubtful(d) }

  /** Older lines, read once at the start: only to know who logged in before. */
  learn(module: Module, lines: Line[], now: number) {
    this.store.together(() => {
      for (const line of lines) {
        const found = readLine(module, line.text)
        if (found?.kind.trusts) this.store.trust(visitor(found.ip), Math.min(found.at ?? line.at ?? now, now))
      }
    })
  }

  /** After an unblock, only new attacks count. */
  forget(who: string) { for (const k of this.counters.keys()) if (k.endsWith(` ${who}`)) this.counters.delete(k) }

  /** After a restart, recent events count again, but not those from before a block or an unblock. */
  remember(now: number) {
    const longest = Math.max(60, ...[...this.limits.values()].map(l => this.limit(l).within)) * 1000, starts = this.store.starts(now - 30 * DAY)
    let after = 0
    for (;;) {
      const events = this.store.events({ after, since: now - longest, limit: 5000 })
      for (const e of events) if (e.at > (starts.get(visitor(e.ip)) ?? 0)) this.judge(e.rules.map(id => this.rules.get(id)).filter(r => !!r), e, now, false)
      if (events.length < 5000) return
      after = events.at(-1)!.id
    }
  }

  /** Counts one event for all its rules, until one of them reaches a limit. */
  judge(rules: RuleKind[], e: Event, now: number, decide: boolean) {
    const doubt: Doubt[] = []
    for (const rule of rules) if (this.here(rule, e.fields.host) && this.count(rule, e, now, decide, doubt)) return
    if (decide && doubt.length && this.doubtful) this.doubts.push(doubt.find(d => d.attack) ?? doubt[0]!)
  }
  /** An event from the history, at the time when it happened. Only for trials: it decides inside the transaction. */
  again(e: Event) { this.judge(e.rules.map(id => this.rules.get(id)).filter(r => !!r), e, e.at, true); this.doubts = []; this.tell() }
  /** What others say about a visitor only confirms what it did here. */
  confirm(d: Doubt, why: string, now = Date.now()) {
    this.fresh = []
    this.store.together(() => this.reached(d.rule, 'block', d.event, d.who, now, `${d.reason}, and ${why}`))
    this.tell()
  }

  /** True if a limit was reached. */
  private count(rule: RuleKind, e: Event, now: number, decide: boolean, doubt: Doubt[]): boolean {
    const action = this.action(rule), who = visitor(e.ip)
    if (action === 'off') return false
    if (!rule.limits.length) {
      if (decide && action === 'block') this.reached(rule, action, e, who, now, rule.explain)
      return action === 'block'
    }
    const attack = action === 'block' && rule.attack !== 'none', suspect = attack && this.people.open(who)
    let few = 0
    for (const id of rule.limits) {
      const kind = this.limits.get(id)!, l = this.limit(kind), count = suspect && l.suspect ? Math.min(l.count, l.suspect) : l.count
      const key = `${id} ${action} ${who}`, c = this.add(key, kind, l.within, e)
      few = Math.max(few, c.times.length)
      if (c.times.length < count) continue
      this.counters.delete(key)
      if (decide) this.reached(rule, action, e, who, now, `${count < l.count ? 'a suspect, ' : ''}${count} ${kind.explain} within ${time(l.within)}, last: ${rule.explain}`, l.hours)
      return true
    }
    if (attack && this.near(rule, e, who, now, decide)) return true
    if (decide && action === 'block' && (attack || few >= FEW)) doubt.push({ rule, event: e, who, attack, reason: attack ? rule.explain : `${few} times: ${rule.explain}` })
    return false
  }
  private add(key: string, kind: LimitKind, within: number, e: Event, most = Infinity): Counter {
    let c = this.counters.get(key)
    if (!c) {
      if (this.counters.size >= MOST_COUNTERS) this.makeRoom()
      this.counters.set(key, c = { times: [], values: [], ...(most < Infinity ? { ips: [] } : {}) })
    }
    const drop = (i: number) => { c.times.splice(i, 1); c.values.splice(i, 1); c.ips?.splice(i, 1) }
    while (c.times.length && c.times[0]! <= e.at - within * 1000) drop(0)
    // Codes and numbers in an address are not different pages.
    const value = kind.distinct ? kind.distinct === 'path' ? mask(e.fields.path ?? '') : e.fields[kind.distinct] ?? '' : ''
    if (kind.distinct && c.values.includes(value)) return c
    if (c.ips && c.ips.filter(ip => ip === e.ip).length >= most) drop(c.ips.indexOf(e.ip)) // one busy visitor must not fill it
    c.times.push(e.at); c.values.push(value); c.ips?.push(e.ip)
    return c
  }

  /** Scanners that change between addresses of one network, each staying below the limits. Only attackers there are blocked: their neighbours can be anybody. */
  private near(rule: RuleKind, e: Event, who: string, now: number, decide: boolean): boolean {
    const net = range(e.ip), watch = this.limit(NEIGHBOURS), watched = this.ranges.get(net)
    if (watched && watched.until > now) {
      if (this.add(`neighbours block ${who}`, NEIGHBOURS, watch.within, e).times.length < watch.count) return false
      if (decide) this.reached(rule, 'block', e, who, now, `${rule.explain}, and ${watched.reason}`, watch.hours)
      return true
    }
    if (this.protected(e.ip, now)) return false
    for (const id of rule.limits) {
      const kind = this.limits.get(id)!, l = this.limit(kind), key = `${id} block ${net}`, c = this.add(key, kind, l.within, e, l.count), ips = [...new Set(c.ips)], visitors = new Set(ips.map(visitor)).size
      if (c.times.length < l.count || visitors < 2) continue
      this.counters.delete(key)
      if (!decide) continue
      const reason = `${visitors} addresses of ${net} together: ${l.count} ${kind.explain} within ${time(l.within)}`, until = now + watch.within * 1000
      this.store.addRange(net, now, until, reason); this.ranges.set(net, { id: 0, net, at: now, until, reason })
      if (watch.count > 1) return false
      for (const ip of ips) this.reached(rule, 'block', { ...e, ip }, visitor(ip), now, `${rule.explain}, and ${reason}`, watch.hours)
      return true
    }
    return false
  }

  private reached(rule: RuleKind, action: Action, e: Event, who: string, now: number, reason: string, hours = 24) {
    const before = this.store.decisionsOf(who, now - 30 * DAY)
    const spared = action === 'block' ? this.spared(e.ip, now) : '', state: Decision['state'] = action !== 'block' ? 'noticed' : spared ? 'spared' : this.mode === 'block' ? 'blocked' : 'would-block'
    if (before.some(d => d.until > now && (d.state === state || (d.state === 'spared' && d.why.startsWith(SEARCH_ENGINE))))) return // still running
    const times = before.filter(d => d.state === state).length
    // A day longer each time, up to a week; a longer first block can be chosen.
    const length = state === 'noticed' || inside(e.ip, SHARED) ? HOUR : Math.max(hours, Math.min(hours + 24 * times, 168)) * HOUR
    const d = { ip: who, at: now, until: now + length, rule: rule.id, reason, state, why: spared }, id = this.store.addDecision(d)
    if (state !== 'blocked' && state !== 'would-block') return
    this.forget(who) // after this, only new attacks count
    this.fresh.push({ ...d, id, address: e.ip })
  }

  /** Too many visitors at once: forget a tenth, first those seen only once, so a flood of new addresses cannot hide the others. */
  private makeRoom() {
    let left = MOST_COUNTERS / 10
    for (const once of [true, false]) for (const [k, c] of this.counters) {
      if (left <= 0) return
      if (!once || c.times.length < 2) { this.counters.delete(k); left-- }
    }
  }

  /** Forget counters in which nothing recent is left. */
  tidy(now: number) {
    for (const [k, c] of this.counters) { const l = this.limits.get(k.slice(0, k.indexOf(' '))); if ((c.times.at(-1) ?? 0) < now - (l ? this.limit(l).within * 1000 : DAY)) this.counters.delete(k) }
  }

  listRules(now: number): Rule[] {
    const today = this.store.today(now)
    return [...this.rules.values()].map(r => ({ id: r.id, module: r.module, explain: r.explain, action: this.action(r), original: r.action, limit: r.limits[0] ?? null, limits: r.limits, alert: r.alert, today: today.get(r.id) ?? 0 }))
  }
  listLimits(): Limit[] {
    return [...this.limits.values()].map(l => ({ id: l.id, module: l.module, explain: l.explain, ...this.limit(l), original: { count: l.count, within: l.within, hours: l.hours, suspect: l.suspect } }))
  }
}

const time = (s: number) => s % 60 ? `${s} seconds` : s % 3600 || s < 7200 ? `${s / 60} minutes` : `${s / 3600} hours`
