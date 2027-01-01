/** Decides what an event means: which rules match, and when there were too many. */
import type { Action, Decision, Event, Limit, Rule } from '@lazysec/api'
import { INTERNAL, LOOPBACK, PROXIES, TAILSCALE, inside, network, visitor, type Net } from './ip.ts'
import type { LimitKind, Module, RuleKind } from './modules.ts'
import { clean, matches, readLine } from './read.ts'
import type { Store } from './store.ts'

export type Line = { text: string; at?: number }
const HOUR = 3600000, DAY = 24 * HOUR, MOST_COUNTERS = 20_000
const SHARED = [network('104.28.0.0/16')!] // VPN addresses that many people share
type Counter = { times: number[]; values: string[] }

export class Engine {
  rules: Map<string, RuleKind>
  limits: Map<string, LimitKind>
  actions = new Map<string, Action>()
  changedLimits = new Map<string, { count: number; within: number }>()
  allowed: Net[] = []
  counters = new Map<string, Counter>()
  stats = { lines: 0, unknown: 0, recorded: 0 }

  constructor(readonly modules: Module[], readonly store: Store, private own: () => Net[] = () => []) {
    this.rules = new Map(modules.flatMap(m => m.rules).map(r => [r.id, r]))
    this.limits = new Map(modules.flatMap(m => m.limits).map(l => [l.id, l]))
    this.reload()
  }
  reload() {
    this.actions = this.store.settings<Action>('rule')
    this.changedLimits = this.store.settings<{ count: number; within: number }>('limit')
    this.allowed = this.store.allowed().map(a => network(a.ip)).filter(n => !!n)
  }
  action(rule: RuleKind) { return this.actions.get(rule.id) ?? rule.action }
  limit(l: LimitKind) { return this.changedLimits.get(l.id) ?? l }

  /** Why this address is never blocked automatically, or ''. */
  spared(ip: string): string {
    if (inside(ip, LOOPBACK)) return 'this server itself, or an application behind a local proxy'
    if (inside(ip, this.own())) return 'an address of this server'
    if (inside(ip, TAILSCALE)) return 'an address in your Tailscale network'
    if (inside(ip, INTERNAL)) return 'an internal address, perhaps a local proxy'
    if (inside(ip, this.allowed)) return 'on the allowed list'
    if (inside(ip, PROXIES)) return "one of Cloudflare's servers, shared by many visitors"
    return ''
  }

  /** Handles lines of one source and saves how far it got in the same step, so nothing is counted twice or skipped. */
  take(module: Module, lines: Line[], now: number, source?: string, position?: string): Event[] {
    const out: Event[] = []
    this.store.together(() => {
      for (const line of lines) {
        this.stats.lines++
        const found = readLine(module, line.text)
        if (!found) { this.stats.unknown++; continue }
        // A log cannot be from the future; a wrong time must not hide an event.
        const at = Math.min(found.at ?? line.at ?? now, now)
        const hit = module.rules.filter(r => r.events.has(found.kind.name) && this.action(r) !== 'off' && matches(r.where, r.unless, found.fields))
          .filter(r => !r.firstTime.length || this.store.isNew(r.id, JSON.stringify(r.firstTime.map(f => f === 'ip' ? found.ip : found.fields[f] ?? '')).slice(0, 1000), at))
        const e: Event = {
          at, module: module.name, event: found.kind.name, ip: found.ip, rules: hit.map(r => r.id), text: found.text,
          fields: Object.fromEntries(found.kind.keep.map(k => [k, clean(found.fields[k] ?? '')])),
        }
        if (hit.length) {
          e.id = this.store.addEvent(e)
          this.stats.recorded++
          for (const r of hit) this.count(r, e, now, true)
        }
        out.push(e)
      }
      if (source !== undefined && position !== undefined) this.store.setPosition(source, position)
    })
    return out
  }

  /** After a restart, recent events count again. */
  remember(now: number) {
    const longest = Math.max(60, ...[...this.limits.values()].map(l => this.limit(l).within)) * 1000
    let after = 0
    for (;;) {
      const events = this.store.events({ after, since: now - longest, limit: 5000 })
      for (const e of events) for (const id of e.rules) { const r = this.rules.get(id); if (r) this.count(r, e, now, false) }
      if (events.length < 5000) return
      after = events.at(-1)!.id
    }
  }

  private count(rule: RuleKind, e: Event, now: number, decide: boolean) {
    const action = this.action(rule), who = visitor(e.ip)
    if (action === 'off') return
    const kind = rule.limit ? this.limits.get(rule.limit)! : undefined
    if (!kind) {
      if (decide && action === 'block') this.reached(rule, action, e, who, now, rule.explain)
      return
    }
    const { count, within } = this.limit(kind), key = `${kind.id} ${action} ${who}`
    let c = this.counters.get(key)
    if (!c) {
      if (this.counters.size >= MOST_COUNTERS) this.makeRoom()
      this.counters.set(key, c = { times: [], values: [] })
    }
    const value = kind.distinct ? e.fields[kind.distinct] ?? '' : ''
    while (c.times.length && c.times[0]! <= e.at - within * 1000) { c.times.shift(); c.values.shift() }
    if (kind.distinct && c.values.includes(value)) return
    c.times.push(e.at); c.values.push(value)
    if (c.times.length < count) return
    this.counters.delete(key)
    if (decide) this.reached(rule, action, e, who, now, `${count} ${kind.explain} within ${within % 60 ? `${within} seconds` : `${within / 60} minutes`}, last: ${rule.explain}`)
  }

  private reached(rule: RuleKind, action: Action, e: Event, who: string, now: number, reason: string) {
    const before = this.store.decisionsOf(who, now - 30 * DAY)
    const spared = action === 'block' ? this.spared(e.ip) : '', state: Decision['state'] = action !== 'block' ? 'noticed' : spared ? 'spared' : 'would-block'
    if (before.some(d => d.state === state && d.until > now)) return // still running
    const times = before.filter(d => d.state === state).length
    const length = state === 'noticed' ? HOUR : inside(e.ip, SHARED) ? HOUR : Math.min(times + 1, 7) * DAY
    this.store.addDecision({ ip: who, at: now, until: now + length, rule: rule.id, reason, state, why: spared })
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
  tidy(now: number) { for (const [k, c] of this.counters) if ((c.times.at(-1) ?? 0) < now - DAY) this.counters.delete(k) }

  listRules(now: number): Rule[] {
    const today = this.store.today(now)
    return [...this.rules.values()].map(r => ({ id: r.id, module: r.module, explain: r.explain, action: this.action(r), original: r.action, limit: r.limit, alert: r.alert, today: today.get(r.id) ?? 0 }))
  }
  listLimits(): Limit[] {
    return [...this.limits.values()].map(l => ({ id: l.id, module: l.module, explain: l.explain, count: this.limit(l).count, within: this.limit(l).within, original: { count: l.count, within: l.within } }))
  }
}
