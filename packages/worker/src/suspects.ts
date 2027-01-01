/** Attackers that also got normal answers from a website. Only to look at: nobody is blocked for this. */
import type { Suspect } from '@lazysec/api'
import { visitor } from './ip.ts'
import type { RuleKind } from './modules.ts'
import { clean, type Found } from './read.ts'
import type { Store } from './store.ts'

const HOUR = 3600000, DAY = 24 * HOUR, KEEP = 7 * DAY, MOST_SEEN = 20_000, MOST_PEOPLE = 10_000, WRITES = ['POST', 'PUT', 'PATCH', 'DELETE']
const STATIC = /\.(m?js|css|map|png|jpe?g|gif|svg|ico|webp|avif|woff2?|ttf|otf|eot|mp[34]|webm|webmanifest)$/i
/** Everybody gets these, also attackers. */
const HARMLESS = /^\/(index\.html)?$|^\/(robots|ads|app-ads|security|humans)\.txt$|sitemap[^/]*\.xml|^\/\.well-known\/|^\/(manifest|asset-manifest)\.json$|^\/browserconfig\.xml$/i

/** One form for paths that differ only in a number or a code. */
export const mask = (path: string) => path.split('/').map(p => /^\d+$/.test(p) ? ':n' : /.@/.test(p) || p.length >= 24 || (p.length >= 16 && /\d/.test(p) && /^[A-Za-z0-9_=-]+$/.test(p)) ? '*' : p).join('/')

type Counts = Record<string, number>
type Person = {
  ip: string; first: number; last: number; attacks: number; certain: boolean; rules: Counts; passed: number; files: number
  writes: Counts; pages: Counts; /** Site and size of pages that clearly differ. */ sizes: string[]; sites: string[]
  /** Attacks that got a successful answer: site, size and path. */ answers: [string, number, string][]
  /** When it last did something new, and when somebody looked at it. */ notable: number; done: number
  crawler?: boolean
}
type Seen = { at: number; passed: number; files: number; file: number }

/** Counts a key, but remembers only a limited number: visitors choose these values. */
const bump = (c: Counts, key: string, most = 20) => { if (Object.hasOwn(c, key) || Object.keys(c).length < most) c[key] = (c[key] ?? 0) + 1 }
const near = (a: number, b: number) => Math.abs(a - b) <= Math.max(a, b) / 10

export class People {
  private people = new Map<string, Person>()
  private seen = new Map<string, Seen>()
  private changed = new Set<string>()
  /** For each website: sizes of answers to attacks, and up to three different addresses that got them. */
  private answers = new Map<string, { size: number; paths: Set<string> }[]>()
  constructor(private store: Store) { for (const r of store.people()) try { const p = JSON.parse(r.data) as Person; this.people.set(r.ip, p); for (const a of p.answers) this.answer(...a) } catch { /* not ours */ } }

  /** Each request to a website. hit: the rules it matched that count as an attack. */
  note(found: Found, hit: RuleKind[], at: number, site: string, spared: () => boolean) {
    const f = found.fields, who = visitor(found.ip), ok = /^2/.test(f.status!), file = STATIC.test(f.path!)
    let p = this.people.get(who)
    if (hit.length) {
      if (!p) {
        if (spared()) return
        const before = this.seen.get(who)
        if (this.people.size >= MOST_PEOPLE) this.makeRoom()
        this.people.set(who, p = { ip: found.ip, first: at, last: at, attacks: 0, certain: false, rules: {}, passed: before?.passed ?? 0, files: before?.files ?? 0, writes: {}, pages: {}, sizes: [], sites: [], answers: [], notable: at, done: 0 })
      }
      p.attacks++; p.last = Math.max(p.last, at); this.changed.add(who)
      for (const r of hit) { if (!Object.hasOwn(p.rules, r.id)) p.notable = Math.max(p.notable, at); bump(p.rules, r.id); p.certain ||= r.attack === 'clear' }
      // The website gave something back for it. Perhaps its normal page, which `catchAll` finds out.
      if (ok && f.method !== 'HEAD' && p.answers.length < 20 && !p.answers.some(a => a[0] === site && a[2] === clean(f.path!, 100))) { const a: Person['answers'][number] = [site, Number(f.size) || 0, clean(f.path!, 100)]; p.answers.push(a); this.answer(...a); p.notable = Math.max(p.notable, at) }
      return
    }
    if (!ok && !(file && f.status === '304')) return
    let s = this.seen.get(who)
    if (s) this.seen.delete(who); else s = { at, passed: 0, files: 0, file: 0 }
    if (this.seen.size >= MOST_SEEN) this.seen.delete(this.seen.keys().next().value!)
    this.seen.set(who, s)
    if (s.at < at - DAY) s.passed = s.files = 0
    s.at = at; if (ok) s.passed++; if (file) { s.files++; s.file = at }
    if (!p || !ok || at < p.first) return
    p.last = Math.max(p.last, at); p.passed++; this.changed.add(who)
    if (WRITES.includes(f.method!)) {
      const write = clean(`${f.method} ${site}${mask(f.path!)}`, 150)
      if (!Object.hasOwn(p.writes, write)) p.notable = Math.max(p.notable, at) // the same one again is not new, for example an app that keeps sending
      bump(p.writes, write)
    } else if (file) p.files++
    else if (!HARMLESS.test(f.path!)) {
      bump(p.pages, clean(site + mask(f.path!), 150))
      if (!p.sites.includes(site) && p.sites.length < 20) p.sites.push(site)
      // Some apps answer every address with nearly the same page. Similar sizes count once.
      const size = Number(f.size) || 0
      if (p.sizes.length < 50 && !p.sizes.some(x => { const cut = x.lastIndexOf(' '); return x.slice(0, cut) === site && near(size, Number(x.slice(cut + 1))) })) { p.sizes.push(`${site} ${size}`); p.notable = Math.max(p.notable, at) }
    }
  }
  /** Loads images, scripts or styles: attack tools rarely do. */
  browses(ip: string, at: number) { return (this.seen.get(visitor(ip))?.file ?? 0) > at - 600000 }
  passed(who: string) { return this.people.get(who)?.passed ?? 0 }

  /** Websites that answer three different attacks with the same page do that for every address. */
  private catchAll(site: string, size: number) { return this.answers.get(site)?.some(x => near(x.size, size) && x.paths.size >= 3) ?? false }
  private answer(site: string, size: number, path: string) {
    if (this.answers.size >= 1000 && !this.answers.has(site)) return
    const list = this.answers.get(site) ?? this.answers.set(site, []).get(site)!, one = list.find(x => near(x.size, size))
    if (!one) { if (list.length < 100) list.push({ size, paths: new Set([path]) }) } else if (one.paths.size < 3) one.paths.add(path)
  }
  private answered(p: Person) { return p.answers.filter(([site, size]) => !this.catchAll(site, size)) }
  private level(p: Person): Suspect['level'] | undefined {
    if (Object.keys(p.rules).length === 1 && !p.certain && p.files >= 5 && p.passed >= 5 * p.attacks) return 'wrong'
    if (Object.keys(p.writes).length || this.answered(p).length) return 'check'
    if (p.sizes.length >= 3 || p.sites.length >= 2) return 'look'
  }
  /** A suspect that nobody has looked at yet. The smaller limits are for these. */
  open(who: string) { const p = this.people.get(who); if (!p || p.notable <= p.done || p.crawler) return false; const l = this.level(p); return l === 'check' || l === 'look' }

  private explain(p: Person) {
    const parts: string[] = [], writes = Object.entries(p.writes), pages = Object.keys(p.pages), answered = this.answered(p)
    if (answered.length) parts.push(`got an answer for ${answered.slice(0, 3).map(a => a[2]).join(', ')}${answered.length > 3 ? ` and ${answered.length - 3} more` : ''}`)
    if (writes.length) { const n = writes.reduce((n, [, x]) => n + x, 0); parts.push(`sent data ${n === 1 ? 'once' : `${n} times`} (${writes[0]![0]})`) }
    if (pages.length) parts.push(`saw ${pages.length}${pages.length === 20 ? ' or more' : ''} page${pages.length === 1 ? '' : 's'} (${pages[0]})`)
    return [...parts, `${p.passed} normal answer${p.passed === 1 ? '' : 's'}`].join(', ')
  }
  list(blocked: (who: string) => boolean): Suspect[] {
    const order = ['check', 'look', 'wrong'], out: Suspect[] = []
    for (const [who, p] of this.people) { const level = this.level(p); if (level && p.crawler === false && p.notable > p.done) out.push(this.show(who, p, level, blocked(who))) }
    return out.sort((a, b) => order.indexOf(a.level) - order.indexOf(b.level) || b.last - a.last).slice(0, 500)
  }
  private show(who: string, p: Person, level: Suspect['level'], blocked: boolean): Suspect { return { ip: who, level, first: p.first, last: p.last, text: this.explain(p), rules: Object.keys(p.rules), attacks: p.attacks, passed: p.passed, blocked } }
  one(who: string, blocked: boolean): Suspect | null { const p = this.people.get(who), level = p && p.notable > p.done ? this.level(p) : undefined; return p && level ? this.show(who, p, level, blocked) : null }
  done(who: string, now: number) { const p = this.people.get(who); if (!p) return false; p.done = now; this.changed.add(who); return true }

  /** Every few seconds: saves what changed, forgets what is old, and asks DNS whether a suspect is a search engine. */
  async tidy(now: number, find: (ip: string) => Promise<string | undefined>, spared: (ip: string) => boolean) {
    for (const [who, p] of this.people) if (p.last < now - KEEP || (p.last < now - DAY && !this.level(p)) || spared(p.ip)) { this.people.delete(who); this.changed.add(who) }
    this.save()
    const ask = [...this.people].filter(([, p]) => p.crawler === undefined && this.level(p)).slice(0, 10)
    await Promise.all(ask.map(async ([who, p]) => { p.crawler = !!await find(p.ip).catch(() => undefined); this.changed.add(who) }))
  }
  save() {
    if (!this.changed.size) return
    this.store.together(() => { for (const who of this.changed) { const p = this.people.get(who); this.store.person(who, p?.last ?? 0, p && JSON.stringify(p)) } })
    this.changed.clear()
  }
  /** Too many at once: forget those of whom nothing interesting is known. */
  private makeRoom() {
    let left = MOST_PEOPLE / 10
    for (const sure of [false, true]) for (const [who, p] of this.people) { if (left <= 0) return; if (sure || !this.level(p)) { this.people.delete(who); this.changed.add(who); left-- } }
  }
}
