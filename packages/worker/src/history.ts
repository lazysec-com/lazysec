/** Searches what happened: recorded events in the database, and every web request in the log files of this server.
 *  Ordinary requests are only read when somebody asks, never stored. */
import { closeSync, createReadStream, fstatSync, lstatSync, openSync, readdirSync, readSync } from 'node:fs'
import { basename, dirname, join } from 'node:path'
import { createGunzip } from 'node:zlib'
import type { Event, Group, GroupBy, History, Request, SortBy, Which } from '@lazysec/api'
import type { Engine } from './engine.ts'
import type { Module } from './modules.ts'
import { clean, readLine } from './read.ts'
import { findFiles } from './sources.ts'
import { visitor } from './ip.ts'

export type Search = { which: Which; since: number; until: number; bars: number; group: GroupBy; sort: SortBy; down: boolean; limit: number; ip?: string; site?: string; path?: string; rule?: string; status?: string; find?: string }
/** Parts of a page. They would hide the pages themselves. */
const PARTS = /\.(m?js|css|map|png|jpe?g|gif|svg|ico|webp|avif|woff2?|ttf|otf|eot|mp[34]|webm|webmanifest)$/i
export const BUDGET = 20000
const CHUNK = 1 << 18, LONGEST_LINE = 65536, MOST_GROUPS = 20000, MOST_VISITORS = 300_000, EACH_VISITORS = 1000

/** Codes in an address can be secret, such as a link to choose a new password. Words, names and numbers stay. */
export const hideCodes = (path: string) => path.split('/').map(p => /.@/.test(p) || /[0-9a-f]{8}-[0-9a-f]{4}-/i.test(p) || (p.match(/[A-Za-z0-9+=]{16,}/g) ?? []).some(r => /\d/.test(r) || (/[a-z]/.test(r) && /[A-Z]/.test(r))) || /[A-Za-z0-9+=]{32,}/.test(p) ? '*' : p).join('/')

const compare = (a: string | number, b: string | number) => typeof a === 'number' && typeof b === 'number' ? a - b : String(a).localeCompare(String(b), 'en', { numeric: true })
/** The first ones in the wanted order, without keeping all of them. */
class Best<T> {
  private list: T[] = []
  constructor(private most: number, private order: (a: T, b: T) => number) {}
  add(x: T) { this.list.push(x); if (this.list.length >= this.most * 4 + 100) this.list = this.get() }
  get() { return this.list.sort(this.order).slice(0, this.most) }
}

type Kept = Omit<Group, 'visitors' | 'rules' | 'sites' | 'statuses'> & { who: Set<string>; rules: Set<string>; sites: Set<string>; statuses: Set<string> }
class Result {
  total = 0
  chart: number[]
  private best: Best<Request>
  private groups = new Map<string, Kept>()
  private visitors = 0
  private words: string[]
  more = false
  constructor(private q: Search, private explain: (id: string) => string) {
    this.chart = new Array(q.bars).fill(0)
    const by = (r: Request): string | number => ({ at: r.at, ip: r.ip, site: r.site, path: r.path, status: r.status, took: r.took } as Record<string, string | number>)[q.sort] ?? r.at
    this.best = new Best(q.limit, (a, b) => (q.down ? -1 : 1) * compare(by(a), by(b)) || b.at - a.at)
    this.words = (q.find ?? '').toLowerCase().split(/\s+/).filter(Boolean)
  }
  add(r: Request) {
    const q = this.q
    if (r.at < q.since || r.at > q.until || (q.ip && r.ip !== q.ip && visitor(r.ip) !== q.ip) || (q.site !== undefined && r.site !== q.site) || (q.path !== undefined && r.path !== q.path) || (q.status && r.status !== q.status) || (q.rule && !r.rules.includes(q.rule))) return
    if (this.words.length) { const all = `${r.ip} ${r.site} ${r.text} ${r.rules.map(id => `${id} ${this.explain(id)}`).join(' ')}`.toLowerCase(); if (!this.words.every(w => all.includes(w))) return }
    this.total++
    this.chart[Math.min(q.bars - 1, Math.floor((r.at - q.since) / (q.until - q.since) * q.bars))]!++
    if (!q.group) return this.best.add(r)
    for (const key of q.group === 'rule' ? r.rules.length ? r.rules : [''] : [q.group === 'ip' ? visitor(r.ip) : r[q.group]]) {
      let g = this.groups.get(key)
      if (!g) { if (this.groups.size >= MOST_GROUPS) this.makeRoom(); this.groups.set(key, g = { key, count: 0, first: r.at, last: r.at, who: new Set(), rules: new Set(), sites: new Set(), statuses: new Set() }) }
      g.count++; g.first = Math.min(g.first, r.at); g.last = Math.max(g.last, r.at)
      if (!g.who.has(r.ip) && g.who.size < EACH_VISITORS && this.visitors < MOST_VISITORS) { g.who.add(r.ip); this.visitors++ }
      for (const id of r.rules) if (g.rules.size < 8) g.rules.add(id)
      if (r.site && g.sites.size < 5) g.sites.add(r.site)
      if (r.status && g.statuses.size < 6) g.statuses.add(r.status)
    }
  }
  /** Too many different ones: forget the rarest half. */
  private makeRoom() {
    this.more = true
    for (const [k, g] of [...this.groups].sort((a, b) => a[1].count - b[1].count).slice(0, MOST_GROUPS / 2)) { this.visitors -= g.who.size; this.groups.delete(k) }
  }
  answer(from: number, complete: boolean, unread: number): History {
    const q = this.q, by = (g: Group): string | number => ({ key: g.key, count: g.count, visitors: g.visitors, last: g.last, at: g.last } as Record<string, string | number>)[q.sort] ?? g.count
    const groups = [...this.groups.values()].map(({ who, rules, sites, statuses, ...g }) => ({ ...g, visitors: who.size, rules: [...rules], sites: [...sites], statuses: [...statuses].sort() })).sort((a, b) => (q.down ? -1 : 1) * compare(by(a), by(b)) || b.count - a.count || b.last - a.last)
    return { since: q.since, until: q.until, from, complete, unread, total: this.total, chart: this.chart, list: q.group ? [] : this.best.get(), groups: groups.slice(0, q.limit), different: groups.length, more: this.more }
  }
}

const shown = (e: Event & { id: number }): Request => ({ id: e.id, at: e.at, module: e.module, event: e.event, ip: e.ip, site: e.fields.host ?? '', named: !!e.fields.host, path: e.fields.path ?? '', status: e.fields.status ?? '', method: e.fields.method ?? '', took: 0, rules: e.rules, text: e.text })

/** Log files of websites, with the ones that were put away: access.log.1, access.log.2.gz, access.log-20270101.gz. Newest first. */
export function webLogs(modules: Module[], since: number): { module: Module; file: string; place: string; at: number }[] {
  const out: { module: Module; file: string; place: string; at: number }[] = [], folders = new Map<string, string[]>()
  for (const module of modules) if (module.events.some(e => e.web)) for (const s of module.sources) if (s.type === 'file') for (const file of findFiles(s.paths)) {
    const folder = dirname(file), name = basename(file)
    if (!folders.has(folder)) try { folders.set(folder, readdirSync(folder)) } catch { folders.set(folder, [name]) }
    for (const f of folders.get(folder)!) if (f === name || (f.startsWith(name) && /^[.-][0-9][0-9.-]*(\.gz)?$/.test(f.slice(name.length)))) try {
      const at = lstatSync(join(folder, f))
      if (at.isFile() && at.size && at.mtimeMs >= since) out.push({ module, file: join(folder, f), place: name, at: at.mtimeMs })
    } catch { /* put away a moment ago */ }
  }
  return [...new Map(out.map(x => [x.file, x])).values()].sort((a, b) => b.at - a.at)
}

/** Lines of a file from its end to its start, in parts. */
function* backwards(file: string): Generator<string[]> {
  const fd = openSync(file, 'r')
  try {
    let at = fstatSync(fd).size, rest = Buffer.alloc(0)
    while (at > 0) {
      const n = Math.min(CHUNK, at), part = Buffer.allocUnsafe(n), got = readSync(fd, part, 0, n, at -= n)
      const data = Buffer.concat([part.subarray(0, got), rest]), cut = at > 0 ? data.indexOf(10) : -1, whole = at === 0 || cut >= 0
      // The end of an endless line is dropped, also from the memory. Its start is read like any other line.
      rest = at === 0 ? Buffer.alloc(0) : Buffer.from(whole ? data.subarray(0, cut) : data)
      if (rest.length > LONGEST_LINE) rest = Buffer.alloc(0)
      yield whole ? data.toString('utf8', cut + 1).split('\n').reverse() : []
    }
  } finally { closeSync(fd) }
}
async function* unpacked(file: string): AsyncGenerator<string[]> {
  const source = createReadStream(file), out = source.pipe(createGunzip({ chunkSize: CHUNK })); let rest = ''
  source.on('error', e => out.destroy(e))
  const text = new TextDecoder()
  try { for await (const part of out) { const lines = (rest + text.decode(part as Uint8Array, { stream: true })).split('\n'); rest = lines.pop()!; if (rest.length > LONGEST_LINE) rest = ''; yield lines } } finally { source.destroy(); out.destroy() }
  if (rest) yield [rest]
}

/** The end of the longer log format, which `nginx-log on` adds. */
const TOOK = / host="[^"]*" port=[^ ]* time=([0-9]{1,6}(?:\.[0-9]{1,3})?)(?: |$)/

export async function search(engine: Engine, q: Search, files = webLogs(engine.modules, q.since), signal?: AbortSignal, budget = BUDGET): Promise<History> {
  const result = new Result(q, id => engine.rules.get(id)?.explain ?? ''), end = Date.now() + budget, late = () => signal?.aborted || Date.now() > end
  if (q.which === 'attacks') {
    const low = engine.store.idAt(q.since); let before = Number.MAX_SAFE_INTEGER, from = q.until
    for (;;) {
      const some = low === undefined ? [] : engine.store.between(low, before, q.ip && !q.ip.includes('/') ? q.ip : undefined, 2000)
      for (const e of some) result.add(shown(e))
      if (some.length < 2000) return result.answer(Math.min(q.until, Math.max(q.since, engine.store.firstEvent() ?? q.until)), true, 0)
      before = some.at(-1)!.id; from = some.at(-1)!.at
      if (late()) return result.answer(from, false, 0)
      await Bun.sleep(0) // logs and other requests go on in between
    }
  }
  // A quick look at the text first: most lines are not about this address.
  const quick = q.ip && /^[0-9.]+$/.test(q.ip) ? q.ip : undefined, explains = (id: string) => engine.rules.get(id)
  let oldest = q.until, covered = q.since, unread = 0
  const one = (module: Module, place: string, line: string): number | undefined => {
    if (!line || (quick && !line.includes(quick))) return
    const found = readLine(module, line)
    if (!found?.at) return
    const at = found.at, status = found.fields.status ?? '', site = clean(found.fields.host || place, 100)
    oldest = Math.min(oldest, at)
    if (at < q.since || at > q.until || (q.which === 'passed' && !(found.kind.web && /^[123]/.test(status) && !PARTS.test(found.fields.path ?? ''))) || (q.which === 'missing' && status !== '404') || (q.which === 'errors' && !status.startsWith('5'))) return at
    const rules = engine.hits(module, found, at)
    if ((q.which === 'passed' || q.which === 'missing') && rules.some(r => explains(r.id)?.attack !== 'none')) return at
    const path = clean(hideCodes(found.fields.path ?? ''), 300), method = clean(found.fields.method ?? '', 20), took = TOOK.exec(line)?.[1]
    result.add({ at, module: module.name, event: found.kind.name, ip: found.ip, site, named: !!found.fields.host, path, status: clean(status, 5), method, took: took ? Math.round(Number(took) * 1000) : 0, rules: rules.map(r => r.id), text: found.kind.web ? `${method} ${site}${path} (${status})` : found.text })
    return at
  }
  let stopped = false
  for (const { module, file, place, at } of files) {
    if (stopped ||= late()) { covered = Math.max(covered, at); continue }
    try {
      let reached = at
      if (file.endsWith('.gz')) {
        for await (const lines of unpacked(file)) { for (const l of lines) one(module, place, l); if (late()) { stopped = true; break } await Bun.sleep(0) }
      } else for (const lines of backwards(file)) {
        for (const l of lines) reached = one(module, place, l) ?? reached
        if (reached < q.since - 60000) break // lines are written when a request ends, so they are almost in order
        if (late()) { stopped = true; break }
        await Bun.sleep(0)
      }
      if (stopped) covered = Math.max(covered, reached)
    } catch { unread++ }
  }
  return result.answer(stopped ? covered : Math.max(q.since, Math.min(oldest, q.until)), !stopped, unread)
}
