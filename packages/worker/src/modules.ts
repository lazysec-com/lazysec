/** Loads modules: folders with TOML files that say what a log line means and what counts as an attack. Data only. */
import { VERSION } from './build.ts'
import { existsSync, readdirSync, readFileSync, statSync } from 'node:fs'
import { join } from 'node:path'
import type { Action, Amount } from '@lazysec/api'
import { pattern } from './pattern.ts'

export const FORMAT = 1
export type Source = { type: 'file'; paths: string[] } | { type: 'journal'; units: string[]; programs: string[] } | { type: 'docker'; images: string[] }
export type EventKind = { name: string; pattern: RegExp; types: Record<string, 'url' | 'clf'>; keep: string[]; text: string; trusts: boolean; /** Requests to websites: fields such as path, status, size and host have their usual meaning. */ web: boolean }
export type Test = { field: string; match: RegExp | Set<string> }
export type LimitKind = { id: string; module: string; distinct: string | null; explain: string } & Amount
export type RuleKind = { id: string; module: string; events: Set<string>; where: Test[]; unless: Test[]; limits: string[]; firstTime: string[]; action: Action; alert: boolean; explain: string
  /** clear: nobody else does this. likely: real visitors can do it too. none: a reason to look closer, such as a missing page. */
  attack: 'clear' | 'likely' | 'none'
  /** What a report to AbuseIPDB may say about it, or ''. */
  report: string
  /** Does not count for visitors that also load images, scripts or styles. */
  unlessBrowser: boolean
}
/** How a module finds out if a server has what it is for. `on`: may be switched on by itself at the first start. */
export type Detect = { services: string[]; files: string[]; on: boolean }
export type Module = { name: string; description: string; detect: Detect; sources: Source[]; events: EventKind[]; limits: LimitKind[]; rules: RuleKind[] }

type Table = Record<string, unknown>
const ID = /^[a-z][a-z0-9-]{0,59}$/, NAME = /^[a-z][a-z0-9_]{0,29}$/

class Reader {
  constructor(private table: Table, private where: string, known: string[]) {
    for (const k of Object.keys(table)) if (!known.includes(k)) throw new Error(`${where}: unknown setting "${k}"`)
  }
  private get(key: string, type: string, other?: unknown) {
    const v = this.table[key]
    if (v === undefined) { if (other === undefined) throw new Error(`${this.where}: "${key}" is missing`); return other }
    if (typeof v !== type) throw new Error(`${this.where}: "${key}" must be ${type === 'object' ? 'a table' : `a ${type}`}`)
    return v
  }
  text(key: string, form?: RegExp, other?: string) {
    const v = this.get(key, 'string', other) as string
    if (v.length > 1200 || /\p{C}/u.test(v) || (form && v !== other && !form.test(v))) throw new Error(`${this.where}: "${key}" is not valid`)
    return v
  }
  flag(key: string) { return this.get(key, 'boolean', false) as boolean }
  count(key: string, max: number, other?: number) {
    const v = this.get(key, 'number', other) as number
    if (!Number.isInteger(v) || v < 1 || v > max) throw new Error(`${this.where}: "${key}" must be between 1 and ${max}`)
    return v
  }
  list(key: string, form: RegExp, other?: string[]): string[] {
    let v = this.table[key]
    if (v === undefined) { if (!other) throw new Error(`${this.where}: "${key}" is missing`); return other }
    if (typeof v === 'string') v = [v]
    if (!Array.isArray(v) || !v.length || v.length > 50 || v.some(x => typeof x !== 'string' || !form.test(x))) throw new Error(`${this.where}: "${key}" is not valid`)
    return v as string[]
  }
  tests(key: string): Test[] {
    return Object.entries(this.get(key, 'object', {}) as Table).map(([field, v]) => {
      if (!NAME.test(field)) throw new Error(`${this.where}: field "${field}" is not valid`)
      if (typeof v === 'string') return { field, match: pattern(v) }
      if (Array.isArray(v) && v.length && v.every(x => typeof x === 'string')) return { field, match: new Set(v as string[]) }
      throw new Error(`${this.where}: "${field}" must be a pattern or a list of texts`)
    })
  }
}

export function seconds(text: string): number {
  const m = /^([0-9]{1,5})(s|m|h)$/.exec(text), n = m ? Number(m[1]) * { s: 1, m: 60, h: 3600 }[m[2] as 's'] : 0
  if (n < 10 || n > 86400) throw new Error(`"${text}" is not a time between 10s and 24h`)
  return n
}

export function toml(file: string): Table {
  if (statSync(file).size > 1_000_000) throw new Error(`${file} is too large`)
  try { return Bun.TOML.parse(readFileSync(file, 'utf8')) as Table } catch (e) { throw new Error(`${file}: ${(e as Error).message}`) }
}
const tables = (t: Table, key: string, file: string): Table[] => {
  const v = t[key] ?? []
  if (!Array.isArray(v) || v.some(x => typeof x !== 'object' || !x)) throw new Error(`${file}: "${key}" must be written as [[${key}]]`)
  return v as Table[]
}

export function loadModule(folder: string): Module {
  const file = join(folder, 'module.toml'), head = toml(file)
  const top = new Reader(head, file, ['format', 'name', 'needs_worker', 'description', 'detect', 'source', 'event'])
  if (head.format !== FORMAT) throw new Error(`${file}: format ${head.format} needs another worker version`)
  const name = top.text('name', ID)
  const needs = top.text('needs_worker', /^[0-9]+\.[0-9]+$/).split('.').map(Number), have = VERSION.split('.').map(Number)
  if (needs[0]! > have[0]! || (needs[0] === have[0] && needs[1]! > have[1]!)) throw new Error(`${file}: this module needs worker ${needs.join('.')}, this is ${VERSION}`)
  if (head.detect !== undefined && (typeof head.detect !== 'object' || !head.detect || Array.isArray(head.detect))) throw new Error(`${file}: "detect" must be written as [detect]`)
  const d = new Reader((head.detect ?? {}) as Table, `${file}, detect`, ['services', 'files', 'default'])
  const detect: Detect = { services: d.list('services', /^[A-Za-z0-9@_.-]+\.service$/, []), files: d.list('files', /^\/(etc|run|usr|var\/lib)\/[A-Za-z0-9_.@\/-]+$/, []), on: d.text('default', /^(on|suggest)$/, 'suggest') === 'on' }
  if (detect.files.some(f => f.split('/').includes('..'))) throw new Error(`${file}: files may not contain ..`)
  const sources = tables(head, 'source', file).map((t): Source => {
    const r = new Reader(t, `${file}, source`, ['type', 'paths', 'units', 'programs', 'images']), type = r.text('type', /^(file|journal|docker)$/)
    if (type === 'file') {
      const paths = r.list('paths', /^\/var\/log\/[A-Za-z0-9_.*\/-]+$/)
      if (paths.some(p => p.split('/').includes('..'))) throw new Error(`${file}: paths may not contain ..`)
      return { type, paths }
    }
    if (type === 'docker') return { type, images: r.list('images', /^[a-z0-9][a-z0-9._:\/-]{0,200}$/) }
    return { type: 'journal', units: r.list('units', /^[A-Za-z0-9@_.-]+\.service$/), programs: r.list('programs', /^[A-Za-z0-9_.-]+$/) }
  })
  const events = tables(head, 'event', file).map((t): EventKind => {
    const r = new Reader(t, `${file}, event ${t.name}`, ['name', 'pattern', 'types', 'keep', 'text', 'trusts', 'web']), made = pattern(r.text('pattern'), true)
    const fields = [...made.source.matchAll(/\(\?<([a-z_]+)>/g)].map(m => m[1]!), types = (t.types ?? {}) as Record<string, 'url' | 'clf'>
    if (!fields.includes('ip')) throw new Error(`${file}, event ${t.name}: the pattern needs a field called ip`)
    for (const [f, type] of Object.entries(types)) if (!fields.includes(f) || !['url', 'clf'].includes(type)) throw new Error(`${file}, event ${t.name}: type of "${f}" is not valid`)
    const keep = r.list('keep', NAME, []), text = r.text('text')
    for (const f of [...keep, ...[...text.matchAll(/\{([a-z_]+)\}/g)].map(m => m[1]!)]) if (!keep.includes(f) || !fields.includes(f)) throw new Error(`${file}, event ${t.name}: "${f}" must be a field and in keep`)
    const web = r.flag('web')
    if (web) for (const f of ['method', 'path', 'status']) if (!fields.includes(f)) throw new Error(`${file}, event ${t.name}: web needs a field called ${f}`)
    return { name: r.text('name', NAME), pattern: made, types, keep, text, trusts: r.flag('trusts'), web }
  })
  if (!sources.length || !events.length) throw new Error(`${file}: a module needs a source and an event`)
  if (new Set(events.map(e => e.name)).size !== events.length) throw new Error(`${file}: two events have the same name`)

  const ruleFile = join(folder, 'rules.toml'), body = existsSync(ruleFile) ? toml(ruleFile) : {}
  new Reader(body, ruleFile, ['limit', 'rule'])
  const limits = tables(body, 'limit', ruleFile).map((t): LimitKind => {
    const r = new Reader(t, `${ruleFile}, limit ${t.id}`, ['id', 'count', 'within', 'distinct', 'suspect', 'hours', 'explain'])
    return { id: r.text('id', ID), module: name, count: r.count('count', 10000), within: seconds(r.text('within')), distinct: r.text('distinct', NAME, '') || null, suspect: t.suspect === undefined ? 0 : r.count('suspect', 10000), hours: r.count('hours', 720, 24), explain: r.text('explain') }
  })
  const rules = tables(body, 'rule', ruleFile).map((t): RuleKind => {
    const r = new Reader(t, `${ruleFile}, rule ${t.id}`, ['id', 'event', 'where', 'unless', 'limit', 'first_time', 'action', 'alert', 'explain', 'attack', 'report', 'unless_browser'])
    const action = r.text('action', /^(block|watch|off)$/) as Action
    const rule: RuleKind = {
      id: r.text('id', ID), module: name, events: new Set(r.list('event', NAME)), where: r.tests('where'), unless: r.tests('unless'), limits: r.list('limit', ID, []),
      firstTime: r.list('first_time', NAME, []), action, alert: r.flag('alert'), explain: r.text('explain'),
      attack: r.text('attack', /^(clear|likely|none)$/, action === 'block' ? 'clear' : 'none') as RuleKind['attack'], report: r.text('report', /^[A-Za-z0-9 .@\/-]{3,60}$/, ''), unlessBrowser: r.flag('unless_browser'),
    }
    for (const e of rule.events) if (!events.some(x => x.name === e)) throw new Error(`${ruleFile}, rule ${rule.id}: there is no event "${e}"`)
    for (const id of rule.limits) if (!limits.some(l => l.id === id)) throw new Error(`${ruleFile}, rule ${rule.id}: there is no limit "${id}"`)
    return rule
  })
  return { name, description: top.text('description'), detect, sources, events, limits, rules }
}

export function loadAll(folder: string, only?: string[]): Module[] {
  const names = readdirSync(folder).filter(n => !n.startsWith('.') && existsSync(join(folder, n, 'module.toml'))).sort()
  for (const n of only ?? []) if (!names.includes(n)) throw new Error(`There is no module "${n}" in ${folder}`)
  const all = names.filter(n => !only || only.includes(n)).map(n => loadModule(join(folder, n)))
  const ids = all.flatMap(m => [...m.rules.map(r => r.id), ...m.limits.map(l => l.id)])
  const twice = ids.find((id, i) => ids.indexOf(id) !== i)
  if (twice) throw new Error(`"${twice}" is used twice`)
  return all
}
