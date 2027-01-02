/** What the worker and the add-on nginx tell each other, through two files. The worker has no root rights, so the add-on believes nothing it reads here. */
import { closeSync, constants, fstatSync, openSync, readSync } from 'node:fs'
import { address, network, type Net } from './ip.ts'
import type { Module, RuleKind } from './modules.ts'

/** What the worker would like. Names of websites and rules, and addresses: nothing that could become a path, a command or a line of settings. */
export type Wish = {
  format: 1
  /** The add-on sends it back in `done`. */
  number: number
  refuse: boolean
  /** Rules whose attacks are refused. */
  rules: string[]
  /** Not refused on this website. */
  except: { rule: string; site: string }[]
  /** Websites by the first name in their settings. One that is not here stays as it is. */
  sites: Record<string, 'private' | 'public'>
  /** Websites that are new begin as private. */
  fresh: boolean
  /** Who may open private websites. */
  friends: string[]
}
export type SiteState = {
  name: string; names: string[]; files: string[]; private: boolean
  /** Its settings contain the line of lazysec, in a place where it counts. */
  ready: boolean
  /** Why not. */
  problem: string
  /** It has allow or deny rules of its own. */
  own: boolean
  /** It only sends visitors on to another address. */
  forwards: boolean
}
export type Result = {
  format: 1; version: string; at: number; done: number; state: 'ok' | 'problem'; text: string
  /** Why websites cannot be made private on this server, or ''. */
  closed: string
  refuse: boolean; rules: string[]; friends: number; fresh: boolean; sites: SiteState[]
  /** When the line had disappeared from a website, and was put back. */
  repairs: { at: number; site: string }[]
}
export const MOST = { sites: 2000, friends: 2000, except: 1000, size: 1_000_000 }

/** Attacks that nobody else does, seen in the address alone. Only these are clear enough to refuse at the first request. */
export const refusable = (r: RuleKind) => r.module === 'nginx' && r.attack === 'clear' && r.action === 'block' && r.events.has('request') && !r.unless.length && !r.firstTime.length && !r.unlessBrowser
  && r.where.length === 1 && ['path', 'url'].includes(r.where[0]!.field) && r.where[0]!.match instanceof RegExp && /^(?!.*\(\?<)[\x20-\x7e]+$/.test(r.where[0]!.match.source)
export const refusables = (modules: Module[]) => modules.filter(m => m.name === 'nginx').flatMap(m => m.rules).filter(refusable)

/** A file in a folder that somebody else may change: never through a link, never a pipe, never too much. */
export function readCarefully(file: string, most = MOST.size): string {
  const f = openSync(file, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK)
  try {
    const s = fstatSync(f)
    if (!s.isFile() || s.size > most) throw new Error('not a normal file')
    const all = Buffer.alloc(most + 1); let n = 0
    for (let got; n <= most && (got = readSync(f, all, n, all.length - n, null));) n += got
    if (n > most) throw new Error('too large')
    return all.toString('utf8', 0, n)
  } finally { closeSync(f) }
}

/** One way to write an address or a network, or undefined. */
export function cidr(text: string): string | undefined {
  const net = network(text), [ip, size] = text.split('/')
  return !net || !address(ip!) ? undefined : size === undefined ? address(ip!) : `${first(net)}/${Number(size)}`
}
const first = (n: Net) => address(n.v === 4 ? [24n, 16n, 8n, 0n].map(s => (n.from >> s) & 255n).join('.') : Array.from({ length: 8 }, (_, i) => ((n.from >> BigInt(112 - i * 16)) & 0xffffn).toString(16)).join(':'))!

const SITE = /^[\x21-\x7e]{0,253}$/, RULE = /^[a-z][a-z0-9-]{0,59}$/
/** Checks every value. Throws for anything that is not exactly as it should be, and never repeats what it read. */
export function readWish(text: string): Wish {
  const no = (what: string): never => { throw new Error(`The wishes of the worker are not valid (${what})`) }
  let v: Record<string, unknown>
  try { v = JSON.parse(text) as Record<string, unknown> } catch { return no('not JSON') }
  if (typeof v !== 'object' || !v || Array.isArray(v) || v.format !== 1) return no('format')
  const flag = (k: string) => typeof v[k] === 'boolean' ? v[k] as boolean : no(k), list = (k: string, most: number): unknown[] => { const l = v[k]; return Array.isArray(l) && l.length <= most ? l : no(k) }
  if (!Number.isSafeInteger(v.number) || (v.number as number) < 0) no('number')
  const rules = list('rules', 200).map(r => typeof r === 'string' && RULE.test(r) ? r : no('rules'))
  const except = list('except', MOST.except).map(x => { const { rule, site } = (x ?? {}) as Record<string, unknown>; return typeof rule === 'string' && RULE.test(rule) && typeof site === 'string' && SITE.test(site) ? { rule, site } : no('except') })
  const friends = [...new Set(list('friends', MOST.friends).map(f => { const c = typeof f === 'string' && f.length < 60 ? cidr(f) : undefined, n = c && network(c); return c && n && n.to - n.from < (n.v === 4 ? 1n << 24n : 1n << 96n) ? c : no('friends') }))]
  const named = v.sites
  if (typeof named !== 'object' || !named || Array.isArray(named)) return no('sites')
  const entries = Object.entries(named as Record<string, unknown>)
  if (entries.length > MOST.sites || entries.some(([k, x]) => !SITE.test(k) || (x !== 'private' && x !== 'public'))) no('sites')
  return { format: 1, number: v.number as number, refuse: flag('refuse'), rules, except, sites: Object.fromEntries(entries) as Wish['sites'], fresh: flag('fresh'), friends }
}
