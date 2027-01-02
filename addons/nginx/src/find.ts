/** Finds the websites in the settings of Nginx, and where the line of lazysec is or belongs. Changes nothing. */
import { dirname, join } from 'node:path'
import { read, type Statement } from '../../../packages/worker/src/nginx-text.ts'

export const FOLDER = '/etc/nginx/lazysec', HTTP = `${FOLDER}/http.conf`, SERVER = `${FOLDER}/server.conf`
type File = { real: string; text: string }
type Item = { file: string; s: Statement; path: string[]; /** For an include: how many of the next items came from it. */ brings: number }
export type Site = { name: string; names: string[]; files: string[]; blocks: Block[]; own: boolean; forwards: boolean }
type Block = { file: string; start: number; items: Item[] }
export type Found = { sites: Site[]; http: { file: string; s: Statement }; httpLine: boolean }
export type Edit = { at: number; to: number; text: string }

const word = (s: Statement) => s.words[0]!.text
const ours = (s: Statement, file: string) => !s.block && word(s) === 'include' && s.words[1]?.text === file

/** Nginx's first name for a website, which is also its variable $server_name. */
function names(items: Item[], hostname: string): string[] {
  const all = items.filter(i => !i.path.length && word(i.s) === 'server_name').flatMap(i => i.s.words.slice(1).map(w => w.text))
  return (all.length ? all : ['']).map(n => n === '$hostname' ? hostname.toLowerCase() : n.startsWith('~') ? n : n.toLowerCase().replace(/^\./, ''))
}

/** `files`: every file that Nginx reads, in its order, under the name that it uses. The first is nginx.conf. */
export function find(files: Map<string, File>, hostname: string): Found {
  const main = [...files.keys()][0]
  if (!main) throw new Error('The settings of Nginx were not found')
  const folder = dirname(main), parsed = new Map<string, Statement[]>(), blocks: Block[] = [], seen = new Set<string>()
  const list = (f: File) => { let l = parsed.get(f.real); if (!l) parsed.set(f.real, l = read(f.text, f.real)); return l }
  let http: Found['http'] | undefined, httpLine = false, current: Block | undefined, lines = 0
  const walk = (name: string, outside: string[], depth: number) => {
    const file = files.get(name)!
    if (depth > 30 || ++lines > 20000) throw new Error('The files of Nginx include each other too often')
    for (const s of list(file)) {
      const path = [...outside, ...s.inside], inServer = path[0] === 'http' && path[1] === 'server'
      if (s.block && word(s) === 'http' && !path.length) { if (http) throw new Error('The settings have two http parts'); http = { file: file.real, s } }
      if (path.length === 1 && path[0] === 'http') {
        if (ours(s, HTTP)) { httpLine = true; continue }
        if (s.block && word(s) === 'server' && s.words.length === 1) {
          // The same file can be included twice.
          current = { file: file.real, start: s.end + 1, items: [] }
          if (!seen.has(`${file.real} ${s.end}`)) { seen.add(`${file.real} ${s.end}`); blocks.push(current) }
          continue
        }
      }
      let item: Item | undefined
      if (inServer) current!.items.push(item = { file: file.real, s, path: path.slice(2), brings: 0 })
      if (s.block || word(s) !== 'include' || !s.words[1] || s.words[1].text.startsWith(FOLDER + '/')) continue
      const want = join(s.words[1].text.startsWith('/') ? '/' : folder, s.words[1].text), glob = /[*?[]/.test(want) ? new Bun.Glob(want) : undefined, before = current?.items.length ?? 0
      for (const f of files.keys()) { const plain = join(f); if (glob ? glob.match(plain) : plain === want) walk(f, path, depth + 1) }
      if (item) item.brings = current!.items.length - before
    }
  }
  walk(main, [], 0)
  if (!http) throw new Error('The http part of the settings was not found')
  const sites = new Map<string, Site>()
  for (const b of blocks) {
    const all = names(b.items, hostname), name = all[0]!, site = sites.get(name) ?? { name, names: [], files: [], blocks: [], own: false, forwards: true }, top = b.items.filter(i => !i.path.length)
    site.blocks.push(b); site.names = [...new Set([...site.names, ...all])]; site.files = [...new Set([...site.files, b.file])]
    site.own ||= b.items.some(i => ['allow', 'deny'].includes(word(i.s)) && i.path.every(p => p === 'location'))
    site.forwards &&= top.some(i => word(i.s) === 'return' && /^30[1278]$/.test(i.s.words[1]?.text ?? '')); sites.set(name, site)
  }
  return { sites: [...sites.values()], http, httpLine }
}

/** True for what can only refuse a visitor: an `if` that holds nothing but `return 4xx`. */
const refuses = (items: Item[]) => items.length > 0 && items.every(i => (!i.path.length && i.s.block && word(i.s) === 'if') || (i.path.length === 1 && i.path[0] === 'if' && word(i.s) === 'return' && /^4\d\d$/.test(i.s.words[1]?.text ?? '')))

/** The line of lazysec in one server block: the one that counts, and others that do not. It counts only if nothing before it can answer a visitor. */
export function line(b: Block): { good: Item | undefined; bad: Item[] } {
  let good: Item | undefined, late = false
  const bad: Item[] = []
  for (const i of b.items) {
    if (!i.path.length && ours(i.s, SERVER)) { if (late || good) bad.push(i); else good = i; continue }
    const w = word(i.s)
    if (!i.path.length && ['return', 'rewrite', 'break'].includes(w)) late = true
    if (i.path[0] === 'if' && w !== 'set' && !(w === 'return' && i.path.length === 1 && /^4\d\d$/.test(i.s.words[1]?.text ?? ''))) late = true
  }
  return { good, bad }
}
/** True for what neither answers a visitor nor changes the request. */
const harmless = (items: Item[]) => items.every(i => !i.path.length && !i.s.block && ['allow', 'deny', 'access_log', 'error_log'].includes(word(i.s)))
/** Directly after `{`, but behind an include that only refuses: another program may insist on being the first. Before that one, it may have other lines. */
function place(b: Block): number {
  let at = b.start
  for (let n = 0; n < b.items.length;) {
    const i = b.items[n]!, brought = b.items.slice(n + 1, n + 1 + i.brings)
    if (i.file !== b.file || word(i.s) !== 'include' || ours(i.s, SERVER)) break
    if (refuses(brought)) at = i.s.end + 1; else if (!harmless(brought)) break
    n += 1 + i.brings
  }
  return at
}
/** Without a comment of its own, because a website may be written on one line. */
function insert(text: string, at: number, block: number, file: string): Edit {
  const rest = /^[ \t]*(#[^\n]*?)?(\r?)\n/.exec(text.slice(at)), indent = /^[ \t]*/.exec(text.slice(text.lastIndexOf('\n', block) + 1))![0]
  return { at, to: at, text: rest ? `${rest[2]}\n${indent}    include ${file};` : ` include ${file};` }
}
function take(text: string, s: Statement): Edit {
  const end = s.end + 1, alone = /^[ \t]*(#[^\n]*)?(\r?\n|$)/.test(text.slice(end)), space = (alone ? /(\r?\n)?[ \t]*$/ : /[ \t]*$/).exec(text.slice(0, s.words[0]!.start))![0]
  return { at: s.words[0]!.start - space.length, to: end, text: '' }
}

/** What has to change so that every website has the line once, in a place where it counts; or, with `on` false, so that none has it. */
export function edits(files: Map<string, File>, found: Found, on: boolean): Map<string, Edit[]> {
  const out = new Map<string, Edit[]>(), texts = new Map([...files.values()].map(f => [f.real, f.text]))
  const add = (file: string, e: Edit) => { const l = out.get(file) ?? []; if (!l.some(x => x.at === e.at && x.text === e.text)) l.push(e); out.set(file, l) }
  const httpLines = [...files.values()].flatMap(f => read(f.text, f.real).filter(s => ours(s, HTTP)).map(s => ({ file: f.real, s })))
  if (on && !found.httpLine) { const { file, s } = found.http; add(file, insert(texts.get(file)!, s.end + 1, s.words[0]!.start, HTTP)) }
  if (!on) for (const { file, s } of httpLines) add(file, take(texts.get(file)!, s))
  for (const site of found.sites) for (const b of site.blocks) {
    const { good, bad } = line(b)
    for (const i of on ? bad : [...(good ? [good] : []), ...bad]) add(i.file, take(texts.get(i.file)!, i.s))
    if (on && !good) add(b.file, insert(texts.get(b.file)!, place(b), b.start - 1, SERVER))
  }
  return out
}
export function apply(text: string, list: Edit[]): string {
  for (const e of list.toSorted((a, b) => b.at - a.at || b.to - a.to)) text = text.slice(0, e.at) + e.text + text.slice(e.to)
  return text
}
