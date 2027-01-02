/** Lets Nginx write more into the access logs it has: first of all which website was asked for. Only the owner's command does this, never the service.
 *  The new fields come after the usual ones, so programs that read the normal format mostly go on working. */
import { mkdirSync, rmSync, statSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import type { Module } from './modules.ts'
import { NGINX, read, runs, settings, write } from './nginx-text.ts'
import { needRoot, run, yes } from './system.ts'

const BEFORE = '/var/lib/lazysec-update/nginx-before', NAME = 'lazysec', MARK = '# added by: lazysec-worker nginx-log on'
const COMBINED = '$remote_addr - $remote_user [$time_local] "$request" $status $body_bytes_sent "$http_referer" "$http_user_agent"', MAIN = `${COMBINED} "$http_x_forwarded_for"`
/** Nginx writes a quote inside a value as \x22, so nobody can make one of these up. */
const MORE = 'host="$host" port=$server_port time=$request_time upstream="$upstream_addr" upstream_status="$upstream_status" id=$request_id'
const FORMAT = `log_format ${NAME} '${COMBINED} ${MORE}'; ${MARK}`, ADDED = ` ' ${MORE}'`

export type Plan = { files: Map<string, string>; /** Logs with a format of their own. */ other: string[]; done: number }
/** What the files would become. `reads` says which logs lazysec reads; others are left alone. */
export function planLog(files: Map<string, string>, on: boolean, reads: (log: string) => boolean, usual = ''): Plan {
  const all = [...files].map(([file, text]) => ({ file, text, list: read(text, file) })), edits = new Map<string, { at: number; to: number; text: string }[]>(), other = new Set<string>()
  const edit = (file: string, at: number, to: number, text: string) => { const l = edits.get(file) ?? []; if (!l.some(e => e.at === at)) l.push({ at, to, text }); edits.set(file, l) }
  const formats = all.flatMap(f => f.list.filter(s => s.words[0]!.text === 'log_format' && s.words.length > 2).map(s => ({ file: f.file, s, name: s.words[1]!.text, value: s.words.slice(2).map(w => w.text).join(''), ours: f.text.slice(s.end, s.end + 1 + MARK.length + 1).includes(MARK) })))
  const logs = all.flatMap(f => f.list.filter(s => s.words[0]!.text === 'access_log' && s.words.length > 1).map(s => ({ file: f.file, s, log: s.words[1]!.text, format: s.words[2] })))
  let done = 0
  if (on) {
    const mine = formats.find(f => f.name === NAME), web = all.flatMap(f => f.list.filter(s => s.block && s.words[0]!.text === 'http').map(s => ({ file: f.file, s })))
    if (mine && !mine.ours) throw new Error(`There is already a log format called ${NAME} in ${mine.file}, which lazysec did not write`)
    if (web.length !== 1) throw new Error('The http part of the Nginx settings was not found')
    let needed = false
    for (const { file, s, log, format } of logs) {
      if (log === 'off' || !reads(log)) continue
      if (!format) { edit(file, s.words[1]!.end, s.words[1]!.end, ` ${NAME}`); needed = true; continue }
      if (format.text === 'combined') { edit(file, format.start, format.end, NAME); needed = true; continue }
      const f = formats.find(f => f.name === format.text)
      if (format.text === NAME || f?.value.includes(' host="$host"')) done++
      else if (f && (f.value === COMBINED || f.value === MAIN)) edit(f.file, f.s.end, f.s.end, ADDED)
      else other.add(log)
    }
    // Without any access_log, Nginx writes to the place it was built with.
    const none = usual && reads(usual) && !logs.some(l => !l.s.inside.length || (l.s.inside.length === 1 && l.s.inside[0] === 'http'))
    if ((needed && !mine) || none) {
      // On lines of their own, because each ends with a comment.
      const { file, s } = web[0]!, text = files.get(file)!, end = text.indexOf('\n', s.end)
      if (end < 0 || !/^\s*(#[^\n]*)?$/.test(text.slice(s.end + 1, end))) throw new Error(`In ${file}, put what follows "http {" on a line of its own first. Nothing was changed`)
      edit(file, end, end, `${mine ? '' : `\n    ${FORMAT}`}${none ? `\n    access_log ${usual} ${NAME}; ${MARK}` : ''}`)
    }
  } else {
    for (const { file, s, format } of logs) if (format?.text === NAME) edit(file, s.words[1]!.end, format.end, '')
  }
  const out = new Map<string, string>()
  for (const { file, text } of all) {
    let next = text
    for (const e of (edits.get(file) ?? []).sort((a, b) => b.at - a.at)) next = next.slice(0, e.at) + e.text + next.slice(e.to)
    if (!on) next = next.split('\n').filter(l => !l.trimEnd().endsWith(MARK)).join('\n').split(ADDED).join('')
    if (next !== text) out.set(file, next)
  }
  return { files: out, other: [...other], done }
}

/** Only the lines that change. */
export function changes(before: string, after: string): string[] {
  const own = (l: string) => l.trimEnd().endsWith(MARK), a = before.split('\n'), b = after.split('\n'), out: string[] = []
  for (const l of a) if (own(l) && !b.includes(l)) out.push(`- ${l.trim()}`)
  for (const l of b) if (own(l) && !a.includes(l)) out.push(`+ ${l.trim()}`)
  const x = a.filter(l => !own(l)), y = b.filter(l => !own(l))
  x.forEach((l, i) => { if (l !== y[i]) out.push(`- ${l.trim()}`, `+ ${(y[i] ?? '').trim()}`) })
  return out
}

const reading = (modules: Module[]) => { const globs = modules.filter(m => m.name === 'nginx').flatMap(m => m.sources).flatMap(s => s.type === 'file' ? s.paths : []).map(p => new Bun.Glob(p)); return (log: string) => globs.some(g => g.match(log)) }
function look(on: boolean, modules: Module[]): Plan & { old: Map<string, string> } {
  const old = new Map([...settings()].map(([, f]) => [f.real, f.text] as const))
  return { old, ...planLog(old, on, reading(modules), /--http-log-path=(\/\S+)/.exec(run(NGINX, '-V').text)?.[1]) }
}
/** True when this server has something to change: then the installation asks. */
export function couldLog(modules: Module[]): boolean { try { return runs() && look(true, modules).files.size > 0 } catch { return false } }

export function nginxLog(on: boolean, sure: boolean, modules: Module[]): number {
  needRoot()
  if (!runs()) throw new Error('Nginx does not run as a service here. For Nginx in a container, see "Nginx logs" in the README')
  const { old, files, other, done } = look(on, modules)
  for (const log of other) console.log(`${log} has a format of its own, so it stays as it is. To add the website yourself, see "Nginx logs" in the README.`)
  if (!files.size) { console.log(on ? done ? 'It is already on.' : 'There is no log here that could be changed.' : 'It was not on.'); return on && !done ? 1 : 0 }
  for (const f of files.keys()) { const s = statSync(f); if (s.uid !== 0 || s.mode & 0o022 || s.nlink !== 1) throw new Error(`Others than root may change ${f}, or it has a second name, so it is not touched. Nothing was changed`) }
  console.log(on ? 'Nginx will also write into its access logs which website was asked for, the port, the time it took, and which\nprogram behind it answered. These lines change:\n' : 'Nginx writes its logs as before. These lines change:\n')
  for (const [f, text] of files) console.log(`${f}\n${changes(old.get(f)!, text).map(l => `  ${l}`).join('\n')}\n`)
  if (!sure) { if (!process.stdin.isTTY) throw new Error('Use --yes to do it without a question'); if (!yes('Change this, and reload Nginx?')) { console.log('Nothing was changed.'); return 1 } }

  rmSync(BEFORE, { recursive: true, force: true }); mkdirSync(BEFORE, { recursive: true, mode: 0o700 })
  for (const f of files.keys()) writeFileSync(join(BEFORE, f.slice(1).replaceAll('/', '_')), old.get(f)!, { encoding: 'latin1', mode: 0o600 })
  const back = (why: string) => { for (const f of files.keys()) write(f, old.get(f)!); return new Error(`Nginx did not accept it, so everything is as it was: ${why.split('\n').find(l => /\[emerg\]/.test(l))?.slice(0, 300) ?? why.slice(0, 300)}`) }
  try { for (const [f, text] of files) write(f, text) } catch (e) { throw back((e as Error).message) }
  const test = run(NGINX, '-t')
  if (!test.ok) throw back(test.text)
  const reload = run('systemctl', 'reload', 'nginx.service')
  if (!reload.ok || !runs()) { const e = back(reload.text || 'it stopped'); run('systemctl', 'reload-or-restart', 'nginx.service'); throw e }
  console.log(on ? `It is on. The files as they were are in ${BEFORE}. To undo it: sudo lazysec-worker nginx-log off` : 'It is off.')
  return 0
}
