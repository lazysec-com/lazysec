/** lazysec-addon-nginx: the only part of lazysec that changes the settings of Nginx. It runs as root, only for a moment, and then stops. See addons/README.md. */
import { chmodSync, existsSync, mkdirSync, readdirSync, readFileSync, renameSync, rmSync, statSync, writeFileSync } from 'node:fs'
import { hostname } from 'node:os'
import { join } from 'node:path'
import { VERSION } from '../../../packages/worker/src/build.ts'
import { LIB, newestModules } from '../../../packages/worker/src/installed.ts'
import { loadAll } from '../../../packages/worker/src/modules.ts'
import { cidr, MOST, readCarefully, readWish, refusables, type Result, type SiteState, type Wish } from '../../../packages/worker/src/nginx-exchange.ts'
import { foreign, mistake, NGINX, runs, settings, write as replace } from '../../../packages/worker/src/nginx-text.ts'
import { needRoot, run } from '../../../packages/worker/src/system.ts'
import { apply, edits, find, FOLDER, HTTP, line, SERVER, type Found } from './find.ts'
import { write } from './text.ts'

const ASKED = '/var/lib/lazysec/nginx-asked', WISHES = '/var/lib/lazysec/nginx-wishes.json', OWN = '/var/lib/lazysec-nginx', KNOWN = `${OWN}/known.json`, STATE = `${OWN}/state.json`, BEFORE = `${OWN}/before`
/** Programs that write the settings of Nginx themselves, and would remove the line. */
const PANELS = [['/usr/local/cpanel', 'cPanel'], ['/usr/local/psa', 'Plesk'], ['/usr/local/hestia', 'Hestia'], ['/usr/local/CyberCP', 'CyberPanel'], ['/usr/local/directadmin', 'DirectAdmin'], ['/www/server/panel', 'aaPanel'], ['/home/clp', 'CloudPanel'], ['/usr/local/ispconfig', 'ISPConfig']] as const
/** What is in force. Only root can change it, so a worker that lost its memory, or was taken over, opens nothing by leaving something out. */
type Known = { format: 1; refuse: boolean; rules: string[]; except: Wish['except']; fresh: boolean; friends: string[]; sites: Record<string, boolean>; repairs: Result['repairs'] }
type Files = ReturnType<typeof settings>

const save = (file: string, v: unknown, mode: number) => { writeFileSync(`${file}.new`, JSON.stringify(v) + '\n', { mode }); chmodSync(`${file}.new`, mode); renameSync(`${file}.new`, file) }
const readJson = <T>(file: string): T | undefined => { try { return JSON.parse(readFileSync(file, 'utf8')) as T } catch (e) { if ((e as { code?: string }).code === 'ENOENT') return undefined; throw new Error(`${file} is damaged. Nothing was changed`) } }

/** The processes that answer visitors, and when the newest of them started: that is when Nginx last read its settings. */
function workers(): { pids: string; since: number; main: string } {
  const main = run('systemctl', 'show', '-p', 'MainPID', '--value', 'nginx.service').text, up = Number(readFileSync('/proc/uptime', 'utf8').split(' ')[0]) * 1000, pids: string[] = []
  let since = 0
  if (/^[1-9]\d*$/.test(main)) for (const p of readdirSync('/proc')) if (/^\d+$/.test(p)) try {
    const s = readFileSync(`/proc/${p}/stat`, 'latin1'), f = s.slice(s.lastIndexOf(')') + 2).split(' ')
    if (f[1] === main) { pids.push(p); since = Math.max(since, Date.now() - up + Number(f[19]) * 10) }
  } catch { /* it ended */ }
  return { pids: pids.sort().join(' '), since, main }
}
/** An old process finishes what it began, but takes no new visitor. */
const leaves = (pid: string) => { try { return readFileSync(`/proc/${pid}/cmdline`, 'latin1').includes('shutting down') } catch { return true } }
/** True while Nginx has not even begun to reload, because it is still busy with the reload before: if a port is taken, it tries that for some seconds. */
const waits = (main: string) => { try { return (parseInt(/^ShdPnd:\s*([0-9a-f]+)/m.exec(readFileSync(`/proc/${main}/status`, 'latin1'))?.[1]?.slice(-1) ?? '0', 16) & 1) === 1 } catch { return false } }
/** Nginx can accept new settings and then go on with the old ones, for example if a port is taken. So see if its processes really changed. */
async function reload(): Promise<string> {
  const before = workers().pids.split(' '), r = run('systemctl', 'reload', 'nginx.service')
  if (!r.ok) return r.text.slice(0, 300) || 'the reload failed'
  // New processes can also come from that reload before. So they must stay the same for a moment.
  for (let end = Date.now() + 6000, last = '', same = 0; Date.now() < end || same; await Bun.sleep(50)) {
    const { pids, main } = workers(), ok = pids !== '' && !waits(main) && pids.split(' ').some(p => !before.includes(p)) && before.every(leaves), now = pids.split(' ').filter(p => !leaves(p)).join(' ')
    same = ok && now === last ? same + 1 : 0; last = now
    if (same >= 6) return runs() ? '' : 'Nginx stopped'
  }
  return 'Nginx did not take over its new settings. The reason is in: journalctl -u nginx, or /var/log/nginx/error.log'
}

const fits = (): string => !existsSync(NGINX) ? 'Nginx is not installed on this server itself' : !runs() ? 'Nginx does not run as a service here: systemctl status nginx' : / --without-http_(map|rewrite)_module/.test(run(NGINX, '-V').text) ? 'This Nginx was built without the parts "map" and "rewrite"' : ''
const closed = (): string => {
  const panel = PANELS.find(([f]) => existsSync(f))
  return panel ? `${panel[1]} writes the settings of Nginx on this server and could remove the protection of a private website` : / --without-http_geo_module/.test(run(NGINX, '-V').text) ? 'This Nginx cannot tell networks apart (its part "geo" is missing). On Ubuntu and Debian: sudo apt install nginx-core' : ''
}

type Plan = { files: Files; found: Found; next: Map<string, string>; blocked: Map<string, string> }
/** What the files of the websites become. Files that are not root's alone are left as they are. */
function plan(on: boolean): Plan {
  const files = settings(), found = find(files, hostname()), blocked = new Map<string, string>(), next = new Map<string, string>()
  for (const [file, list] of edits(files, found, on)) {
    const why = foreign(file)
    if (why) blocked.set(file, why); else next.set(file, apply([...files.values()].find(f => f.real === file)!.text, list))
  }
  if (blocked.has(found.http.file)) throw new Error(`${found.http.file} cannot be changed: ${blocked.get(found.http.file)}`)
  return { files, found, next, blocked }
}
/** Writes, lets Nginx check it, and reloads it if that is needed now. Anything that goes wrong brings everything back. */
async function change(next: Map<string, string>, needed: (when: Map<string, number>) => boolean): Promise<void> {
  const old = new Map<string, string | undefined>(), when = new Map<string, number>()
  mkdirSync(FOLDER, { recursive: true, mode: 0o700 })
  for (const f of next.keys()) { const there = existsSync(f); old.set(f, there ? readFileSync(f, 'latin1') : undefined); if (there) when.set(f, statSync(f).mtimeMs) }
  rmSync(BEFORE, { recursive: true, force: true }); mkdirSync(BEFORE, { recursive: true, mode: 0o700 })
  for (const [f, text] of old) if (text !== undefined) writeFileSync(join(BEFORE, f.slice(1).replaceAll('/', '_')), text, { encoding: 'latin1', mode: 0o600 })
  const put = (f: string, text: string) => { if (existsSync(f)) replace(f, text); else writeFileSync(f, text, { encoding: 'latin1', mode: 0o600 }) }
  // The own files first: a line must never point to nothing.
  const order = (a: string, b: string) => Number(b.startsWith(FOLDER)) - Number(a.startsWith(FOLDER))
  const back = (why: string) => {
    for (const f of [...old.keys()].sort((a, b) => order(b, a))) { const text = old.get(f); if (text === undefined) rmSync(f, { force: true }); else put(f, text) }
    return new Error(`Nginx did not accept the change, so everything is as it was: ${why}`)
  }
  try { for (const f of [...next.keys()].sort(order)) put(f, next.get(f)!) } catch (e) { throw back((e as Error).message) }
  const test = run(NGINX, '-t')
  if (!test.ok) throw back(mistake(test.text) ?? test.text.slice(0, 300))
  if (!needed(when)) return
  const wrong = await reload()
  if (wrong) { const e = back(wrong); run('systemctl', 'reload-or-restart', 'nginx.service'); throw e }
}

const describe = (p: Plan, known: Known, no: string): SiteState[] => p.found.sites.slice(0, MOST.sites).map(s => {
  const why = s.blocks.map(b => line(b).good || p.next.has(b.file) ? '' : p.blocked.get(b.file) ?? 'the line of lazysec is missing').find(Boolean) ?? ''
  return { name: s.name, names: s.names.slice(0, 50), files: s.files.slice(0, 20), private: known.sites[s.name] ?? (!no && known.fresh), ready: !why, problem: why, own: s.own, forwards: s.forwards }
})
const usable = (name: string) => /^[\x21-\x7e]{0,253}$/.test(name)

/** What the service does, whenever the worker asks, files change, or five minutes passed. */
async function work(): Promise<boolean> {
  rmSync(ASKED, { force: true }) // first: whoever asks while this runs starts it again
  mkdirSync(OWN, { recursive: true, mode: 0o755 })
  const last = readJson<Result>(STATE), known: Known = readJson<Known>(KNOWN) ?? { format: 1, refuse: false, rules: [], except: [], fresh: false, friends: [], sites: {}, repairs: [] }, first = !existsSync(KNOWN)
  const result: Result = { format: 1, version: VERSION, at: Date.now(), done: last?.done ?? 0, state: 'ok', text: '', closed: '', refuse: known.refuse, rules: known.rules, friends: known.friends.length, fresh: known.fresh, sites: last?.sites ?? [], repairs: known.repairs }
  try {
    const why = fits()
    if (why) throw new Error(why)
    result.closed = closed()
    const modules = loadAll(newestModules(join(LIB, 'current/modules'))), possible = refusables(modules), p = plan(true)
    let wish: Wish | undefined, wrong = ''
    try { wish = readWish(readCarefully(WISHES)) } catch (e) { if ((e as { code?: string }).code !== 'ENOENT') wrong = (e as Error).message.startsWith('The wishes') ? (e as Error).message : 'The wishes of the worker cannot be read' }
    // Every website keeps what it has, until somebody says otherwise. New ones begin as the owner chose.
    const next: Known = { ...known, sites: { ...known.sites } }
    if (wish) Object.assign(next, { refuse: wish.refuse, rules: wish.rules.filter(r => possible.some(x => x.id === r)), except: wish.except, fresh: wish.fresh, friends: wish.friends.map(f => cidr(f)!) })
    for (const s of p.found.sites) if (usable(s.name) && (s.name in next.sites || Object.keys(next.sites).length < 2 * MOST.sites)) next.sites[s.name] = { private: true, public: false }[wish?.sites[s.name] as string] ?? next.sites[s.name] ?? (first ? false : next.fresh && !result.closed)
    const closing = !result.closed, make = (sites: [string, boolean][]) => write({ refuse: next.refuse ? possible.filter(r => next.rules.includes(r.id)) : [], except: next.except, fresh: closing && next.fresh, friends: next.friends, sites: new Map(closing ? sites : []) })
    const now = (f: string) => existsSync(f) ? readFileSync(f, 'latin1') : '', text = make(Object.entries(next.sites)), own = new Map(([[HTTP, text.http], [SERVER, text.server]] as const).filter(([f, t]) => now(f) !== t))
    // A line that was there and is gone. Only then somebody has to know.
    const lost = first ? [] : p.found.sites.filter(s => known.sites[s.name] !== undefined && last?.sites.some(x => x.name === s.name && x.ready) && s.blocks.some(b => p.next.has(b.file) && !line(b).good))
    // Did somebody choose something, or are there new rules? That a website was added is no reason to reload Nginx: until then, it is treated as new.
    const meant = (k: Known) => JSON.stringify([k.refuse, k.rules, k.except, k.fresh, k.friends, Object.entries(k.sites).filter(([n]) => n in known.sites)]), asked = first || meant(known) !== meant(next) || make(Object.entries(next.sites).filter(([n]) => n in known.sites)).http !== now(HTTP)
    if (own.size || p.next.size || asked) {
      // Somebody may be in the middle of changing these files. Then Nginx still has the old ones, and the line will be there when they reload it.
      await change(new Map([...own, ...p.next]), when => { const loaded = workers().since; return asked || [...p.next.keys()].some(f => (when.get(f) ?? 0) <= loaded + 100) })
    }
    next.repairs = [...known.repairs, ...lost.map(s => ({ at: Date.now(), site: s.name }))].slice(-20)
    save(KNOWN, next, 0o600)
    Object.assign(result, { refuse: next.refuse, rules: next.rules, friends: next.friends.length, fresh: next.fresh, sites: describe(p, next, result.closed), repairs: next.repairs })
    if (wish) result.done = wish.number
    const open = result.sites.filter(s => s.private && !s.ready)
    if (wrong) throw new Error(wrong)
    if (result.closed && Object.values(next.sites).includes(true)) throw new Error(`Private websites are open: ${result.closed}`)
    if (open.length) throw new Error(`${open.map(s => s.name || '(no name)').slice(0, 5).join(', ')} should be private, but cannot be closed: ${open[0]!.problem}`)
  } catch (e) { result.state = 'problem'; result.text = (e as Error).message.slice(0, 500) }
  save(STATE, result, 0o644)
  console.log(result.state === 'ok' ? `${result.sites.length} websites, ${result.sites.filter(s => s.private).length} private. Attacks are ${result.refuse ? '' : 'not '}refused.` : result.text)
  return result.state === 'ok'
}

/** systemd does not watch the files while this runs. So look once more at the end; what still slips through is found by the timer. */
const again = () => { try { return plan(true).next.size > 0 } catch { return false } }

/** For the owner, before anything is changed. */
function preview(): void {
  const p = plan(true), all = [...p.next]
  const shown = all.slice(0, 40)
  console.log(`lazysec gets a folder of its own, ${FOLDER}, and one line in the http part and in each website:\n`)
  for (const [f] of shown) console.log(`  ${f}  ${edits(p.files, p.found, true).get(f)!.filter(e => e.text).map(e => e.text.trim()).filter((t, i, l) => l.indexOf(t) === i).join('  ')}`)
  if (all.length > shown.length) console.log(`  and ${all.length - shown.length} more files`)
  for (const [f, why] of p.blocked) console.log(`  ${f}  stays as it is: ${why}`)
  console.log(`\nWebsites that you add later get the same line. Nothing is refused and no website is private until you choose that.`)
  const no = closed()
  if (no) console.log(`\nWebsites cannot be made private here. ${no}.`)
}
/** Which websites anybody can open once this add-on is gone. */
function opens(): string[] { const k = readJson<Known>(KNOWN); return k ? Object.entries(k.sites).filter(([, p]) => p).map(([n]) => n || '(no name)') : [] }
async function remove(): Promise<void> {
  if (!existsSync(NGINX)) { rmSync(OWN, { recursive: true, force: true }); console.log('Nginx is not here any more, so there is nothing to undo.'); return }
  const { next, blocked } = plan(false)
  if (blocked.size) throw new Error(`Take the line "include ${SERVER};" out of ${[...blocked.keys()].join(', ')} yourself first, then try again. lazysec does not change it: ${[...blocked.values()][0]}`)
  if (next.size) await change(next, () => true)
  rmSync(FOLDER, { recursive: true, force: true }); rmSync(OWN, { recursive: true, force: true })
  console.log('The settings of Nginx are as they were before.')
}

try {
  switch (process.argv[2]) {
    case 'version': console.log(VERSION); break
    case 'fits': { needRoot(); const why = fits(); if (why) { console.log(why); process.exit(1) } settings(); break }
    case 'preview': needRoot(); preview(); break
    case 'run': { needRoot(); for (let i = 0; i < 4 && await work() && again(); i++); break }
    case 'opens': needRoot(); for (const s of opens()) console.log(s); break
    case 'remove': needRoot(); await remove(); break
    default: throw new Error('This belongs to lazysec-worker. See: sudo lazysec-worker addon list')
  }
  process.exit(0)
} catch (e) { console.error(`Error: ${(e as Error).message}`); process.exit(1) }
