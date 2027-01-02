/** Installing, updating and removing, as root. Every version has its own folder, so going back is only changing a link. */
import { chmodSync, chownSync, copyFileSync, existsSync, lstatSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, readlinkSync, realpathSync, renameSync, rmSync, statSync, symlinkSync, writeFileSync } from 'node:fs'
import { basename, dirname, join } from 'node:path'
import { hostname } from 'node:os'
import { PORT, writeInvite } from '@lazysec/api'
import { BUILD, VERSION } from './build.ts'
import { ADDONS, addonsHere, addonState, callAddon, dropAddon, fetchAddon, forgetAddon, installedAddon, listAddons, switchAddon, type Addon } from './addons.ts'
import { addKey, readKeys } from './keys.ts'
import { Catalog } from './catalog.ts'
import UNIT from '../../../install/lazysec-docker.service' with { type: 'text' }
import { DOCKER, fits, HELPER, listContainers } from './docker.ts'
import { LIB, newestModules, packageOf } from './installed.ts'
import { loadAll, loadModule, toml, type Module } from './modules.ts'
import { couldLog, nginxLog } from './nginx-log.ts'
import { decide, fetchPackage, MODULES, newer, newest, NotThere, type Release, type Setting, type State } from './release.ts'
import { testModules } from './samples.ts'
import { tailscaleAddress } from './server.ts'
import { findFiles } from './sources.ts'
import { Store } from './store.ts'
import { must, needRoot, run, yes } from './system.ts'

const BIN = '/usr/local/bin/lazysec-worker', SYSTEMD = '/etc/systemd/system', ETC = '/etc/lazysec', CONFIG = `${ETC}/config.toml`
export const DATA = '/var/lib/lazysec', UPDATES = '/var/lib/lazysec-update', REQUEST = `${DATA}/update-requested`, ASKED = `${UPDATES}/asked`
const UNITS = ['lazysec-worker.service', 'lazysec-update.service', 'lazysec-update.timer', 'lazysec-update.path'], STARTED = UNITS.filter(u => u !== 'lazysec-update.service')

const replaceLink = (to: string, link: string) => { rmSync(`${link}.new`, { force: true }); symlinkSync(to, `${link}.new`); renameSync(`${link}.new`, link) }
/** All settings are optional, and so is the file. */
const settings = () => existsSync(CONFIG) ? toml(CONFIG) : {}
const current = () => { try { return readlinkSync(join(LIB, 'current')) } catch { return undefined } }

/** Copies only the files a version is made of, with safe rights. */
function place(from: string, version: string) {
  const to = join(LIB, version), next = `${to}.new`, copy = (file: string, mode: number) => { mkdirSync(dirname(join(next, file)), { recursive: true, mode: 0o755 }); copyFileSync(join(from, file), join(next, file)); chmodSync(join(next, file), mode) }
  if (!/^\d+\.\d+\.\d+$/.test(version)) throw new Error('This is not a version')
  mkdirSync(LIB, { recursive: true, mode: 0o755 }); rmSync(next, { recursive: true, force: true })
  copy('lazysec-worker', 0o755)
  for (const u of UNITS) copy(u, 0o644)
  for (const m of readdirSync(join(from, 'modules'))) for (const f of readdirSync(join(from, 'modules', m))) if (f.endsWith('.toml')) copy(join('modules', m, f), 0o644)
  for (const f of ['', 'modules', ...readdirSync(join(next, 'modules')).map(m => join('modules', m))]) chmodSync(join(next, f), 0o755)
  rmSync(`${to}.old`, { recursive: true, force: true })
  if (existsSync(to)) renameSync(to, `${to}.old`)
  renameSync(next, to); rmSync(`${to}.old`, { recursive: true, force: true })
}
function start(version: string) {
  const folder = join(LIB, version)
  replaceLink(version, join(LIB, 'current'))
  for (const u of UNITS) { copyFileSync(join(folder, u), join(SYSTEMD, `${u}.new`)); chmodSync(join(SYSTEMD, `${u}.new`), 0o644); renameSync(join(SYSTEMD, `${u}.new`), join(SYSTEMD, u)) }
  must('systemctl', 'daemon-reload')
  run('systemctl', 'reset-failed', 'lazysec-worker.service')
  run('systemctl', 'restart', 'lazysec-worker.service')
}
/** The right program runs, answers, and is still the same one a few seconds later. */
async function healthy(version: string): Promise<boolean> {
  const pid = () => { const p = run('systemctl', 'show', '-p', 'MainPID', '--value', 'lazysec-worker.service').text; try { return realpathSync(`/proc/${p}/exe`) === join(LIB, version, 'lazysec-worker') ? p : '' } catch { return '' } }
  let port: unknown = 9119
  try { port = settings().port ?? 9119 } catch { /* damaged: the worker says so itself */ }
  for (let i = 0; i < 30; i++) {
    await Bun.sleep(1000)
    const first = pid()
    if (!first) continue
    // Without a key: that it asks for one is enough.
    const answer = await fetch(`http://127.0.0.1:${port}/v1/hello`, { signal: AbortSignal.timeout(3000) }).then(r => r.status, () => 0)
    if (answer !== 401 && answer !== 429) continue
    await Bun.sleep(6000)
    return pid() === first
  }
  return false
}
/** Starts a version. If it does not work, the one before comes back. */
async function change(version: string): Promise<boolean> {
  const before = current()
  start(version)
  if (await healthy(version)) {
    for (const f of readdirSync(LIB)) if (![version, before, 'current', 'addons'].includes(f) && !f.startsWith('download-') && !f.startsWith('modules-')) rmSync(join(LIB, f), { recursive: true, force: true })
    return true
  }
  if (before && before !== version && existsSync(join(LIB, before))) {
    start(before)
    if (!await healthy(before)) throw new Error(`Version ${version} does not work, and ${before} did not start again either. See: journalctl -u lazysec-worker`)
  }
  return false
}

/** Changes one line of the settings, and leaves the others and the comments alone. */
export function withSetting(text: string, name: string, value: string): string {
  const line = `${name} = ${value}`, old = new RegExp(`^[ \\t]*${name}[ \\t]*=.*$`, 'm')
  return old.test(text) ? text.replace(old, () => line) : `${text}${text && !text.endsWith('\n') ? '\n' : ''}${line}\n`
}
export function setSetting(name: string, value: string) {
  needRoot()
  const text = existsSync(CONFIG) ? readFileSync(CONFIG, 'utf8') : ''
  writeFileSync(`${CONFIG}.new`, withSetting(text, name, value), { mode: 0o644 }); chmodSync(`${CONFIG}.new`, 0o644)
  try { toml(`${CONFIG}.new`) } catch (e) { rmSync(`${CONFIG}.new`); throw e }
  renameSync(`${CONFIG}.new`, CONFIG)
}

export type Answers = { yes: boolean; blocking: string | undefined; updates: string | undefined; nginx: string | undefined }

export async function install(given: Answers): Promise<number> {
  needRoot()
  const from = dirname(realpathSync(process.execPath)), ask = !given.yes
  if (!existsSync(join(from, 'modules')) || !existsSync(join(from, UNITS[0]!))) throw new Error('Run this from the unpacked download')
  if (!existsSync('/run/systemd/system')) throw new Error('This system does not use systemd')
  for (const g of ['adm', 'systemd-journal']) if (!run('getent', 'group', g).ok) throw new Error(`This system has no group ${g}. Ubuntu 22.04 and Debian 12, or newer, are supported`)
  if (ask && !process.stdin.isTTY) throw new Error('There is nobody to answer the questions. Use --yes for the usual answers')
  if (current() && from === realpathSync(join(LIB, 'current'))) throw new Error('This is the installed version already')

  const again = existsSync(join(ETC, 'keys.json')) || existsSync(CONFIG) || !!current(), modules = loadAll(join(from, 'modules'))
  console.log(`\nlazysec-worker ${VERSION}\n\nIt will read:`)
  for (const m of modules) for (const s of m.sources) for (const t of s.type === 'docker' ? [] : s.type === 'journal' ? [`the journal of ${s.units.join(', ')}`] : findFiles(s.paths)) console.log(`  ${m.name.padEnd(8)} ${t}`)
  const ts = tailscaleAddress()
  console.log(`\nIts API answers on this server itself${ts ? ` and on its Tailscale address ${ts}` : '. There is no Tailscale address yet; it is added by itself when there is one'}.`)
  console.log(`It adds the user lazysec, four systemd units, and files in ${LIB}, ${ETC} and ${DATA}. Nothing else is changed.\n`)
  if (ask && !yes(again ? 'Update it, and keep its settings, keys and history?' : 'Install it?')) { console.log('Nothing was changed.'); return 1 }

  let blocking = given.blocking, updates = given.updates
  if (!again) {
    const nft = ['/usr/sbin/nft', '/sbin/nft', '/usr/bin/nft'].some(existsSync)
    if (!nft) { console.log('Blocking needs the package nftables, which is not installed: it only watches for now.\nLater: sudo apt install nftables, then blocking = true in /etc/lazysec/config.toml'); blocking = 'off' }
    blocking ??= ask ? yes('Block attackers in the firewall automatically? With no, it only shows them.') ? 'on' : 'off' : 'on'
    updates ??= ask && BUILD.signers ? yes('Install updates automatically, one day after they come out?') ? 'on' : 'off' : 'on'
  }
  if (!run('id', 'lazysec').ok) must('useradd', '--system', '--user-group', '--no-create-home', '--home-dir', '/nonexistent', '--shell', '/usr/sbin/nologin', 'lazysec')
  const group = Number(must('id', '-g', 'lazysec'))
  mkdirSync(ETC, { recursive: true }); chownSync(ETC, 0, group); chmodSync(ETC, 0o750)
  mkdirSync(UPDATES, { recursive: true }); chmodSync(UPDATES, 0o755)
  if (blocking) setSetting('blocking', String(blocking === 'on'))
  if (updates) setSetting('updates', `"${updates}"`)
  place(from, VERSION)
  if (!existsSync(BIN) || !lstatSync(BIN).isSymbolicLink()) replaceLink(`${LIB}/current/lazysec-worker`, BIN)
  if (!await change(VERSION)) { console.error(`It does not run${current() === VERSION ? '' : `, so version ${current()} is back`}:\n${run('journalctl', '-u', 'lazysec-worker', '-n', '20', '--no-pager', '-o', 'cat').text}`); return 1 }
  must('systemctl', 'enable', '--quiet', '--now', ...STARTED)
  rmSync('/usr/local/share/lazysec', { recursive: true, force: true }) // where 0.2 kept its modules

  refreshDocker()
  console.log(`\nIt runs, and ${settings().blocking === true ? 'blocks attackers' : 'only watches'}.`)
  // Files that are not lazysec's are only changed after a clear yes.
  if (given.nginx === 'on' || (ask && !again && given.nginx === undefined && couldLog(modules))) try {
    console.log('\nOne more thing, which you can also do later with: sudo lazysec-worker nginx-log on')
    nginxLog(true, given.nginx === 'on', modules)
  } catch (e) { console.error((e as Error).message) }
  if (!readKeys(join(ETC, 'keys.json')).length) {
    let name = 'laptop'
    if (ask) for (;;) { name = (prompt('A name for the first API key, such as the computer that will use it:', 'laptop') ?? '').trim(); if (/^[A-Za-z0-9][A-Za-z0-9._-]{0,39}$/.test(name)) break }
    const key = addKey(join(ETC, 'keys.json'), name, 'write'), { name: here = hostname(), port = PORT, tailscale = true } = settings() as { name?: string; port?: number; tailscale?: boolean }, address = tailscale ? tailscaleAddress() : undefined
    console.log(`\nKey "${name}", which may read and change things. Keep it now: it is not shown again.\n\n  ${key}\n`)
    if (address) console.log(`For the lazysec interface, paste this instead. It contains the address and the key, so it is just as secret:\n\n  ${writeInvite({ name: here, address, port, key })}\n`)
    else console.log(`For the lazysec interface there is also a text with the address in it. It needs a Tailscale address, which this server does not have yet. Later: sudo lazysec-worker key add ${name}-2 --write\n`)
  }
  return 0
}

export function remove(sure: boolean): number {
  needRoot()
  for (const a of addonsHere()) warn(a)
  if (!sure) { if (!process.stdin.isTTY) throw new Error('Use --yes to remove it without a question'); if (!yes('Remove lazysec-worker with its settings, keys, history and blocks?', false)) return 1 }
  // If an add-on cannot undo its work, its files stay where they are: Nginx would not start without them, and private websites stay private.
  for (const a of addonsHere()) try { console.log(dropAddon(a)) } catch (e) { console.error(`What the add-on ${a.name} changed stays as it is: ${(e as Error).message}`); forgetAddon(a) }
  try { if (run('grep', '-rqsF', 'lazysec-worker nginx-log on', '/etc/nginx').ok) nginxLog(false, true, []) } catch (e) { console.error(`The Nginx log stays as it is: ${(e as Error).message}`) }
  run('systemctl', 'disable', '--now', 'lazysec-docker.service'); run('systemctl', 'disable', '--now', ...STARTED); run('systemctl', 'stop', 'lazysec-update.service')
  run('nft', 'delete', 'table', 'inet', 'lazysec')
  if (run('nft', 'delete', 'table', 'inet', 'lazysec_ports').ok) console.log('The ports that were private are open to everybody again.')
  for (const f of [BIN, LIB, ETC, DATA, UPDATES, '/usr/local/share/lazysec', ...UNITS.map(u => join(SYSTEMD, u)), HELPING]) rmSync(f, { recursive: true, force: true })
  run('systemctl', 'daemon-reload'); run('userdel', 'lazysec')
  console.log('lazysec-worker is removed, with its settings, keys, history and blocks.')
  return 0
}

export function readState(): State | undefined { try { return JSON.parse(readFileSync(join(UPDATES, 'state.json'), 'utf8')) as State } catch { return undefined } }
function saveState(s: State) { const f = join(UPDATES, 'state.json'); writeFileSync(`${f}.new`, JSON.stringify(s) + '\n'); chmodSync(`${f}.new`, 0o644); renameSync(`${f}.new`, f) }

/** What the service lazysec-update does, every hour or when asked. Requests have no content: they only mean "look now". */
export async function updateNow(setting: Setting): Promise<number> {
  needRoot()
  const asked = [REQUEST, ASKED].filter(f => { try { lstatSync(f); rmSync(f); return true } catch { return false } }).length > 0, code = await workerNow(setting, asked)
  if (current() === VERSION) refreshDocker()
  const extra = current() === VERSION && BUILD.signers && (setting !== 'off' || asked) ? await addonsNow() : 0
  // After a new worker, which has its own modules, the next hour is early enough.
  if (!BUILD.signers || (setting === 'off' && !asked) || current() !== VERSION) return code || extra
  return await modulesNow(setting, asked) || code || extra
}
async function workerNow(setting: Setting, asked: boolean): Promise<number> {
  const before = readState()
  // After too many starts, systemd gives up watching for requests. This brings it back.
  if (!run('systemctl', 'is-active', 'lazysec-update.path').ok) { run('systemctl', 'reset-failed', 'lazysec-update.path'); run('systemctl', 'start', '--no-block', 'lazysec-update.path') }
  if (!BUILD.signers || (setting === 'off' && !asked)) return 0
  // Not in /tmp: some servers do not run programs from there.
  const folder = mkdtempSync(join(LIB, 'download-')), failed = before?.failed ?? null
  const done = (state: State['state'], text: string, available: string | null, bad = failed) => { saveState({ at: Date.now(), state, text, available, failed: bad, ...(before?.modules ? { modules: before.modules } : {}) }); console.log(text); return state === 'failed' || state === 'problem' ? 1 : 0 }
  let r: Release | undefined
  for (const f of readdirSync(LIB)) if (f.startsWith('download-') && statSync(join(LIB, f)).mtimeMs < Date.now() - 86400000) rmSync(join(LIB, f), { recursive: true, force: true }) // interrupted
  try {
    r = await newest(folder)
    const what = decide(r, VERSION, setting, asked, failed, Date.now())
    if (what === 'newest') return before?.state === 'updated' && !asked ? 0 : done('newest', `${VERSION} is the newest version`, null, null)
    if (what === 'waiting') return done('waiting', `${r.version} is available. It is installed by itself one day after it came out`, r.version)
    if (what === 'failed') return 0
    const from = await fetchPackage(r, folder), is = run(join(from, 'lazysec-worker'), 'version')
    if (!is.ok || is.text !== r.version) throw new Error(`The download is not version ${r.version}, or does not run here`)
    // All or nothing: an add-on must fit its worker.
    for (const a of addonsHere()) await fetchAddon(a, r, folder)
    place(from, r.version)
    if (await change(r.version)) {
      for (const a of addonsHere()) if (!switchAddon(a, r.version)) console.error(`The add-on ${a.name} ${r.version} did not work here, so ${installedAddon(a.name)} is back`)
      run('systemctl', 'enable', '--quiet', '--now', ...STARTED); return done('updated', `Updated from ${VERSION} to ${r.version}`, null, null) }
    rmSync(join(LIB, r.version), { recursive: true, force: true }); for (const a of addonsHere()) rmSync(join(LIB, 'addons', a.name, r.version), { recursive: true, force: true })
    return done('failed', `${r.version} did not work here, so ${VERSION} is back. It is not tried again by itself`, r.version, r.version)
  } catch (e) { return done('problem', `Update: ${(e as Error).message}`, r && r.version !== VERSION ? r.version : null) } finally { rmSync(folder, { recursive: true, force: true }) }
}

/** An add-on that is not the version of its worker, for example after the worker was installed by hand. */
async function addonsNow(): Promise<number> {
  const behind = addonsHere().filter(a => installedAddon(a.name) !== VERSION), tried = join(UPDATES, 'addons-failed')
  if (!behind.length || (existsSync(tried) && readFileSync(tried, 'utf8') === VERSION)) return 0
  const folder = mkdtempSync(join(LIB, 'download-'))
  try {
    const r = await newest(folder)
    if (r.version !== VERSION) return 0
    for (const a of behind) { await fetchAddon(a, r, folder); const ok = switchAddon(a, VERSION); console.log(ok ? `The add-on ${a.name} is now ${VERSION}` : `The add-on ${a.name} ${VERSION} did not work here, so ${installedAddon(a.name)} is back`); if (!ok) writeFileSync(tried, VERSION) }
    return 0
  } catch (e) { console.error(`Add-ons: ${(e as Error).message}`); return 1 } finally { rmSync(folder, { recursive: true, force: true }) }
}
/** New modules without a new worker. Data only: each is read and tested here before it is used. */
async function modulesNow(setting: Setting, asked: boolean): Promise<number> {
  const before = readState(), failed = before?.modules?.failed ?? null, have = packageOf(modulesFolder()).version, folder = mkdtempSync(join(LIB, 'download-')), link = join(LIB, 'modules-current')
  const done = (state: State['state'], text: string, available: string | null, bad = failed) => {
    saveState({ ...(before ?? { at: Date.now(), state: 'newest', text: '', available: null, failed: null }), modules: { at: Date.now(), state, text, available, failed: bad } }); console.log(text); return state === 'failed' || state === 'problem' ? 1 : 0
  }
  let r: Release | undefined
  try {
    try { r = await newest(folder, MODULES) } catch (e) { if (e instanceof NotThere) return done('newest', `The modules are ${have}. None were released on their own`, null, null); throw e }
    const what = decide(r, have, setting, asked, failed, Date.now())
    if (what === 'newest') return before?.modules?.state === 'updated' && !asked ? 0 : done('newest', `The modules are the newest, ${have}`, null, null)
    if (what === 'waiting') return done('waiting', `Modules ${r.version} are available. They are installed by themselves one day after they came out`, r.version)
    if (what === 'failed') return 0
    const from = await fetchPackage(r, folder, MODULES), is = packageOf(from), name = `modules-${r.version}`, to = join(LIB, name), next = join(folder, 'next')
    if (is.version !== r.version) throw new Error(`The download is not version ${r.version}`)
    if (!is.runs) return done('waiting', `Modules ${r.version} need a newer worker first`, r.version)
    for (const m of readdirSync(from)) {
      if (!/^[a-z][a-z0-9-]{0,59}$/.test(m) || !lstatSync(join(from, m)).isDirectory()) continue
      mkdirSync(join(next, m), { recursive: true })
      for (const f of ['package.toml', 'module.toml', 'rules.toml', 'samples.toml']) if (existsSync(join(from, m, f)) && lstatSync(join(from, m, f)).isFile()) { copyFileSync(join(from, m, f), join(next, m, f)); chmodSync(join(next, m, f), 0o644) }
      chmodSync(join(next, m), 0o755)
    }
    chmodSync(next, 0o755)
    let problems: string[]
    try { const t = testModules(next); problems = t.modules ? t.problems : ['it is empty'] } catch (e) { problems = [(e as Error).message] }
    if (problems.length) return done('failed', `Modules ${r.version} have a problem, so ${have} stay: ${problems[0]!.slice(0, 200)}`, r.version, r.version)
    const old = (() => { try { return readlinkSync(link) } catch { return undefined } })(), restart = () => { run('systemctl', 'reset-failed', 'lazysec-worker.service'); run('systemctl', 'restart', 'lazysec-worker.service') }
    rmSync(to, { recursive: true, force: true }); renameSync(next, to); replaceLink(name, link); restart()
    if (!await healthy(VERSION)) {
      if (old) replaceLink(old, link); else rmSync(link, { force: true })
      rmSync(to, { recursive: true, force: true }); restart()
      return done('failed', `The worker does not run with modules ${r.version}, so ${have} are back`, r.version, r.version)
    }
    for (const f of readdirSync(LIB)) if (f.startsWith('modules-') && ![name, 'modules-current'].includes(f)) rmSync(join(LIB, f), { recursive: true, force: true })
    return done('updated', `Modules updated from ${have} to ${r.version}`, null, null)
  } catch (e) { return done('problem', `Modules: ${(e as Error).message}`, r && r.version !== have ? r.version : null) } finally { rmSync(folder, { recursive: true, force: true }) }
}

/** The owner's command. The service does the work, so there is never more than one update at a time. */
export function askUpdate(): number {
  needRoot()
  if (!BUILD.signers) throw new Error('This build has no release key, so it cannot update itself')
  const before = readState()?.at
  writeFileSync(ASKED, ''); console.log('Looking for a newer version...')
  run('systemctl', 'reset-failed', 'lazysec-update.service'); run('systemctl', 'start', 'lazysec-update.service')
  const s = readState()
  if (!s || s.at === before) throw new Error('The update did not run. See: journalctl -u lazysec-update')
  console.log(s.text); if (s.modules) console.log(s.modules.text)
  return [s.state, s.modules?.state].some(x => x === 'failed' || x === 'problem') ? 1 : 0
}
// The unit is inside the program, not beside it: an older updater would not know this file.
const HELPING = join(SYSTEMD, 'lazysec-docker.service')
const placeDocker = () => { writeFileSync(`${HELPING}.new`, UNIT, { mode: 0o644 }); chmodSync(`${HELPING}.new`, 0o644); renameSync(`${HELPING}.new`, HELPING); must('systemctl', 'daemon-reload') }
/** After an update, if the owner uses it. */
function refreshDocker() {
  if (!existsSync(HELPING) || readFileSync(HELPING, 'utf8') === UNIT) return
  try { placeDocker(); run('systemctl', 'try-restart', 'lazysec-docker.service') } catch (e) { console.error(`lazysec-docker: ${(e as Error).message}`) }
}
/** Only here on the server: reading containers needs rights that equal root, so no key can turn it on. */
export async function dockerOn(sure: boolean, modules: Module[]): Promise<number> {
  needRoot()
  if (!current()) throw new Error('Install lazysec-worker first')
  if (!existsSync(DOCKER)) throw new Error(`Docker was not found here: there is no ${DOCKER}`)
  const group = run('getent', 'group', 'docker').text.split(':')[2]
  if (!group || Number(group) !== statSync(DOCKER).gid) throw new Error(`${DOCKER} does not belong to the group docker, so it cannot be read without full root rights. This installation of Docker is not supported`)
  console.log(`This lets lazysec read the logs of your containers.\n\nWhoever may use Docker's socket can do anything on this server. So the worker does not get it: a second small\nservice, lazysec-docker, does. It can only list running containers and pass on their logs, and has no network.\n`)
  if (!sure) { if (!process.stdin.isTTY) throw new Error('Use --yes to turn it on without a question'); if (!yes('Turn it on?')) { console.log('Nothing was changed.'); return 1 } }
  placeDocker(); must('systemctl', 'enable', '--quiet', 'lazysec-docker.service'); must('systemctl', 'restart', 'lazysec-docker.service')
  let list, why = ''
  for (let i = 0; i < 20 && !list; i++) { await Bun.sleep(500); try { list = await listContainers(HELPER) } catch (e) { why = (e as Error).message } }
  if (!list) throw new Error(`It was turned on, but does not answer: ${why}. See: journalctl -u lazysec-docker`)
  for (const c of list) console.log(`  ${c.name.padEnd(30)} ${modules.filter(m => fits(m, c)).map(m => m.name).join(', ') || 'no module for it'}`)
  console.log(`${list.length ? '' : 'No container is running now. '}It is on. Modules that are switched on read their containers from now on; others are suggested: sudo lazysec-worker modules`)
  return 0
}
export function dockerOff(): number {
  needRoot()
  if (!existsSync(HELPING)) { console.log('It was not on.'); return 0 }
  run('systemctl', 'disable', '--now', 'lazysec-docker.service'); rmSync(HELPING, { force: true }); run('systemctl', 'daemon-reload')
  console.log('Containers are no longer read.')
  return 0
}

/** A module of the owner. Only here on the server: no key and no program elsewhere can add one. */
export function addModule(from: string, official: string, config: string): number {
  needRoot()
  const m = loadModule(from), own = join(config, 'modules'), group = statSync(config).gid, next = join(own, '.new', m.name), to = join(own, m.name)
  mkdirSync(own, { recursive: true }); rmSync(join(own, '.new'), { recursive: true, force: true }); mkdirSync(next, { recursive: true })
  try {
    for (const f of ['module.toml', 'rules.toml', 'samples.toml']) if (existsSync(join(from, f))) copyFileSync(join(from, f), join(next, f))
    const { problems } = testModules(join(own, '.new'))
    if (problems.length) throw new Error(`The module has ${problems.length} problem${problems.length > 1 ? 's' : ''}:\n  ${problems.slice(0, 10).join('\n  ')}`)
    const store = new Store(':memory:'), catalog = new Catalog(official, join(own, '.new'), store, undefined); store.close()
    if (catalog.broken.length) throw new Error(`${m.name}: ${catalog.broken[0]!.text}`)
    for (const f of [own, next]) { chownSync(f, 0, group); chmodSync(f, 0o750) }
    for (const f of readdirSync(next)) { chownSync(join(next, f), 0, group); chmodSync(join(next, f), 0o640) }
    rmSync(to, { recursive: true, force: true }); renameSync(next, to)
  } finally { rmSync(join(own, '.new'), { recursive: true, force: true }) }
  run('systemctl', 'try-restart', 'lazysec-worker.service')
  console.log(`${m.name} is added. Switch it on: sudo lazysec-worker module on ${m.name}\nIts rules only watch. To let one block, change it in the interface.`)
  return 0
}
export function removeModule(name: string, config: string): number {
  needRoot()
  const folder = join(config, 'modules', name)
  if (!/^[a-z][a-z0-9-]{0,59}$/.test(name) || !existsSync(folder)) throw new Error(`There is no module of your own called ${name}`)
  rmSync(folder, { recursive: true }); run('systemctl', 'try-restart', 'lazysec-worker.service'); console.log(`${name} is removed.`)
  return 0
}
const known = (name: string | undefined) => { const a = ADDONS.find(a => a.name === name); if (!a) throw new Error(`There is no add-on "${name ?? ''}". There are: ${ADDONS.map(a => a.name).join(', ')}`); return a }
function warn(a: Addon) {
  const open = callAddon(a, 'opens').text.split('\n').filter(Boolean)
  if (open.length) console.log(`These private websites will be open to everybody:\n${open.map(s => `  ${s}`).join('\n')}\n`)
}
/** Only here on the server: an add-on can change more than the worker may, so no key can add one. */
export async function addAddon(name: string | undefined, sure: boolean): Promise<number> {
  needRoot()
  const a = known(name), here = listAddons().find(x => x.name === a.name)!
  if (!current()) throw new Error('Install lazysec-worker first')
  if (here.state === 'on' && here.version === VERSION) { console.log('It was already added.'); return 0 }
  if (here.state === 'missing') throw new Error(here.text)
  if (!BUILD.signers) throw new Error('This build has no release key, so it cannot download add-ons')
  const folder = mkdtempSync(join(LIB, 'download-'))
  let used = false
  try {
    console.log(`${a.title}: ${a.description}.\nDownloading it...`)
    const r = await newest(folder)
    if (r.version !== VERSION) throw new Error(newer(r.version, VERSION) ? `There is a newer worker, ${r.version}. First: sudo lazysec-worker update` : `Version ${VERSION} is not released`)
    await fetchAddon(a, r, folder)
    console.log('Its signature is valid.\n')
    for (const what of ['fits', 'preview'] as const) { const x = callAddon(a, what, VERSION); if (!x.ok) throw new Error(x.text.replace(/^Error: /, '')); if (x.text) console.log(`${x.text}\n`) }
    // Which rules, and what they would have done. Only information. It reads the history as the user of the worker.
    if (a.name === 'nginx') { const x = run(BIN, 'refused'); if (x.ok && x.text) console.log(`${x.text}\n`) }
    if (!sure) { if (!process.stdin.isTTY) throw new Error('Use --yes to add it without a question'); if (!yes('Change this, and add it?')) { console.log('Nothing was changed.'); return 1 } }
    if (!switchAddon(a, VERSION)) throw new Error(`It does not run. See: journalctl -u ${a.units[0]}`)
    used = true
    const s = addonState(a)
    if (s?.state !== 'ok') { console.log(`It is added, but has a problem: ${s?.text}`); return 1 }
    // The worker sees it within some seconds, and says what is wanted.
    const works = run('systemctl', 'is-active', '--quiet', 'lazysec-worker.service').ok, asked = () => (addonState(a)?.done ?? 0) > 0
    for (let i = 0; works && i < 100 && !asked(); i++) await Bun.sleep(200)
    const now = addonState(a)
    if (now?.state !== 'ok') { console.log(`It is added, but has a problem: ${now?.text}`); return 1 }
    console.log(`It is added${asked() ? ' and works' : '. It begins when lazysec-worker runs'}. In the interface, under your server: what is refused is under Rules, private websites are under Websites.`)
    return 0
  } finally { rmSync(folder, { recursive: true, force: true }); if (!used && !here.version) forgetAddon(a) }
}
export function removeAddon(name: string | undefined, sure: boolean): number {
  needRoot()
  const a = known(name)
  if (!installedAddon(a.name)) { console.log('It was not added.'); return 0 }
  warn(a)
  if (!sure) { if (!process.stdin.isTTY) throw new Error('Use --yes to remove it without a question'); if (!yes(`Remove ${a.title}, and undo what it changed?`, false)) { console.log('Nothing was changed.'); return 1 } }
  console.log(dropAddon(a))
  return 0
}
/** The modules that came with this worker, or newer ones that were downloaded since. */
export function modulesFolder() {
  const mine = join(dirname(realpathSync(process.execPath)), 'modules')
  if (basename(process.execPath).startsWith('bun') || !existsSync(mine)) return '/usr/local/share/lazysec/modules'
  return dirname(mine) !== join(LIB, VERSION) ? mine : newestModules(mine) // not installed: run from the download
}
