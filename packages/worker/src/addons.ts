/** Add-ons: separate programs that may change one part of a server. The worker knows that they exist and how to install them, but contains none of their code. */
import { chmodSync, copyFileSync, existsSync, mkdirSync, readdirSync, readFileSync, readlinkSync, renameSync, rmSync, symlinkSync } from 'node:fs'
import { join } from 'node:path'
import type { AddonInfo } from '@lazysec/api'
import NGINX from '../../../addons/nginx/addon.json'
import { LIB } from './installed.ts'
import { fetchPackage, packageName, type Release } from './release.ts'
import { must, run } from './system.ts'

/** What each says about itself. `asked` is a file in the folder of the worker; when it appears, systemd starts the add-on. */
export type Addon = { name: string; title: string; description: string; needs: { file: string; service: string; text: string }; units: string[]; asked: string; state: string }
export const ADDONS: Addon[] = [NGINX]
const SYSTEMD = '/etc/systemd/system', SLICES = ['/sys/fs/cgroup/system.slice', '/sys/fs/cgroup/systemd/system.slice']
const home = (name: string, lib = LIB) => join(lib, 'addons', name)
export const installedAddon = (name: string, lib = LIB) => { try { return readlinkSync(join(home(name, lib), 'current')) } catch { return undefined } }
export const addonsHere = () => ADDONS.filter(a => installedAddon(a.name))
const program = (a: Addon, version = 'current') => join(home(a.name), version, `lazysec-addon-${a.name}`)
/** Its own words, and if it went well. */
export const callAddon = (a: Addon, what: 'version' | 'fits' | 'preview' | 'opens' | 'remove', version?: string) => run(program(a, version), what)

/** Needs no rights, so the service can say it too. */
export function listAddons(lib = LIB, there: (a: Addon) => boolean = a => existsSync(a.needs.file) && SLICES.some(f => existsSync(join(f, a.needs.service)))): AddonInfo[] {
  return ADDONS.map(a => { const version = installedAddon(a.name, lib) ?? '', fits = there(a); return { name: a.name, title: a.title, description: a.description, state: version ? 'on' : fits ? 'off' : 'missing', version, text: version || fits ? '' : existsSync(a.needs.file) ? `${a.needs.service.replace('.service', '')} does not run` : a.needs.text } })
}

/** Downloads one, proves that it is genuine, and puts it next to the others. It is not used yet. */
export async function fetchAddon(a: Addon, r: Release, folder: string): Promise<void> {
  const inside = `lazysec-addon-${a.name}`, from = await fetchPackage(r, folder, undefined, packageName(inside), inside), to = join(home(a.name), r.version), next = `${to}.new`, is = run(join(from, inside), 'version')
  if (!is.ok || is.text !== r.version) throw new Error(`The add-on ${a.name} is not version ${r.version}, or does not run here`)
  for (const f of [join(LIB, 'addons'), home(a.name)]) { mkdirSync(f, { recursive: true }); chmodSync(f, 0o755) }
  rmSync(next, { recursive: true, force: true }); mkdirSync(next); chmodSync(next, 0o755)
  for (const f of [inside, ...a.units]) { copyFileSync(join(from, f), join(next, f)); chmodSync(join(next, f), f === inside ? 0o755 : 0o644) }
  rmSync(to, { recursive: true, force: true }); renameSync(next, to)
}
const service = (a: Addon) => a.units.find(u => u.endsWith('.service'))!, starters = (a: Addon) => a.units.filter(u => !u.endsWith('.service'))
function use(a: Addon, version: string) {
  const link = join(home(a.name), 'current')
  for (const u of a.units) { copyFileSync(join(home(a.name), version, u), join(SYSTEMD, `${u}.new`)); chmodSync(join(SYSTEMD, `${u}.new`), 0o644); renameSync(join(SYSTEMD, `${u}.new`), join(SYSTEMD, u)) }
  rmSync(`${link}.new`, { force: true }); symlinkSync(version, `${link}.new`); renameSync(`${link}.new`, link)
  must('systemctl', 'daemon-reload')
}
/** What it wrote about its last run. */
export function addonState(a: Addon): { version: string; at: number; state: string; text: string; done?: number } | undefined { try { return JSON.parse(readFileSync(a.state, 'utf8')) } catch { return undefined } }
function works(a: Addon, version: string): boolean {
  const since = Date.now()
  run('systemctl', 'reset-failed', ...a.units)
  // The path unit can start it at the same moment; then this waits for that run.
  for (let i = 0; i < 3; i++) { if (!run('systemctl', 'start', service(a)).ok) return false; const s = addonState(a); if (s?.version === version && s.at >= since - 1000) return true }
  return false
}
/** Starts a version that was fetched before. If it does not work, the one before comes back. */
export function switchAddon(a: Addon, version: string): boolean {
  const before = installedAddon(a.name)
  use(a, version)
  if (works(a, version)) {
    must('systemctl', 'enable', '--quiet', ...starters(a)); must('systemctl', 'restart', ...starters(a))
    for (const f of readdirSync(home(a.name))) if (![version, 'current'].includes(f)) rmSync(join(home(a.name), f), { recursive: true, force: true })
    return true
  }
  if (before && before !== version && existsSync(program(a, before))) { use(a, before); works(a, before); rmSync(join(home(a.name), version), { recursive: true, force: true }) }
  return false
}
/** It takes back what it changed first. Only if that worked, it goes too. */
export function dropAddon(a: Addon): string {
  // A run that ends now starts its watcher again, and that would put everything back while it is being removed. So what watches goes first, and then nothing can start it.
  run('systemctl', 'disable', '--now', ...starters(a)); run('systemctl', 'stop', service(a))
  for (const u of starters(a)) rmSync(join(SYSTEMD, u), { force: true })
  run('systemctl', 'daemon-reload')
  for (const u of [...starters(a), service(a)]) run('systemctl', 'stop', u)
  const r = callAddon(a, 'remove')
  if (!r.ok) { use(a, installedAddon(a.name)!); run('systemctl', 'enable', '--now', ...starters(a)); throw new Error(r.text.replace(/^Error: /, '')) }
  forgetAddon(a)
  return r.text
}
export function forgetAddon(a: Addon) {
  run('systemctl', 'disable', '--now', ...starters(a))
  for (const u of a.units) rmSync(join(SYSTEMD, u), { force: true })
  rmSync(home(a.name), { recursive: true, force: true }); run('systemctl', 'daemon-reload')
}
