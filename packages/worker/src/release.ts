/** Finds out if there is a newer version, and proves that it is genuine. */
import { createHash } from 'node:crypto'
import { openSync, closeSync, readFileSync, writeFileSync, writeSync } from 'node:fs'
import { join } from 'node:path'
import { BUILD } from './build.ts'

export const WAIT = 24 * 3600000
export type Setting = 'on' | 'off' | 'early'
export type Release = { version: string; date: number; urgent: boolean; files: Map<string, string> }
/** The worker and the modules are released apart, each with a list that is signed for its own purpose. */
export type Channel = { url: string; list: string; purpose: string }
export const WORKER: Channel = { url: BUILD.url, list: 'release.txt', purpose: 'lazysec-release' }, MODULES: Channel = { url: BUILD.modules, list: 'modules.txt', purpose: 'lazysec-modules' }
export type State = { at: number; state: 'newest' | 'waiting' | 'updated' | 'failed' | 'problem'; text: string; available: string | null; failed: string | null; modules?: State }

const numbers = (v: string) => /^(0|[1-9]\d{0,5})\.(0|[1-9]\d{0,5})\.(0|[1-9]\d{0,5})$/.exec(v)?.slice(1).map(Number)
export function newer(a: string, b: string): boolean {
  const x = numbers(a), y = numbers(b)
  if (!x || !y) throw new Error('This is not a version')
  for (const i of [0, 1, 2]) if (x[i] !== y[i]) return x[i]! > y[i]!
  return false
}
/** release.txt is plain text, so the install script can read it too. */
export function readRelease(text: string, purpose = WORKER.purpose): Release {
  const [first, version, date, urgent, ...rest] = text.split('\n'), value = (line: string | undefined, name: string) => line?.startsWith(`${name} `) ? line.slice(name.length + 1) : ''
  const v = value(version, 'version'), d = value(date, 'date'), u = value(urgent, 'urgent'), files = new Map<string, string>()
  if (first !== `${purpose} 1` || !numbers(v) || !/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$/.test(d) || Number.isNaN(Date.parse(d)) || !['yes', 'no'].includes(u) || rest.pop() !== '') throw new Error('The list of the release is damaged')
  for (const line of rest) {
    const m = /^([0-9a-f]{64}) {2}([a-z0-9][a-z0-9.-]{0,80})$/.exec(line)
    if (!m || files.has(m[2]!)) throw new Error('The list of the release is damaged')
    files.set(m[2]!, m[1]!)
  }
  return { version: v, date: Date.parse(d), urgent: u === 'yes', files }
}
/** What to do about the newest release. Somebody who asks gets it at once; by itself it waits, so a bad release can still be withdrawn. */
export function decide(r: Release, have: string, setting: Setting, asked: boolean, failed: string | null, now: number): 'install' | 'newest' | 'waiting' | 'failed' {
  if (!newer(r.version, have)) return 'newest'
  if (asked) return 'install'
  if (failed === r.version) return 'failed'
  return setting === 'early' || r.urgent || now >= r.date + WAIT ? 'install' : 'waiting'
}

/** ssh-keygen checks that one of the keys built into this program signed exactly this text, for this purpose. */
export async function verify(text: Uint8Array, signature: Uint8Array, folder: string, signers = BUILD.signers, purpose = WORKER.purpose) {
  writeFileSync(join(folder, 'signers'), signers); writeFileSync(join(folder, 'release.txt.sig'), signature)
  const p = Bun.spawn(['/usr/bin/ssh-keygen', '-Y', 'verify', '-f', join(folder, 'signers'), '-I', 'lazysec', '-n', purpose, '-s', join(folder, 'release.txt.sig')], { stdin: text, stdout: 'ignore', stderr: 'ignore', env: { PATH: '/usr/bin:/bin', LC_ALL: 'C' } })
  if (await p.exited !== 0) throw new Error('The signature is not valid: nothing was installed')
}

export class NotThere extends Error {}
/** Saves at most `most` bytes, and returns their SHA-256. */
async function fetchTo(url: string, name: string, file: string, most: number): Promise<string> {
  const r = await fetch(`${url}/${name}`, { headers: { 'user-agent': 'lazysec-worker' }, signal: AbortSignal.timeout(600000) })
  if (url.startsWith('https:') && !r.url.startsWith('https:')) throw new Error('The download left the encrypted connection')
  if (r.status === 404) throw new NotThere(`${name} could not be downloaded (404)`)
  if (!r.ok || !r.body) throw new Error(`${name} could not be downloaded (${r.status})`)
  const hash = createHash('sha256'), out = openSync(file, 'wx', 0o600)
  let size = 0
  try {
    for await (const part of r.body as unknown as AsyncIterable<Uint8Array>) {
      if ((size += part.length) > most) throw new Error(`${name} is too large`)
      hash.update(part); for (let n = 0; n < part.length;) n += writeSync(out, part, n)
    }
  } finally { closeSync(out) }
  return hash.digest('hex')
}
export async function newest(folder: string, c = WORKER): Promise<Release> {
  await fetchTo(c.url, c.list, join(folder, c.list), 20000); await fetchTo(c.url, `${c.list}.sig`, join(folder, 'downloaded.sig'), 20000)
  const text = readFileSync(join(folder, c.list))
  await verify(text, readFileSync(join(folder, 'downloaded.sig')), folder, BUILD.signers, c.purpose)
  return readRelease(text.toString('utf8'), c.purpose)
}
export const packageName = () => `lazysec-worker-linux-${process.arch === 'arm64' ? 'arm64' : 'x64'}.tar.gz`
/** Returns the unpacked folder. Nothing is unpacked before its checksum is proven. */
export async function fetchPackage(r: Release, folder: string, c = WORKER): Promise<string> {
  const name = c === WORKER ? packageName() : 'lazysec-modules.tar.gz', want = r.files.get(name), file = join(folder, name)
  if (!want) throw new Error(`Version ${r.version} has no ${name}`)
  if (await fetchTo(c.url, name, file, c === WORKER ? 300_000_000 : 5_000_000) !== want) throw new Error('The download is damaged or was changed: nothing was installed')
  const p = Bun.spawn(['/usr/bin/tar', '--no-same-owner', '-xzf', file, '-C', folder], { stdout: 'ignore', stderr: 'pipe', env: { PATH: '/usr/bin:/bin', LC_ALL: 'C' } })
  if (await p.exited !== 0) throw new Error('The download could not be unpacked')
  return join(folder, c === WORKER ? 'lazysec-worker' : 'lazysec-modules')
}
