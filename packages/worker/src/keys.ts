/** API keys. Only hashes are stored; the keys are long and random, so one fast hash is enough. */
import { createHash, randomBytes, timingSafeEqual } from 'node:crypto'
import { chmodSync, chownSync, readFileSync, renameSync, statSync, writeFileSync } from 'node:fs'
import type { Right } from '@lazysec/api'

export type Key = { name: string; right: Right; hash: string; made: number }
const hash = (key: string) => createHash('sha256').update(key).digest('hex')

export function readKeys(file: string): Key[] {
  let text: string
  try { text = readFileSync(file, 'utf8') } catch (e) {
    const { code } = e as { code?: string }
    if (code === 'ENOENT') return []
    throw code === 'EACCES' || code === 'EPERM' ? new Error(`${file} may not be read. Use sudo`) : e
  }
  const keys = JSON.parse(text) as (Key & { block?: boolean })[]
  if (!Array.isArray(keys) || keys.some(k => !/^[a-f0-9]{64}$/.test(k.hash) || !['read', 'write'].includes(k.right) || typeof k.name !== 'string')) throw new Error(`${file} is damaged`)
  return keys.map(({ block, ...k }) => ({ ...k, right: block && k.right === 'read' ? 'block' : k.right }))
}
/** Workers before 0.4 do not know the right to block: they refuse the whole file. For them it is a key that reads. */
const stored = (k: Key) => k.right === 'block' ? { ...k, right: 'read', block: true } : k
function save(file: string, keys: Key[]) {
  const next = `${file}.new`
  writeFileSync(next, JSON.stringify(keys.map(stored), null, 1) + '\n', { mode: 0o640, flag: 'w' })
  chmodSync(next, 0o640)
  const folder = statSync(file.slice(0, file.lastIndexOf('/')) || '/') // the service reads it through the group of the folder
  if (process.getuid?.() === 0) chownSync(next, 0, folder.gid)
  renameSync(next, file)
}
export function addKey(file: string, name: string, right: Right): string {
  if (!/^[A-Za-z0-9][A-Za-z0-9._-]{0,39}$/.test(name)) throw new Error('A name may have letters, numbers, dots and dashes, at most 40')
  const keys = readKeys(file)
  if (keys.some(k => k.name === name)) throw new Error(`There is already a key called ${name}. Remove it first: sudo lazysec-worker key remove ${name}`)
  const key = 'lzs_' + randomBytes(32).toString('base64url')
  save(file, [...keys, { name, right, hash: hash(key), made: Date.now() }])
  return key
}
export function removeKey(file: string, name: string) {
  const keys = readKeys(file)
  if (!keys.some(k => k.name === name)) throw new Error(`There is no key called ${name}`)
  save(file, keys.filter(k => k.name !== name))
}

/** The keys as they are now: a removed key stops working within a second. */
export class Keys {
  private keys: Key[] = []
  private stamp = ''
  constructor(private file: string) { this.refresh() }
  refresh() {
    let stamp = ''
    try { const s = statSync(this.file); stamp = `${s.ino} ${s.mtimeMs} ${s.size}` } catch {}
    if (stamp === this.stamp) return
    try { this.keys = readKeys(this.file) } catch (e) { this.keys = []; console.error(`No key works: ${(e as Error).message}`) }
    this.stamp = stamp
  }
  find(key: string): Key | undefined {
    const given = Buffer.from(hash(key), 'hex')
    let found: Key | undefined
    for (const k of this.keys) if (timingSafeEqual(given, Buffer.from(k.hash, 'hex'))) found = k
    return found
  }
  valid(k: Key) { return this.keys.some(x => x.name === k.name && x.hash === k.hash) }
}
