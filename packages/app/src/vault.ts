/** The servers and their keys in one file, encrypted with a key made from the password. The password itself is stored nowhere. */
import { argon2, createCipheriv, createDecipheriv, randomBytes, timingSafeEqual } from 'node:crypto'
import { chmodSync, closeSync, existsSync, fsyncSync, mkdirSync, openSync, readFileSync, renameSync, writeSync } from 'node:fs'
import { dirname } from 'node:path'
import { inviteProblem, type Invite } from '@lazysec/api'

export type Server = Invite & { id: string }
type File = { format: 1; kdf: 'argon2id'; memory: number; passes: number; salt: string; iv: string; data: string; tag: string }
const MEMORY = 65536, PASSES = 3 // 64 MB; about 0.1 seconds on a laptop
export const SHORTEST = 10

const derive = (password: string, salt: Buffer) => new Promise<Buffer>((ok, no) =>
  argon2('argon2id', { message: password.normalize('NFKC'), nonce: salt, parallelism: 1, tagLength: 32, memory: MEMORY, passes: PASSES }, (e, key) => e ? no(e) : ok(Buffer.from(key))))
/** Also protects the settings in front of the encrypted part: a changed file is refused. */
const head = (salt: string) => Buffer.from(`lazysec-vault 1 argon2id ${MEMORY} ${PASSES} ${salt}`)

export class Vault {
  private key: Buffer | undefined
  private salt = ''
  private list: Server[] = []
  constructor(readonly file: string) {}
  get exists() { return existsSync(this.file) }
  get open() { return !!this.key }
  get servers(): readonly Server[] { return this.list }

  async create(password: string) {
    if (this.exists) throw new Error('There is a password already')
    const salt = randomBytes(16), key = await derive(password, salt)
    if (this.exists) throw new Error('There is a password already') // two at the same moment
    this.salt = salt.toString('base64'); this.key = key; this.list = []
    this.save(this.list)
  }
  /** True if the password is right. Opens the vault if it was locked. */
  async unlock(password: string): Promise<boolean> {
    const f = JSON.parse(readFileSync(this.file, 'utf8')) as File
    if (f.format !== 1 || f.kdf !== 'argon2id' || f.memory !== MEMORY || f.passes !== PASSES) throw new Error(`${this.file} comes from another version of lazysec, or is damaged`)
    const key = await derive(password, Buffer.from(f.salt, 'base64'))
    if (this.key) return timingSafeEqual(key, this.key)
    try {
      const d = createDecipheriv('aes-256-gcm', key, Buffer.from(f.iv, 'base64'), { authTagLength: 16 })
      d.setAAD(head(f.salt)); d.setAuthTag(Buffer.from(f.tag, 'base64'))
      this.list = JSON.parse(Buffer.concat([d.update(Buffer.from(f.data, 'base64')), d.final()]).toString()) as Server[]
    } catch { return false } // a wrong password and a changed file look the same
    this.key = key; this.salt = f.salt
    return true
  }
  lock() { this.key?.fill(0); this.key = undefined; this.list = [] }

  /** For a forgotten password. The old file stays beside the new one: it opens only with the old password. */
  reset() {
    this.lock()
    if (this.exists) renameSync(this.file, `${this.file}.old-${new Date().toISOString().replace(/[:.]/g, '-')}`)
  }

  add(i: Invite): Server {
    const wrong = inviteProblem(i)
    if (wrong) throw new Error(wrong)
    if (this.list.some(s => s.name === i.name)) throw new Error(`There is already a server called ${i.name}`)
    if (this.list.some(s => s.address === i.address && s.port === i.port)) throw new Error('This server is already on the list')
    if (this.list.length >= 200) throw new Error('At most 200 servers')
    const server = { id: randomBytes(6).toString('hex'), name: i.name, address: i.address, port: i.port, key: i.key }
    this.save([...this.list, server])
    return server
  }
  remove(id: string) {
    if (!this.list.some(s => s.id === id)) return false
    this.save(this.list.filter(s => s.id !== id))
    return true
  }

  private save(list: Server[]) {
    if (!this.key) throw new Error('Locked')
    const iv = randomBytes(12), c = createCipheriv('aes-256-gcm', this.key, iv, { authTagLength: 16 })
    c.setAAD(head(this.salt))
    const data = Buffer.concat([c.update(JSON.stringify(list)), c.final()])
    const f: File = { format: 1, kdf: 'argon2id', memory: MEMORY, passes: PASSES, salt: this.salt, iv: iv.toString('base64'), data: data.toString('base64'), tag: c.getAuthTag().toString('base64') }
    mkdirSync(dirname(this.file), { recursive: true, mode: 0o700 })
    const next = `${this.file}.new`, out = openSync(next, 'w', 0o600)
    try { writeSync(out, JSON.stringify(f) + '\n'); fsyncSync(out) } finally { closeSync(out) }
    chmodSync(next, 0o600); renameSync(next, this.file)
    this.list = list
  }
}
