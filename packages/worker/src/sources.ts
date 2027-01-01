/** Follows log files and the systemd journal, and continues where it stopped after a restart. */
import { closeSync, existsSync, fstatSync, openSync, readdirSync, readSync, statSync } from 'node:fs'
import { basename, dirname, join } from 'node:path'
import { fits, followLogs, hasDocker, HELPER, Lines, listContainers, since, type Container } from './docker.ts'
import type { Engine, Line } from './engine.ts'
import type { Module, Source } from './modules.ts'
import type { Event } from '@lazysec/api'

const CHUNK = 1 << 18, LONGEST_LINE = 65536
type Publish = (events: Event[]) => void
export type SourceState = { module: string; name: string; state: 'reading' | 'waiting' | 'problem'; text: string }

class FileSource {
  private fd = -1
  private inode = 0
  private at = 0
  private rest = Buffer.alloc(0)
  private skipping = false
  readonly key: string
  state: SourceState
  constructor(readonly file: string, readonly module: Module, private engine: Engine, private publish: Publish, fresh: boolean) {
    this.key = `${module.name} ${file}`
    this.state = { module: module.name, name: file, state: 'waiting', text: '' }
    const saved = this.engine.store.position(this.key)
    if (saved) {
      const [inode, at] = saved.split(' ').map(Number) as [number, number]
      // While the worker was stopped, the log may have been renamed: read the rest of the old one first.
      if (!this.open(this.byInode(inode) ?? file, inode, at)) this.open(file)
    } else {
      // The first time, start at the end: old attacks are not news. A log that appears later is read from its start.
      this.open(file)
      if (fresh && this.fd >= 0) this.at = fstatSync(this.fd).size
      if (this.fd >= 0) this.engine.store.setPosition(this.key, `${this.inode} ${this.at}`)
    }
  }
  private byInode(inode: number): string | undefined {
    try {
      const folder = dirname(this.file), name = basename(this.file)
      for (const f of readdirSync(folder)) if (f.startsWith(name) && statSync(join(folder, f)).ino === inode) return join(folder, f)
    } catch {}
  }
  private open(path: string, inode?: number, at = 0): boolean {
    this.close()
    try {
      const fd = openSync(path, 'r'), s = fstatSync(fd)
      if (!s.isFile() || (inode !== undefined && s.ino !== inode)) { closeSync(fd); return false }
      this.fd = fd; this.inode = s.ino; this.at = at <= s.size ? at : 0; this.rest = Buffer.alloc(0); this.skipping = false
      this.state.state = 'reading'; this.state.text = ''
      return true
    } catch (e) {
      this.state.state = (e as NodeJS.ErrnoException).code === 'ENOENT' ? 'waiting' : 'problem'
      this.state.text = this.state.state === 'waiting' ? 'not there yet' : (e as Error).message
      return false
    }
  }
  close() { if (this.fd >= 0) closeSync(this.fd); this.fd = -1 }

  /** Reads a part, so the API can answer in between. True when there may be more. */
  step(now: number): boolean {
    if (this.fd < 0 && !this.open(this.file)) return false
    const buffer = Buffer.allocUnsafe(CHUNK), n = readSync(this.fd, buffer, 0, CHUNK, this.at)
    if (n > 0) {
      this.at += n
      const data = Buffer.concat([this.rest, buffer.subarray(0, n)]), end = data.lastIndexOf(10)
      const whole = end < 0 ? '' : data.toString('utf8', 0, end)
      this.rest = Buffer.from(data.subarray(end + 1))
      let lines = end < 0 ? [] : whole.split('\n')
      if (this.skipping && lines.length) { lines = lines.slice(1); this.skipping = false }
      if (this.rest.length > LONGEST_LINE) {
        // A line without an end: handle its start, ignore the rest. It must not fill the memory.
        if (!this.skipping) lines.push(this.rest.toString('utf8', 0, LONGEST_LINE))
        this.skipping = true; this.rest = Buffer.alloc(0)
      }
      this.publish(this.engine.take(this.module, lines.filter(Boolean).map(text => ({ text })), now, this.key, `${this.inode} ${this.at - this.rest.length}`))
      return n === CHUNK
    }
    // Nothing new. Was the log renamed (a new file with the same name) or emptied?
    try {
      const s = statSync(this.file)
      if (s.ino !== this.inode) return this.open(this.file)
      if (s.size < this.at) { this.at = 0; this.rest = Buffer.alloc(0); this.skipping = false; return true }
    } catch { /* between renaming and creating: try again */ }
    return false
  }
}

export class JournalSource {
  readonly key: string
  state: SourceState
  private process: ReturnType<typeof Bun.spawn> | undefined
  private stopped = false
  /** Resolved when it is known who logged in before. Nobody is blocked until then. */
  ready: Promise<void>
  constructor(private source: Extract<Source, { type: 'journal' }>, readonly module: Module, private engine: Engine, private publish: Publish, private command = 'journalctl') {
    this.state = { module: module.name, name: `journal: ${source.units.join(', ')}`, state: 'waiting', text: '' }
    this.key = `${module.name} ${this.state.name}` // two modules may read the same journal
    this.ready = Promise.race([this.before(), Bun.sleep(60000)])
    void this.ready.then(() => this.run())
  }
  private async run() {
    while (!this.stopped) {
      const started = Date.now()
      try { await this.follow() } catch (e) { this.state.text = (e as Error).message }
      if (this.stopped) return
      this.state.state = 'problem'; this.state.text ||= 'journalctl stopped; trying again'
      await Bun.sleep(Date.now() - started > 60000 ? 1000 : 10000)
    }
  }
  /** On a busy server, the journal sometimes cannot tell any more which service a short-lived process belonged to. Such a line counts if root wrote it:
   *  the kernel says who did, so another user cannot make one up. */
  private arguments(...more: string[]) { return ['--output=json', '--output-fields=MESSAGE,SYSLOG_IDENTIFIER,_SYSTEMD_UNIT,_UID', ...more, ...this.source.units.map(u => `_SYSTEMD_UNIT=${u}`), '+', '_UID=0', ...this.source.programs.map(p => `SYSLOG_IDENTIFIER=${p}`)] }
  private start(args: string[]) { return Bun.spawn([this.command, ...args], { stdin: 'ignore', stdout: 'pipe', stderr: 'pipe', env: { PATH: '/usr/bin:/bin', LANG: 'C.UTF-8' } }) }
  /** Once: who logged in during the last 7 days, such as the person installing this. */
  private async before() {
    const mark = `before ${this.key}`
    if (!this.module.events.some(e => e.trusts) || this.engine.store.position(mark)) return
    try {
      const p = this.start(this.arguments('--no-pager', '--since=-7d')), problem = new Response(p.stderr).text()
      this.process = p
      for await (const { lines } of this.read(p.stdout)) this.engine.learn(this.module, lines, Date.now())
      if (await p.exited) console.error(`Could not read earlier logins: ${(await problem).trim().slice(0, 200)}`)
      else if (!this.stopped) this.engine.store.setPosition(mark, 'done')
    } catch (e) { console.error(`Could not read earlier logins: ${(e as Error).message}`) }
  }
  private async follow() {
    let from = this.engine.store.position(this.key)
    if (!from) this.engine.store.setPosition(this.key, from = `--since=@${Math.floor(Date.now() / 1000)}`)
    const p = this.start(this.arguments('--follow', '--no-tail', from))
    this.process = p; this.state.state = 'reading'; this.state.text = ''
    const problem = new Response(p.stderr).text()
    for await (const { lines, last } of this.read(p.stdout)) if (this.stopped) break; else if (last) this.publish(this.engine.take(this.module, lines, Date.now(), this.key, `--after-cursor=${last}`))
    await p.exited
    this.state.text = (await problem).trim().split('\n')[0]?.slice(0, 200) ?? ''
  }
  private async *read(output: ReadableStream<Uint8Array>): AsyncGenerator<{ lines: Line[]; last: string | undefined }> {
    let rest = ''
    const text = new TextDecoder()
    for await (const part of output as unknown as AsyncIterable<Uint8Array>) {
      const rows = (rest + text.decode(part, { stream: true })).split('\n')
      rest = rows.pop()!
      if (rest.length > 1 << 20) rest = ''
      const lines: Line[] = []
      let last: string | undefined
      for (const row of rows) {
        let j: Record<string, unknown>
        try { j = JSON.parse(row) } catch { continue }
        if (typeof j.__CURSOR === 'string') last = j.__CURSOR
        if (!this.source.programs.includes(String(j.SYSLOG_IDENTIFIER))) continue
        if (j._SYSTEMD_UNIT === undefined ? j._UID !== '0' : !this.source.units.includes(String(j._SYSTEMD_UNIT))) continue
        // journalctl gives a list of bytes when a message is not plain text.
        const message = Array.isArray(j.MESSAGE) ? Buffer.from(j.MESSAGE as number[]).toString('utf8') : j.MESSAGE
        if (typeof message === 'string') lines.push({ text: message, at: Math.floor(Number(j.__REALTIME_TIMESTAMP) / 1000) || undefined } as Line)
      }
      yield { lines, last }
    }
  }
  close() { this.stopped = true; this.process?.kill() }
}

/** One container. The place is its id and the time of the last line, so a new container with the same name is read from its start. */
class ContainerSource {
  readonly key: string
  state: SourceState
  private stop = new AbortController()
  constructor(readonly container: Container, readonly module: Module, private engine: Engine, private publish: Publish, fresh: boolean, private helper: string) {
    this.key = `docker: ${module.name} ${container.name}`
    this.state = { module: module.name, name: `container ${container.name}`, state: 'waiting', text: '' }
    const saved = engine.store.position(this.key)
    if (!saved?.startsWith(`${container.id} `)) engine.store.setPosition(this.key, `${container.id} ${!saved && fresh ? new Date().toISOString().replace('Z', '000000Z') : '1970-01-01T00:00:00.000000000Z'}`)
    void this.run()
  }
  private async run() {
    while (!this.stop.signal.aborted) {
      try { await this.follow(); this.state.text = 'stopped' } catch (e) { this.state.text = (e as Error).message }
      if (this.stop.signal.aborted) return
      this.state.state = 'waiting'
      await Bun.sleep(5000)
    }
  }
  private async follow() {
    let last = this.engine.store.position(this.key)!.slice(65)
    const lines = new Lines(), from = last, parts = await followLogs(this.container.id, since(from), this.stop.signal, this.helper)
    this.state.state = 'reading'; this.state.text = ''
    for await (const p of parts) {
      if (this.stop.signal.aborted) return
      // Docker repeats the line at the place itself. The two streams of a container may be slightly out of order.
      const fresh = lines.add(p).filter(l => l.time > from)
      if (!fresh.length) continue
      for (const l of fresh) if (l.time > last) last = l.time
      this.publish(this.engine.take(this.module, fresh.filter(l => l.text).map(l => ({ text: l.text, at: Date.parse(l.time) })), Date.now(), this.key, `${this.container.id} ${last}`))
      await Bun.sleep(0)
    }
  }
  close() { this.stop.abort() }
}

export class Sources {
  containers: Container[] = []
  private reading = new Map<string, ContainerSource>()
  private seen: Set<string> | undefined
  docker: { state: 'missing' | 'off' | 'on' | 'problem'; text: string } = { state: 'missing', text: '' }
  files = new Map<string, FileSource>()
  journals: JournalSource[] = []
  private stopped = false
  private looked = 0
  constructor(private engine: Engine, private publish: Publish, private helper = HELPER) {
    for (const m of engine.modules) for (const s of m.sources) if (s.type === 'journal') this.journals.push(new JournalSource(s, m, engine, publish))
    this.look(true)
    void Promise.all(this.journals.map(j => j.ready)).then(() => { void this.loop(); void this.dockers() })
  }
  /** After modules were switched on or off. What happens while one is off is not read later: old attacks are not news. */
  use() {
    const on = new Set(this.engine.modules)
    for (const [k, f] of this.files) if (!on.has(f.module)) { f.close(); this.files.delete(k); this.engine.store.dropPosition(f.key) }
    for (const j of this.journals) if (!on.has(j.module)) {
      // Once it is on again, it looks at who logged in meanwhile.
      j.close(); this.engine.store.dropPosition(j.key); this.engine.store.dropPosition(`before ${j.key}`)
    }
    for (const [k, c] of this.reading) if (!on.has(c.module)) { c.close(); this.reading.delete(k); this.engine.store.dropPosition(c.key) }
    this.place()
    const read = this.journals = this.journals.filter(j => on.has(j.module))
    for (const m of this.engine.modules) if (!read.some(j => j.module === m)) for (const s of m.sources) if (s.type === 'journal') this.journals.push(new JournalSource(s, m, this.engine, this.publish))
    this.look(true)
  }
  /** Finds new log files. */
  private look(fresh: boolean) {
    this.looked = Date.now()
    for (const m of this.engine.modules) for (const s of m.sources) if (s.type === 'file') for (const file of findFiles(s.paths)) {
      const key = `${m.name} ${file}`
      if (!this.files.has(key) && this.files.size < 500) this.files.set(key, new FileSource(file, m, this.engine, this.publish, fresh))
    }
  }
  private async loop() {
    while (!this.stopped) {
      let more = false
      for (const f of this.files.values()) {
        try { more = f.step(Date.now()) || more } catch (e) { f.state.state = 'problem'; f.state.text = (e as Error).message }
        await Bun.sleep(0) // let the API answer in between
        if (this.stopped) return
      }
      if (Date.now() - this.looked > 10000) this.look(false)
      if (!more) await Bun.sleep(200)
    }
  }
  /** Looks for containers every few seconds, if the owner allowed it on this server. */
  private async dockers() {
    while (!this.stopped) {
      if (!existsSync(this.helper)) this.docker = { state: hasDocker() ? 'off' : 'missing', text: '' }
      else try {
        this.containers = await listContainers(this.helper)
        if (this.stopped) return
        this.docker = { state: 'on', text: '' }; this.place()
        this.seen = new Set(this.containers.map(c => c.id))
      } catch (e) { this.docker = { state: 'problem', text: (e as Error).message.slice(0, 200) } }
      if (this.docker.state === 'off' || this.docker.state === 'missing') { this.containers = []; this.seen = undefined; this.place() }
      await Bun.sleep(5000)
    }
  }
  private place() {
    const want = new Map<string, { c: Container; m: Module }>(this.containers.flatMap(c => this.engine.modules.filter(m => fits(m, c)).map(m => [`${m.name} ${c.id}`, { c, m }] as const)))
    for (const [k, r] of this.reading) if (!want.has(k)) { r.close(); this.reading.delete(k) }
    // What a container wrote before lazysec looked at it is not news. One that started later is read from its start.
    for (const [k, { c, m }] of want) if (!this.reading.has(k)) this.reading.set(k, new ContainerSource(c, m, this.engine, this.publish, !this.seen || this.seen.has(c.id), this.helper))
  }
  states(): SourceState[] { return [...this.journals, ...this.files.values(), ...this.reading.values()].map(s => s.state) }
  close() { this.stopped = true; for (const s of [...this.journals, ...this.files.values(), ...this.reading.values()]) s.close() }
}

export function findFiles(paths: string[]): string[] {
  const out = new Set<string>()
  for (const p of paths) {
    if (!p.includes('*')) { if (existsSync(p)) out.add(p); continue }
    try { for (const f of new Bun.Glob(p.slice(1)).scanSync({ cwd: '/', absolute: true, onlyFiles: true, followSymlinks: false })) out.add(f) } catch { /* no rights, or not there */ }
  }
  return [...out].sort()
}
