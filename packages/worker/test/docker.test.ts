import { afterAll, describe, expect, test } from 'bun:test'
import { mkdtempSync, rmSync } from 'node:fs'
import { join } from 'node:path'
import type { Event } from '@lazysec/api'
import { fits, followLogs, imageName, Lines, listContainers, serveLogs, since } from '../src/docker.ts'
import { Engine } from '../src/engine.ts'
import { loadAll } from '../src/modules.ts'
import { Sources } from '../src/sources.ts'
import { Store } from '../src/store.ts'

// Short: the name of a socket may have about 100 characters.
const temp = mkdtempSync('/tmp/lz-'), all = loadAll(process.env.LAZYSEC_MODULES ?? join(import.meta.dir, '../../../../lazysec-modules')), nginx = all.find(m => m.name === 'nginx')!
const A = 'a'.repeat(64), B = 'b'.repeat(64), docker = join(temp, 'd.sock'), socket = join(temp, 'h.sock')
const frame = (stream: number, text: string) => { const b = Buffer.from(text), h = Buffer.alloc(8); h[0] = stream; h.writeUInt32BE(b.length, 4); return Buffer.concat([h, b]) }
const stamp = (ms: number) => new Date(ms).toISOString().replace('Z', '000000Z')
const web = (path: string) => `198.51.100.1 - - [01/Jan/2027:10:00:00 +0000] "GET ${path} HTTP/1.1" 404 9 "-" "-"`

/** Stands in for Docker, and notes what it was asked. */
const asked: string[] = [], logs = new Map<string, { at: number; text: string }[]>()
let running: unknown[] = []
const fake = Bun.serve({ unix: docker, idleTimeout: 0, fetch(r) {
  const u = new URL(r.url); asked.push(`${r.method} ${u.pathname}${u.search}`)
  if (u.pathname === '/containers/json') return Response.json(running)
  const id = u.pathname.split('/')[2]!, from = Number(u.searchParams.get('since')) * 1000
  return new Response((async function* () { let n = 0; for (;;) { const l = logs.get(id)!; for (; n < l.length; n++) if (l[n]!.at >= from) yield frame(1, `${stamp(l[n]!.at)} ${l[n]!.text}\n`); await Bun.sleep(20); if (r.signal.aborted) return } })() as any)
} })
const helper = serveLogs(docker, socket)
afterAll(() => { void helper.stop(true); void fake.stop(true); rmSync(temp, { recursive: true, force: true }) })
const box = (Id: string, name: string, Image = 'nginx:1.29', Labels = {}) => ({ Id, Names: [`/${name}`], Image, Labels, Command: 'serve --password=secret' })
const until = async (done: () => boolean) => { for (let i = 0; i < 500 && !done(); i++) await Bun.sleep(20); expect(done()).toBe(true) }

describe('the helper', () => {
  test('gives names and images, and nothing that can hold a password', async () => {
    running = [box(A, 'web', 'nginx:1.29', { 'lazysec.module': 'nginx', token: 'secret' }), { Id: '../x', Names: ['/bad'] }, null]
    expect(await listContainers(socket)).toEqual([{ id: A, name: 'web', image: 'nginx:1.29', module: 'nginx' }])
    expect(await (await fetch('http://x/containers', { unix: socket })).text()).not.toContain('secret')
  })
  test('passes nothing else on to Docker', async () => {
    asked.length = 0
    for (const [path, status] of [['/', 404], ['/containers/json', 404], [`/containers/${A}/json`, 404], ['/info', 404], [`/logs?id=${A}`, 400], [`/logs?id=../../info&since=0`, 400], [`/logs?id=${A}&since=0%26tail=1`, 400], [`/logs?id=${A.slice(1)}&since=0`, 400]] as const) expect((await fetch(`http://x${path}`, { unix: socket })).status, path).toBe(status)
    for (const method of ['POST', 'DELETE', 'PUT']) expect((await fetch('http://x/containers', { unix: socket, method })).status).toBe(405)
    expect(asked).toEqual([])
  })
})
describe('lines', () => {
  const t = stamp(0), long = 'x'.repeat(200_000)
  test('pieces of any size, both streams mixed, and endless lines', () => {
    const all = Buffer.concat([Buffer.from('\n'), frame(1, `${t} one\n${t} tw`), frame(2, `${t} error\n`), frame(1, `o\n`), frame(1, `${t} ${long}\n${t} last\n`)])
    for (const size of [1, 7, 4096, all.length]) {
      const l = new Lines(), got: string[] = []
      for (let i = 0; i < all.length; i += size) got.push(...l.add(all.subarray(i, i + size)).map(x => x.text))
      expect(got.map(x => x.slice(0, 10))).toEqual(['one', 'error', 'two', 'xxxxxxxxxx', 'last']); expect(got[3]!.length).toBeLessThan(65537)
    }
  })
  test('a container with a terminal has no headers', () => { const l = new Lines(); expect([...l.add(Buffer.from(`\n${t} a\r\n${t} `)), ...l.add(Buffer.from('b\r\n'))].map(x => x.text)).toEqual(['a', 'b']) })
  test('something unknown is not guessed', () => { expect(() => new Lines().add(Buffer.concat([frame(1, 'x'), Buffer.from([9, 0, 0, 0, 0, 0, 0, 1])]))).toThrow() })
  test('a time keeps all its digits', () => { expect(since('2027-01-01T00:00:01.123456789Z')).toBe('1798761601.123456789') })
})
test('which module a container gets', () => {
  for (const x of ['nginx', 'nginx:1.29', 'nginx@sha256:00', 'library/nginx', 'docker.io/library/nginx:1@sha256:00']) expect(imageName(x), x).toBe('nginx')
  expect(imageName('registry.example.com:5000/me/nginx:2')).toBe('registry.example.com:5000/me/nginx')
  const c = (image: string, module = '') => fits(nginx, { id: A, name: 'x', image, module })
  expect([c('nginx:1'), c('me/nginx'), c('me/shop'), c('me/shop', 'nginx'), c('nginx', 'none')]).toEqual([true, false, false, true, false])
  expect(fits(all.find(m => m.name === 'ssh')!, { id: A, name: 'x', image: 'me/x', module: 'ssh' })).toBe(false) // its logins are trusted, so only the journal counts
})
test('containers are followed: nothing old, nothing twice, nothing missed', async () => {
  const now = Date.now(), file = join(temp, 'x.db'), m = { ...nginx, sources: nginx.sources.filter(s => s.type === 'docker') }, got: Event[] = [], paths = () => got.map(x => x.fields.path)
  logs.set(A, [{ at: now - 60000, text: web('/old') }]); running = [box(A, 'web'), box(B, 'db', 'mysql:8')]; logs.set(B, [])
  const begin = () => { const store = new Store(file), s = new Sources(new Engine([m], store), x => got.push(...x), socket); return { s, stop: () => { s.close(); store.close() } } }
  let w = begin(); await until(() => w.s.states()[0]?.state === 'reading'); expect(w.s.docker.state).toBe('on'); expect(w.s.states().map(x => x.name)).toEqual(['container web'])
  const say = (id: string, path: string) => logs.get(id)!.push({ at: Date.now(), text: web(path) })
  say(A, '/one'); await until(() => got.length === 1); w.stop(); say(A, '/while-away'); await Bun.sleep(50)
  w = begin(); await until(() => got.length === 2); await Bun.sleep(200); expect(paths()).toEqual(['/one', '/while-away'])
  // Made again with the same name, as after a new image: another id, read from its start.
  logs.set(B, [{ at: Date.now(), text: web('/new-start') }]); running = [box(B, 'web')]; await until(() => got.length === 3); expect(paths()[2]).toBe('/new-start')
  running = []; await until(() => !w.s.states().length); w.stop()
}, 30000)
test('following ends when asked', async () => { logs.set(A, []); const stop = new AbortController(); const it = (await followLogs(A, '0', stop.signal, socket))[Symbol.asyncIterator](); await it.next(); setTimeout(() => stop.abort(), 50); await it.next().then(r => expect(r.done).toBe(true), () => {}) })
