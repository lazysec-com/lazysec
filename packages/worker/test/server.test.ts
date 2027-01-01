import { afterAll, beforeAll, describe, expect, test } from 'bun:test'
import { mkdtempSync, rmSync } from 'node:fs'
import { connect } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { ROUTES, problem, type Event, type Route } from '@lazysec/api'
import { Engine } from '../src/engine.ts'
import { addKey, Keys, removeKey } from '../src/keys.ts'
import { loadAll } from '../src/modules.ts'
import { Api, mayListen, tailscaleAddress } from '../src/server.ts'
import { Store } from '../src/store.ts'

const MODULES = process.env.LAZYSEC_MODULES ?? join(import.meta.dir, '../../../../lazysec-modules')
const temp = mkdtempSync(join(tmpdir(), 'lazysec-')), keyFile = join(temp, 'keys.json')
const write = addKey(keyFile, 'laptop', 'write'), read = addKey(keyFile, 'dashboard', 'read'), block = addKey(keyFile, 'phone', 'block'), PORT = 20000 + process.pid % 20000
const store = new Store(':memory:'), modules = loadAll(MODULES), engine = new Engine(modules, store), web = modules.find(m => m.name === 'nginx')!
let api: Api
beforeAll(() => { api = new Api(engine, store, new Keys(keyFile), PORT, 'test', true, () => undefined) })
afterAll(() => { api.close(); store.close(); rmSync(temp, { recursive: true, force: true }) })
const url = (path: string) => `http://127.0.0.1:${PORT}${path}`
const ask = (path: string, { key = write, method = 'GET', body, headers = {} }: { key?: string; method?: string; body?: unknown; headers?: Record<string, string> } = {}) =>
  fetch(url(path), { method, headers: { authorization: `Bearer ${key}`, ...headers }, ...(body === undefined ? {} : { body: typeof body === 'string' ? body : JSON.stringify(body) }) })
const json = async (path: string) => (await ask(path)).json() as Promise<any>
const attack = (path: string, ip = '198.51.100.9') => api.publish(engine.take(web, [{ text: `${ip} - - [01/Jan/2027:10:00:00 +0000] "GET ${path} HTTP/1.1" 403 9 "-" "-"` }], Date.now()))

describe('where it listens', () => {
  test('only this server and Tailscale', () => {
    for (const ip of ['127.0.0.1', '100.64.0.1', '100.127.255.254']) expect(mayListen(ip)).toBe(true)
    for (const ip of ['0.0.0.0', '::', '', '203.0.113.1', '192.168.1.1', '10.0.0.1', '100.63.255.255', '100.128.0.1', 'localhost', '::1', '172.17.0.1']) expect(mayListen(ip), ip).toBe(false)
    const a = (address: string) => [{ address, family: 'IPv4' }] as any
    expect(tailscaleAddress({ eth0: a('100.64.0.9'), tailscale0: a('100.64.0.5') })).toBe('100.64.0.5')
    expect(tailscaleAddress({ eth0: a('100.64.0.9') })).toBeUndefined()
    expect(tailscaleAddress({ tailscale0: a('203.0.113.5') })).toBeUndefined()
    expect(api.listening()).toEqual([`127.0.0.1:${PORT}`])
  })
  test('a wrong address from elsewhere in the program is refused too', () => {
    const own = new Api(engine, store, new Keys(keyFile), PORT + 1, 'x', true, () => '0.0.0.0')
    expect(own.listening()).toEqual([`127.0.0.1:${PORT + 1}`]); own.close()
  })
})

describe('keys and rights', () => {
  test('every address needs a key', async () => {
    for (const r of Object.values(ROUTES) as Route[]) expect((await fetch(url(r.path.replace('{id}', '1')), { method: r.method })).status).toBeOneOf([401, 429])
  })
  test('a read key cannot change anything', async () => {
    await Bun.sleep(0)
    for (const r of Object.values(ROUTES) as Route[]) if (r.right !== 'read') expect((await ask(r.path.replace('{id}', '1'), { key: read, method: r.method, body: r.body ? {} : undefined })).status).toBe(429)
  })
  test('ten wrong keys close the door for a minute, and then it opens', async () => {
    expect((await ask('/v1/status')).status).toBe(429)
    for (const w of (api as any).wrong.values()) w.since -= 61000
    await Bun.sleep(1200)
    expect((await ask('/v1/status')).status).toBe(200)
    for (const r of Object.values(ROUTES) as Route[]) if (r.right !== 'read') expect((await ask(r.path.replace('{id}', '1'), { key: read, method: r.method, body: r.body ? {} : undefined })).status).toBe(403)
    for (const r of Object.values(ROUTES) as Route[]) if (r.right !== 'read') {
      const got = (await ask(r.path.replace('{id}', '1').replace('{ip}', '203.0.113.200'), { key: block, method: r.method, body: r.body ? {} : undefined })).status
      if (r.right === 'write') expect(got).toBe(403); else expect(got).toBeOneOf([400, 404, 409])
    }
    const phone = await (await ask('/v1/hello', { key: block })).json() as any
    expect(phone.right).toBe('block'); expect(phone.can).toContain('unblock'); expect(phone.can).not.toContain('allow'); expect(phone.can).not.toContain('update')
    expect((await json('/v1/hello')).can).toContain('allow')
    expect(((await (await ask('/v1/hello', { key: read })).json()) as any).can).not.toContain('allow')
  })
  test('web pages are refused, and no address gives them permission', async () => {
    const r = await ask('/v1/status', { headers: { origin: 'http://evil.example' } })
    expect(r.status).toBe(403)
    expect(r.headers.get('access-control-allow-origin')).toBeNull()
    expect((await fetch(url('/v1/status'), { method: 'OPTIONS', headers: { origin: 'http://evil.example' } })).status).toBe(403)
  })
})

describe('reading and changing', () => {
  test('wrong requests are refused with a reason', async () => {
    const bad: [string, string, unknown?][] = [
      ['GET', '/v1/nothing'], ['GET', '/'], ['DELETE', '/v1/rules'], ['GET', '/v1/events?limit=0'], ['GET', '/v1/events?limit=x'], ['GET', "/v1/events?ip='--"], ['GET', '/v1/events?rule=a%20b'],
      ['POST', '/v1/allowed', 'no json'], ['POST', '/v1/allowed', {}], ['POST', '/v1/allowed', []], ['POST', '/v1/allowed', { ip: '999.1.1.1', name: 'x' }], ['POST', '/v1/allowed', { ip: '0.0.0.0/0', name: 'x' }],
      ['POST', '/v1/allowed', { ip: '203.0.113.5', name: 'x\u001b[31m' }], ['POST', '/v1/allowed', { ip: '203.0.113.5', name: 7 }], ['PATCH', '/v1/rules/web-env', { action: 'run' }], ['PATCH', '/v1/rules/none', { action: 'off' }],
      ['PATCH', '/v1/limits/web-attacks', { count: 0, within: 60 }], ['PATCH', '/v1/limits/web-attacks', { count: 1.5, within: 60 }], ['DELETE', '/v1/allowed/999'], ['DELETE', '/v1/allowed/%2e%2e'],
    ]
    for (const [method, path, body] of bad) {
      const r = await ask(path, { method, body })
      expect([400, 404, 405], `${method} ${path} ${JSON.stringify(body)}`).toContain(r.status)
      expect((await r.json() as any).error).toBeString()
    }
    expect((await ask('/v1/allowed', { method: 'POST', body: 'x'.repeat(20000) })).status).toBe(413)
    expect(await json('/v1/changes')).toEqual([])
  })
  test('changes work, last, and say who made them', async () => {
    expect((await ask('/v1/allowed', { method: 'POST', body: { ip: '203.0.113.0/24', name: 'office' } })).status).toBe(200)
    expect((await ask('/v1/allowed', { method: 'POST', body: { ip: '203.0.113.0/24', name: 'again' } })).status).toBe(400)
    const [a] = await json('/v1/allowed'); expect(a).toMatchObject({ ip: '203.0.113.0/24', by: 'laptop' }); expect(engine.spared('203.0.113.9')).not.toBe('')
    expect((await ask(`/v1/allowed/${a.id}`, { method: 'DELETE' })).status).toBe(200); expect(engine.spared('203.0.113.9')).toBe('')
    await ask('/v1/rules/web-env', { method: 'PATCH', body: { action: 'watch' } })
    await ask('/v1/limits/web-attacks', { method: 'PATCH', body: { count: 9, within: 60, unknown: 'ignored' } })
    expect((await json('/v1/rules')).find((r: any) => r.id === 'web-env')).toMatchObject({ action: 'watch', original: 'block' })
    expect((await json('/v1/limits')).find((l: any) => l.id === 'web-attacks')).toMatchObject({ count: 9, within: 60, original: { count: 5, within: 600 } })
    await ask('/v1/rules/web-env', { method: 'PATCH', body: { action: 'original' } }); await ask('/v1/limits/web-attacks', { method: 'PATCH', body: { count: 5, within: 600 } })
    expect((await json('/v1/rules')).every((r: any) => r.action === r.original)).toBe(true)
    const changes = await json('/v1/changes'); expect(changes).toHaveLength(6); expect(changes.every((c: any) => c.by === 'laptop')).toBe(true)
  })
  test('events can be filtered', async () => {
    for (let i = 0; i < 3; i++) attack('/.env'); attack('/.git/x', '2001:db8::1')
    expect(await json('/v1/events')).toHaveLength(4)
    expect(await json('/v1/events?ip=2001:DB8:0::1')).toHaveLength(1)
    expect(await json('/v1/events?rule=web-env&limit=2')).toHaveLength(2)
    expect((await json('/v1/events?after=2')).map((e: Event) => e.id)).toEqual([3, 4])
    expect((await json('/v1/events?before=3')).map((e: Event) => e.id)).toEqual([2, 1])
  })
  test('answers look as described', async () => {
    const all = await json('/v1/openapi.json')
    for (const [name, r] of Object.entries(ROUTES) as [string, Route][]) {
      expect(all.paths[r.path][r.method.toLowerCase()].operationId).toBe(name)
      if (r.method === 'GET' && !r.stream) expect(problem(r.answer!, JSON.parse((await (await ask(r.path)).text()).replaceAll(':null', ':""'))), name).toBeUndefined()
    }
  })
})

async function* stream(path: string, headers: Record<string, string> = {}, key = read) {
  const r = await ask(path, { key, headers }); let rest = ''
  const text = new TextDecoder()
  for await (const part of r.body as unknown as AsyncIterable<Uint8Array>) {
    const blocks = (rest + text.decode(part, { stream: true })).split('\n\n'); rest = blocks.pop()!
    for (const b of blocks) { const data = b.split('\n').find(l => l.startsWith('data: ')); if (data) yield JSON.parse(data.slice(6)) as Event }
  }
}
const viewers = async () => (await json('/v1/status')).viewers as number
const wait = async (done: () => Promise<boolean>) => { for (let i = 0; i < 100; i++) { if (await done()) return true; await Bun.sleep(50) } return false }

describe('live view', () => {
  test('shows recorded events, or everything', async () => {
    const some: Event[] = [], all: Event[] = []
    const a = (async () => { for await (const e of stream('/v1/events/live')) { some.push(e); if (some.length === 2) return } })()
    const b = (async () => { for await (const e of stream('/v1/events/live?all=true')) { all.push(e); if (all.length === 3) return } })()
    await wait(async () => await viewers() === 2)
    attack('/.env'); attack('/fine'); attack('/.git/y')
    await Promise.all([a, b])
    expect(some.map(e => e.fields.path)).toEqual(['/.env', '/.git/y']); expect(all.map(e => e.fields.path)).toEqual(['/.env', '/fine', '/.git/y'])
    expect(all[1]!.id).toBeUndefined(); expect(await wait(async () => await viewers() === 0)).toBe(true)
  })
  test('a viewer that falls behind is dropped and then gets everything, once', async () => {
    const first = store.lastEvent(), slow = connect(PORT, '127.0.0.1'); let got = ''
    slow.write(`GET /v1/events/live HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer ${read}\r\nLast-Event-ID: ${first}\r\n\r\n`)
    await wait(async () => await viewers() === 1); slow.pause()
    const lines = Array.from({ length: 1000 }, () => ({ text: `198.51.100.9 - - [01/Jan/2027:10:00:00 +0000] "GET /.env/${'x'.repeat(200)} HTTP/1.1" 403 9 "-" "-"` }))
    for (let i = 0; i < 60; i++) { api.publish(engine.take(web, lines, Date.now())); await Bun.sleep(1) }
    expect(await wait(async () => await viewers() === 0)).toBe(true)
    const ended = new Promise(r => slow.on('close', r)); slow.on('data', d => { got += d }); slow.resume(); await Promise.race([ended, Bun.sleep(3000)]); slow.destroy()
    const ids = [...got.matchAll(/^id: ([0-9]+)$/gm)].map(m => Number(m[1])), last = store.lastEvent()
    while (ids.at(-1)! < last) for await (const e of stream('/v1/events/live', { 'last-event-id': String(ids.at(-1)) })) { ids.push(e.id!); if (e.id === last) break }
    expect(ids.length).toBe(60000); expect(ids.every((id, i) => id === first + 1 + i)).toBe(true)
  }, 30000)
  test('removing a key ends its live views', async () => {
    const key = addKey(keyFile, 'old', 'read'); await Bun.sleep(1200)
    const open = (async () => { for await (const _ of stream('/v1/events/live', {}, key)); return 'ended' })()
    await wait(async () => await viewers() === 1); removeKey(keyFile, 'old')
    expect(await Promise.race([open.catch(() => 'ended'), Bun.sleep(4000)])).toBe('ended')
    expect((await ask('/v1/status', { key })).status).toBe(401)
  })
})

describe('suspects, names, networks, preview and AbuseIPDB', () => {
  const line = (ip: string, path: string, status = 404, method = 'GET') => { const [, d, m, y, t] = new Date().toUTCString().split(/[ ,]+/); return { text: `${ip} - - [${d}/${m}/${y}:${t} +0000] "${method} ${path} HTTP/1.1" ${status} 9 "-" "-"` } }
  const post = (path: string, body: unknown = {}, o = {}) => ask(path, { method: 'POST', body, ...o })
  test('a suspect is listed, found by its address, and checked', async () => {
    engine.take(web, [line('192.0.2.140', '/.env'), line('192.0.2.140', '/login', 200, 'POST')], Date.now()); await engine.people.tidy(Date.now(), async () => undefined, () => false)
    expect(await json('/v1/suspects')).toMatchObject([{ ip: '192.0.2.140', level: 'check', blocked: false }]); expect((await json('/v1/status')).suspects).toBe(1)
    expect(await json('/v1/lookup/192.0.2.140')).toMatchObject({ state: '', events: 1, suspect: { level: 'check' }, rules: [{ count: 1 }, { count: 1 }] })
    expect((await post('/v1/suspects/192.0.2.140/checked', undefined, { key: block })).status).toBe(200); expect(await json('/v1/suspects')).toEqual([]); expect((await post('/v1/suspects/192.0.2.141/checked')).status).toBe(404)
  })
  test('host names are allowed only if they are names', async () => {
    for (const host of ['localhost', '203.0.113.9', 'a b.example.com', 'x.example.com/..', '-a.example.com', 'http://example.com']) expect((await post('/v1/names', { host, name: 'x' })).status, host).toBe(400)
    expect((await post('/v1/names', { host: 'Home.Example.com', name: 'home' })).status).toBe(200); expect((await post('/v1/names', { host: 'home.example.com', name: 'home' })).status).toBe(400)
    const [n] = await json('/v1/names'); expect(n).toMatchObject({ host: 'home.example.com', ips: [] }); expect((await ask(`/v1/names/${n.id}`, { method: 'DELETE' })).status).toBe(200); expect(await json('/v1/names')).toEqual([])
  })
  test('hours and suspects of a limit stay when an older interface changes only the rest', async () => {
    const limit = async () => (await json('/v1/limits')).find((l: any) => l.id === 'web-attacks'), change = (body: unknown) => ask('/v1/limits/web-attacks', { method: 'PATCH', body })
    await change({ count: 5, within: 600, hours: 48, suspect: 2 }); await change({ count: 6, within: 600 }); expect(await limit()).toMatchObject({ count: 6, hours: 48, suspect: 2 })
    expect((await change({ count: 5, within: 600, hours: 0 })).status).toBe(400); await change({ count: 5, within: 600, hours: 24, suspect: 3 }); expect(store.settings('limit').has('web-attacks')).toBe(false)
  })
  test('networks and a preview', async () => {
    store.addRange('198.51.100.0/24', Date.now(), Date.now() + 9999, 'test'); const [r] = await json('/v1/ranges'); expect(r.net).toBe('198.51.100.0/24')
    expect((await ask(`/v1/ranges/${r.id}`, { method: 'DELETE', key: block })).status).toBe(200); expect(await json('/v1/ranges')).toEqual([])
    const p = await (await post('/v1/preview', { limits: [{ id: 'web-attacks', count: 1, within: 600 }] }, { key: read })).json() as any; expect(p.added).toBeGreaterThan(0); expect((await json('/v1/limits')).find((l: any) => l.id === 'web-attacks').count).toBe(5)
    expect((await post('/v1/preview', { limits: [{ id: 'none', count: 1, within: 600 }] })).status).toBe(404)
  })
  test('an AbuseIPDB key must look like one, and needs full rights', async () => {
    expect((await ask('/v1/abuse', { method: 'PATCH', key: block, body: { key: '' } })).status).toBe(403); expect((await ask('/v1/abuse', { method: 'PATCH', body: { key: 'x y' } })).status).toBe(400); expect((await ask('/v1/abuse', { method: 'PATCH', body: { report: 'yes' } })).status).toBe(400)
  })
})

describe('history and exceptions', () => {
  test('a search over the API, with every value checked', async () => {
    attack('/.git/config', '198.51.100.201'); const q = `/v1/history?since=0&ip=198.51.100.201`
    expect(await json(q)).toMatchObject({ total: 1, list: [{ path: '/.git/config', status: '403' }] }); expect((await json(`${q}&group=rule`)).groups.length).toBeGreaterThan(0)
    const many = await Promise.all(Array.from({ length: 9 }, () => ask(q))), good = many.filter(r => r.status === 200).length; expect(good).toBeGreaterThanOrEqual(5); expect(many.every(r => r.status === 200 || r.status === 429)).toBe(true); expect((await ask(q)).status).toBe(200)
    for (const bad of ['which=x', 'group=x', 'sort=x', 'limit=0', 'limit=5000', 'bars=101', 'ip=x', 'rule=A', 'status=1', 'since=5&until=5', `find=${'x'.repeat(201)}`]) expect((await ask(`/v1/history?${bad}`)).status, bad).toBe(400)
  })
  test('a rule is turned off for one website and on again', async () => {
    const rule = engine.modules.find(m => m.name === 'nginx')!.rules[0]!.id, put = (body: unknown) => ask('/v1/exceptions', { method: 'POST', body })
    expect((await put({ rule, site: 'Shop.example.com:443' })).status).toBe(200); expect((await put({ rule, site: 'shop.example.com' })).status).toBe(409); expect((await put({ rule: 'no-such-rule', site: 'a.example' })).status).toBe(404); expect((await put({ rule, site: 'a b' })).status).toBe(400)
    const [x] = await json('/v1/exceptions'); expect(x).toMatchObject({ rule, site: 'shop.example.com', by: 'laptop' }); expect((await ask(`/v1/exceptions/${x.id}`, { method: 'DELETE' })).status).toBe(200); expect(await json('/v1/exceptions')).toEqual([]); expect((await ask(`/v1/exceptions/${x.id}`, { method: 'DELETE' })).status).toBe(404)
  })
})
