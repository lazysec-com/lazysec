import { afterAll, beforeAll, describe, expect, test } from 'bun:test'
import { mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { writeInvite } from '@lazysec/api'
import { Catalog } from '../../worker/src/catalog.ts'
import { Engine } from '../../worker/src/engine.ts'
import { addKey, Keys, removeKey } from '../../worker/src/keys.ts'
import { loadAll } from '../../worker/src/modules.ts'
import { Api } from '../../worker/src/server.ts'
import { Store } from '../../worker/src/store.ts'
import { App, bindProblem, tailscaleAddress } from '../src/server.ts'
import { Vault } from '../src/vault.ts'
import { cleanEvent, cleanHistory } from '../src/workers.ts'

const temp = mkdtempSync(join(tmpdir(), 'lazysec-app-')), file = join(temp, 'data/servers.vault'), web = join(temp, 'web'), keyFile = join(temp, 'keys.json')
const PORT = 40000 + process.pid % 9000, WORKER = PORT + 9001, BAD = PORT + 9002, PASSWORD = 'correct horse battery'
const MODULES = process.env.LAZYSEC_MODULES ?? join(import.meta.dir, '../../../../lazysec-modules'), modules = loadAll(MODULES), nginx = modules.find(m => m.name === 'nginx')!
const store = new Store(':memory:'), engine = new Engine(modules, store), full = addKey(keyFile, 'mac', 'write'), phone = addKey(keyFile, 'phone', 'block'), read = addKey(keyFile, 'tv', 'read')
let app: App, worker: Api, token = ''
const start = () => new App(new Vault(file), { port: PORT, web })
const startWorker = () => { const api = new Api(engine, store, new Keys(keyFile), WORKER, 'web-1', false); api.catalog = new Catalog(MODULES, '/none', store, undefined, () => 'seen'); return api }
beforeAll(() => { mkdirSync(web); writeFileSync(join(web, 'index.html'), '<title>page</title>'); writeFileSync(join(temp, 'secret.js'), 'no'); worker = startWorker(); app = start() })
afterAll(() => { app.close(); worker.close(); store.close(); rmSync(temp, { recursive: true, force: true }) })

const url = (p: string) => `http://127.0.0.1:${PORT}${p}`
const call = (path: string, body?: unknown, { method = body === undefined ? 'GET' : 'POST', headers = {}, as = token }: { method?: string; headers?: Record<string, string>; as?: string } = {}) =>
  fetch(url(path), { method, headers: { ...(as ? { authorization: `Bearer ${as}` } : {}), ...headers }, body: body === undefined ? undefined : JSON.stringify(body) })
const json = async (r: Promise<Response>) => (await r).json() as Promise<any>
const until = async (ok: () => boolean) => { for (let i = 0; i < 150 && !ok(); i++) await Bun.sleep(40); expect(ok()).toBe(true) }
const attack = (path: string, ip = '198.51.100.9') => worker.publish(engine.take(nginx, [{ text: `${ip} - - [01/Jan/2027:10:00:00 +0000] "GET ${path} HTTP/1.1" 403 9 "-" "-"` }], Date.now()))
const invite = (key: string, name = 'web-1', port = WORKER) => writeInvite({ name, address: '127.0.0.1', port, key })

describe('password', () => {
  test('nothing works before there is one, and short ones are refused', async () => {
    expect(await json(call('/api/state'))).toMatchObject({ new: true, here: true, session: false, locked: true })
    expect((await call('/api/login', { password: PASSWORD })).status).toBe(409)
    expect((await call('/api/setup', { password: 'short' })).status).toBe(400)
    for (const p of ['/api/live', '/api/blocks', '/api/decisions']) expect((await call(p)).status).toBe(401)
    expect((await call('/api/servers', { text: invite(full) })).status).toBe(401)
  })
  test('it is set once', async () => {
    token = (await json(call('/api/setup', { password: PASSWORD }))).token
    expect(token).toHaveLength(43); expect(statSync(file).mode & 0o777).toBe(0o600); expect(statSync(join(temp, 'data')).mode & 0o777).toBe(0o700)
    expect((await call('/api/setup', { password: 'another password' })).status).toBe(409)
  })
  test('the file has no readable names or keys, and a change in it is noticed', async () => {
    const f = join(temp, 'two.vault'), v = new Vault(f); await v.create(PASSWORD); v.add({ name: 'hidden-name', address: '100.64.0.7', port: 9119, key: full })
    const text = readFileSync(f, 'utf8')
    for (const secret of ['hidden-name', '100.64.0.7', full, PASSWORD]) expect(text).not.toContain(secret)
    expect(Buffer.from(JSON.parse(text).data, 'base64').toString('latin1')).not.toContain('hidden-name')
    v.lock(); expect(v.servers).toHaveLength(0); expect(() => v.add({ name: 'x', address: '100.64.0.8', port: 9119, key: full })).toThrow('Locked')
    expect(await v.unlock('wrong password')).toBe(false); expect(v.open).toBe(false)
    expect(await v.unlock(PASSWORD)).toBe(true); expect(v.servers[0]!.key).toBe(full)
    const old = JSON.parse(text), data = Buffer.from(old.data, 'base64'); data[3]! ^= 1
    writeFileSync(f, JSON.stringify({ ...old, data: data.toString('base64') })); expect(await new Vault(f).unlock(PASSWORD)).toBe(false)
    writeFileSync(f, JSON.stringify({ ...old, passes: 1 })); expect(new Vault(f).unlock(PASSWORD)).rejects.toThrow('another version')
  })
})

describe('other websites and programs', () => {
  test('unknown names and websites are refused', async () => {
    expect((await call('/api/state', undefined, { headers: { host: `evil.example:${PORT}` } })).status).toBe(421)
    for (const origin of ['http://evil.example', `https://localhost:${PORT}`, 'null', 'http://localhost:3000']) expect((await call('/api/state', undefined, { headers: { origin } })).status).toBe(403)
    const r = await call('/api/state', undefined, { headers: { origin: `http://127.0.0.1:${PORT}` } })
    expect(r.status).toBe(200); expect(r.headers.get('access-control-allow-origin')).toBeNull(); expect(r.headers.get('set-cookie')).toBeNull()
  })
  test('the page is strict, and no other file can be read', async () => {
    const r = await call('/'); expect(await r.text()).toContain('page'); expect(r.headers.get('content-security-policy')).toContain("default-src 'none'")
    expect(await (await call('/servers')).text()).toContain('page')
    for (const p of ['/..%2fsecret.js', '/%2e%2e/secret.js', '/..%2f..%2fsecret.js', '/x.js']) expect((await call(p)).status, p).toBe(404)
  })
  test('it never listens on a public address, and on a home network only with HTTPS', () => {
    for (const a of ['127.0.0.1', 'tailscale', '100.64.0.5', '100.127.9.9']) expect(bindProblem(a, false), a).toBeUndefined()
    for (const a of ['0.0.0.0', '::', '203.0.113.5', '100.63.0.1', '172.32.0.1', '169.254.1.1', '192.0.2.1']) for (const https of [true, false]) expect(bindProblem(a, https), a).toBeString()
    for (const a of ['192.168.1.5', '10.0.0.5', '172.16.0.5']) { expect(bindProblem(a, false), a).toContain('password'); expect(bindProblem(a, true), a).toBeUndefined() }
    for (const a of ['', 'localhost', 'example.com', '1.2.3', '010.0.0.1', '10.0.0.256']) expect(bindProblem(a, true), a).toBeString()
    expect(() => new App(new Vault(join(temp, 'none')), { port: PORT + 3, web, bind: '0.0.0.0' })).toThrow('internet')
  })
  test('only the Tailscale address is used for the phone', () => {
    const a = (address: string) => [{ address, family: 'IPv4' }] as any
    expect(tailscaleAddress({ en0: a('192.168.1.5'), utun4: a('100.64.0.5') })).toBe('100.64.0.5'); expect(tailscaleAddress({ en0: a('100.64.0.5'), utun1: a('10.0.0.1') })).toBeUndefined()
  })
})

describe('servers', () => {
  test('a wrong text, address or key is not saved', async () => {
    for (const b of [{ text: 'lzc_x' }, { text: invite(full).slice(0, -5) }, { name: 'a', address: '203.0.113.5', port: 9119, key: full }, { name: 'a', address: 'example.com', port: 9119, key: full }, {}]) expect((await call('/api/servers', b)).status).toBe(400)
    expect((await call('/api/servers', { text: invite('lzs_' + 'x'.repeat(43)) })).status).toBe(401)
    expect((await call('/api/servers', { text: invite(full, 'nobody', BAD) })).status).toBe(502)
    expect(app.workers.states()).toHaveLength(0)
  })
  test('the key never goes along with a redirect, or to something that is no worker', async () => {
    let asked = 0
    const bad = Bun.serve({ port: BAD, hostname: '127.0.0.1', fetch: r => { asked++; return r.url.endsWith('/hello') ? Response.redirect(`http://127.0.0.1:${BAD}/other`) : new Response('{}') } })
    expect((await call('/api/servers', { text: invite(full, 'bad', BAD) })).status).toBe(502); expect(asked).toBe(1); void bad.stop(true)
  })
  test('events from before and now arrive once, and no answer has the key', async () => {
    attack('/.env')
    const r = await json(call('/api/servers', { text: invite(full) })); expect(r.right).toBe('write')
    await until(() => app.workers.states()[0]?.state === 'online')
    expect((await call('/api/servers', { text: invite(full, 'same-again') })).status).toBe(409)
    attack('/.git/config'); await until(() => app.workers.newest().length === 2)
    expect(app.workers.newest().map(e => e.fields.path)).toEqual(['/.env', '/.git/config'])
    const live = await call('/api/live'), first = new TextDecoder().decode((await live.body!.getReader().read()).value)
    expect(JSON.parse(first.split('\n')[0]!)).toMatchObject({ type: 'start', servers: [{ name: 'web-1', right: 'write' }] }); expect(first).not.toContain('lzs_')
  })
  test('a worker that restarts is found again, with what happened meanwhile', async () => {
    worker.close(); await until(() => app.workers.states()[0]!.state === 'offline')
    engine.take(nginx, [{ text: '198.51.100.9 - - [01/Jan/2027:10:00:00 +0000] "GET /wp-login.php HTTP/1.1" 403 9 "-" "-"' }], Date.now())
    worker = startWorker(); await until(() => app.workers.newest().length === 3); expect(app.workers.states()[0]!.state).toBe('online')
  }, 20000)
  test('a hostile answer to a search is cut and cleaned', () => {
    const h = cleanHistory({ total: -1, chart: Array(5000).fill('x'), from: 'x', list: [{ ip: 7, path: `a\u202e${'b'.repeat(9000)}`, rules: 'x', extra: 1 }, null], groups: Array(5000).fill({ key: {}, sites: Array(99).fill('s') }) })
    expect(h).toMatchObject({ total: 0, from: 0, complete: false }); expect(h.chart).toHaveLength(100); expect(h.list[0]!.path).toHaveLength(300); expect(h.list[0]!.path).not.toContain('\u202e'); expect('extra' in h.list[0]!).toBe(false); expect(h.groups).toHaveLength(1000); expect(h.groups[0]!.sites).toHaveLength(10)
  })
  test('hostile texts are cleaned', () => {
    const e = cleanEvent({ id: -1, at: 'x', ip: {}, text: 'a\u001b[31m\u202eb' + 'c'.repeat(900), rules: [1, 'r'], fields: { path: '\u0007' }, more: 1 })
    expect(e).toMatchObject({ id: 0, at: 0, ip: '', rules: ['', 'r'], fields: { path: ' ' } }); expect(e.text).toHaveLength(500); expect(e.text).not.toMatch(/\p{C}/u); expect('more' in e).toBe(false)
  })
})

describe('three levels', () => {
  const id = () => app.workers.states().at(-1)!.id
  const swap = async (key: string) => { await call(`/api/servers/${id()}`, undefined, { method: 'DELETE' }); await call('/api/servers', { text: invite(key) }); await until(() => app.workers.states()[0]?.state === 'online') }
  test('full: rules, limits, allowed addresses', async () => {
    const rule = (await json(call(`/api/servers/${id()}/rules`)))[0], limit = (await json(call(`/api/servers/${id()}/limits`)))[0]
    expect((await call(`/api/servers/${id()}/rule`, { id: rule.id, action: 'off' })).status).toBe(200); expect((await json(call(`/api/servers/${id()}/rules`)))[0].action).toBe('off')
    expect((await call(`/api/servers/${id()}/limit`, { id: limit.id, count: 7, within: 60 })).status).toBe(200); expect((await json(call(`/api/servers/${id()}/limits`)))[0]).toMatchObject({ count: 7, within: 60 })
    expect((await call(`/api/servers/${id()}/allow`, { ip: '203.0.113.0/24', name: 'office' })).status).toBe(200)
    const a = await json(call(`/api/servers/${id()}/allowed`)); expect(a[0]).toMatchObject({ ip: '203.0.113.0/24', by: 'mac' }); expect((await call(`/api/servers/${id()}/disallow`, { id: a[0].id })).status).toBe(200)
    expect((await json(call(`/api/servers/${id()}/changes`))).length).toBe(4) // before the modules
    expect((await json(call(`/api/servers/${id()}/modules`))).map((m: any) => [m.name, m.state])).toEqual([['nginx', 'on'], ['ssh', 'on']])
    expect((await call(`/api/servers/${id()}/module`, { id: 'nginx', on: false })).status).toBe(200); expect((await json(call(`/api/servers/${id()}/rules`))).every((r: any) => r.module === 'ssh')).toBe(true); expect((await call(`/api/servers/${id()}/module`, { id: 'nginx', on: true })).status).toBe(200)
    expect((await call(`/api/servers/${id()}/module`, { id: 'mysql', on: true })).status).toBe(404); expect((await call(`/api/servers/${id()}/module`, { id: 'nginx', on: 'yes' })).status).toBe(400)
    for (const bad of [{ id: '../keys', action: 'off' }, { id: rule.id, action: 'run' }]) expect((await call(`/api/servers/${id()}/rule`, bad)).status).toBe(400)
    expect((await call(`/api/servers/${id()}/openapi`)).status).toBe(404)
  })
  test('block: not rules, but blocks; each server answers for itself', async () => {
    await swap(phone); expect(app.workers.states()[0]).toMatchObject({ right: 'block' })
    const no = await call(`/api/servers/${id()}/allow`, { ip: '203.0.113.1', name: 'x' }); expect(no.status).toBe(403); expect((await no.json() as any).error).toContain('may only read, block and unblock')
    const r = await json(call('/api/block', { ip: '203.0.113.9', hours: 24, servers: [id()] })); expect(r).toEqual([{ server: id(), ok: false, text: 'This server only watches. Blocking is turned on in its config.toml' }])
    expect((await call('/api/block', { ip: '203.0.113.9', hours: 24, servers: [] })).status).toBe(400); expect((await call('/api/block', { ip: '203.0.113.9', hours: 24, servers: ['aaaaaaaaaaaa'] })).status).toBe(404)
  })
  test('suspects, lookups, previews and who is blocked', async () => {
    const id = app.workers.states()[0]!.id, now = Date.now(); store.addDecision({ ip: '192.0.2.150', at: now, until: now + 60000, rule: 'x', reason: 'x', state: 'blocked', why: '' }); store.allow('192.0.2.160/30', 'office', 'x', now)
    await Bun.sleep(1600); expect(await json(call('/api/standing', { ips: ['192.0.2.150', '192.0.2.161', '192.0.2.170'] }))).toEqual({ [id]: { '192.0.2.150': 'blocked', '192.0.2.161': 'allowed' } })
    expect(await json(call('/api/lookup', { ip: '192.0.2.150' }))).toMatchObject([{ server: id, found: { ip: '192.0.2.150', state: 'blocked' } }]); expect((await call('/api/lookup', { ip: '../v1/status' })).status).toBe(400)
    for (const p of ['/api/suspects', '/api/ranges']) expect(await json(call(p))).toEqual([{ server: id, text: '', list: [] }])
    expect(await json(call(`/api/servers/${id}/preview`, {}))).toMatchObject({ added: 0, gone: 0 }); expect((await call(`/api/servers/${id}/abuse`, { key: 'no key' })).status).toBe(400)
    expect((await call('/api/abuse', { key: 'no key', daily: 5, servers: [id] })).status).toBe(400); expect((await call('/api/abuse', { key: 'a1'.repeat(40), servers: [id] })).status).toBe(400)
    expect(await json(call('/api/abuse', { key: 'a1'.repeat(40), daily: 5, servers: [id] }))).toMatchObject([{ server: id, ok: false, text: expect.stringContaining('may only') }])
  })
  test('history: every server answers for itself, older ones say what they need, and values are checked', async () => {
    attack('/.env', '198.51.100.77'); const ask = (b: object) => json(call('/api/history', { since: Date.now() - 400 * 86400000, until: Date.now() + 1000, ...b })), [a] = await ask({ ip: '198.51.100.77' })
    expect(a).toMatchObject({ text: '', found: { total: 1, complete: true, list: [{ ip: '198.51.100.77', path: '/.env', named: false }] } }); expect((await ask({ group: 'ip', sort: 'count', find: '100.77' }))[0].found.groups).toMatchObject([{ key: '198.51.100.77', count: 1 }])
    for (const bad of [{ which: 'secrets' }, { group: 'text' }, { ip: 'x; ls' }, { server: 'web-1' }, { limit: 100000 }, { rule: '../x' }]) expect((await call('/api/history', bad)).status).toBe(400)
    const link = app.workers.get(app.workers.states()[0]!.id) as any, can = link.state.can; link.state.can = can.filter((c: string) => c !== 'history')
    expect(await ask({})).toMatchObject([{ found: null, text: 'This needs worker 0.8 or newer' }]); expect(await json(call('/api/block', { ip: '198.51.100.77', hours: 24, forever: true, servers: [link.state.id] }))).toMatchObject([{ ok: false, text: 'Forever needs worker 0.8 or newer' }]); link.state.can = can
  })
  test('read: only looks', async () => {
    await swap(read); expect((await json(call('/api/unblock', { ip: '203.0.113.9', servers: [id()] })))[0].text).toContain('may only read'); expect((await json(call('/api/decisions')))[0].text).toBe('')
  })
  test('a key that was removed on the server is shown', async () => { removeKey(keyFile, 'tv'); await until(() => app.workers.states()[0]!.state === 'refused') }, 15000)
})

describe('locking', () => {
  test('logging out ends only this session; locking ends all and forgets the keys', async () => {
    const other = (await json(call('/api/login', { password: PASSWORD }))).token; expect((await call('/api/logout', {}, { as: other })).status).toBe(200); expect((await call('/api/blocks', undefined, { as: other })).status).toBe(401)
    const live = (await call('/api/live')).body!.getReader(); await live.read()
    expect((await call('/api/lock', {})).status).toBe(200); for (;;) if ((await live.read()).done) break
    expect((await call('/api/blocks')).status).toBe(401); expect(app.workers.states()).toHaveLength(0); expect(await json(call('/api/state'))).toMatchObject({ new: false, locked: true })
  })
  test('after a restart the password brings the servers back', async () => {
    app.close(); app = start(); token = (await json(call('/api/login', { password: PASSWORD }))).token; expect(app.workers.states()).toHaveLength(1)
  })
  test('a forgotten password: everything goes, after a clear yes, and the old file is kept', async () => {
    const before = readFileSync(file, 'utf8')
    for (const b of [{}, { confirm: 'yes' }]) expect((await call('/api/reset', b, { as: '' })).status).toBe(400)
    expect((await call('/api/reset', { confirm: 'remove all servers' }, { as: '', headers: { origin: 'http://evil.example' } })).status).toBe(403); expect(app.workers.states()).toHaveLength(1)
    expect((await call('/api/reset', { confirm: 'remove all servers' }, { as: '' })).status).toBe(200)
    expect((await call('/api/blocks')).status).toBe(401); expect(app.workers.states()).toHaveLength(0); expect(await json(call('/api/state'))).toMatchObject({ new: true, locked: true })
    const old = readdirSync(join(temp, 'data')).filter(f => f.includes('.old-')); expect(old).toHaveLength(1); expect(readFileSync(join(temp, 'data', old[0]!), 'utf8')).toBe(before)
    expect((await call('/api/setup', { password: PASSWORD }, { as: '' })).status).toBe(200)
  })
  test('five wrong passwords close the door for a minute, also when sent together', async () => {
    const all = await Promise.all(Array.from({ length: 9 }, () => call('/api/login', { password: 'wrong wrong wrong' }))), codes = all.map(r => r.status)
    expect(codes.filter(c => c === 401).length).toBe(5); expect(codes.filter(c => c === 429).length).toBe(4)
    expect((await call('/api/login', { password: PASSWORD })).status).toBe(429)
    for (const w of (app as any).wrong.values()) w.since -= 61000
    await Bun.sleep(10500); expect((await call('/api/login', { password: PASSWORD })).status).toBe(200)
  }, 20000)
})
