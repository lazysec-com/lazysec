import { Database } from 'bun:sqlite'
import { afterAll, describe, expect, test } from 'bun:test'
import { existsSync, mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { ADDONS, listAddons } from '../src/addons.ts'
import { Engine } from '../src/engine.ts'
import { addKey, Keys } from '../src/keys.ts'
import { loadAll } from '../src/modules.ts'
import { cidr, MOST, readCarefully, readWish, refusables } from '../src/nginx-exchange.ts'
import { Api } from '../src/server.ts'
import { Store } from '../src/store.ts'
import { forgetWebsites, Websites } from '../src/websites.ts'
import { standIn, websiteState } from './addon.ts'

const all = loadAll(process.env.LAZYSEC_MODULES ?? join(import.meta.dir, '../../../../lazysec-modules')), nginx = all.find(m => m.name === 'nginx')!
const temp = mkdtempSync(join(tmpdir(), 'lazysec-sites-')), closing: (() => void)[] = []
afterAll(() => { for (const c of closing) c(); rmSync(temp, { recursive: true, force: true }) })
let n = 0
const make = () => {
  const folder = join(temp, String(++n)); mkdirSync(folder)
  const addon = standIn(folder, [websiteState('shop.example.com', { names: ['shop.example.com', 'www.shop.example.com'] }), websiteState('team.example.com'), websiteState('odd.example.com', { ready: false, problem: 'it is broken' })])
  const store = new Store(':memory:'), engine = new Engine(all, store), keys = join(folder, 'keys'), key = addKey(keys, 'laptop', 'write'), block = addKey(keys, 'phone', 'block'), port = 30000 + process.pid % 20000 + n
  const api = new Api(engine, store, new Keys(keys), port, 'test', false), w = api.websites = new Websites(engine, store, folder, { here: () => addon.here, state: addon.state })
  closing.push(() => { addon.close(); api.close(); store.close() })
  const call = async (path: string, body?: unknown, with_ = key, method = body === undefined ? 'GET' : 'PATCH', list = false) => { const r = await fetch(`http://127.0.0.1:${port}${path}`, { method, headers: { authorization: `Bearer ${with_}` }, ...(body === undefined ? {} : { body: JSON.stringify(body) }) }); const v = r.status === 204 ? {} : await r.json() as any; return list ? v : { status: r.status, ...v } }
  const see = (host: string, path = '/', ip = '198.51.100.7', status = 404) => engine.take(nginx, [{ text: `${ip} - - [01/Jan/2027:10:00:00 +0000] "GET ${path} HTTP/1.1" ${status} 9 "-" "-" host="${host}" port=443 time=0.1 upstream="-" upstream_status="-" id=x` }], Date.now())
  return { folder, addon, store, engine, w, call, block, see }
}

describe('the wishes', () => {
  test('say what is refused, which websites are private and who may open them, and nothing else', async () => {
    const { addon, store, engine, call } = make()
    store.allow('203.0.113.5', 'me', 'x', 0); store.allow('198.51.100.0/24', 'office', 'x', 0); store.allow('192.0.2.9', 'payments', 'x', 0)
    expect((await call('/v1/nginx/sites', { name: 'team.example.com', private: true })).error).toContain('Nobody could open it')
    for (const id of [1, 2]) expect((await call(`/v1/allowed/${id}`, { private: true })).status).toBe(200)
    expect((await call('/v1/nginx/sites', { name: 'team.example.com', private: true })).status).toBe(200)
    expect(addon.wish()).toMatchObject({ fresh: false, sites: { 'team.example.com': 'private' }, friends: ['203.0.113.5', '198.51.100.0/24'], rules: refusables(engine.modules).map(r => r.id) })
    expect((await call('/v1/nginx')).sites).toMatchObject([{ name: 'shop.example.com', private: false }, { name: 'team.example.com', private: true, ready: true }, { problem: 'it is broken' }])
    expect(store.changes().map(c => c.what).join()).toContain('website team.example.com is private')
  })
  test('the address of a host name follows, and is gone with the name', async () => {
    const { addon, store, w } = make(); store.allowName('home.example.com', 'home', 'x', 0); const id = store.names()[0]!.id; store.mayOpen('names', id, true)
    store.foundName(id, ['203.0.113.8'], 1, 1, ''); w.sync(1000); expect(addon.wish().friends).toEqual(['203.0.113.8'])
    store.foundName(id, ['203.0.113.9'], 2, 2, ''); w.sync(2000); expect(addon.wish().friends).toEqual(['203.0.113.9'])
    const before = addon.wish().number; w.sync(3000); expect(addon.wish().number).toBe(before)
  })
  test('one setting per rule: only what is set to block is refused, and a change is done when the answer comes', async () => {
    const { addon, store, w, call } = make(), set = (id: string, action: string) => call(`/v1/rules/${id}`, { action }), refused = async () => (await call('/v1/rules', undefined, undefined, 'GET', true)).filter((r: any) => r.refused).map((r: any) => r.id)
    w.sync(Date.now()); const all = addon.wish().rules; expect(all).toContain('web-env'); expect(await refused()).toEqual(all)
    for (const action of ['watch', 'off']) { expect((await set('web-env', action)).status).toBe(200); expect(addon.wish().rules).not.toContain('web-env'); expect(Object.keys(JSON.parse(await Bun.file(addon.state).text()).rules)).toHaveLength(all.length - 1); expect(await refused()).not.toContain('web-env') }
    await set('web-env', 'block'); expect(addon.wish().rules).toEqual(all); const { number } = addon.wish()
    // Not clear from the address alone: these are only counted. Nginx has nothing to do.
    await set('web-backups', 'block'); await set('ssh-failed-login', 'watch'); expect(addon.wish()).toMatchObject({ number, rules: all })
    expect((await call('/v1/exceptions', { rule: 'web-env', site: 'shop.example.com' }, undefined, 'POST')).status).toBe(200); expect(addon.wish().except).toEqual([{ rule: 'web-env', site: 'shop.example.com' }])
    addon.broken = 'made up'; expect(await set('web-env', 'off')).toMatchObject({ status: 409, error: 'Saved, but not done yet: made up' }); expect((await set('ssh-failed-login', 'block')).status).toBe(200)
    addon.here = false; expect(await refused()).toEqual([]); expect(store.changes()[0]!.what).toContain('ssh-failed-login')
  })
  test('only an address that attacks alone show is clear enough', () => {
    const ids = refusables(all).map(r => r.id); expect(ids).toContain('web-env'); expect(ids).not.toContain('web-missing')
    for (const r of refusables(all)) { const m = r.where[0]!.match as RegExp; for (const fine of ['/', '/index.php', '/cart?id=3', '/environment', '/.well-known/acme-challenge/abc', '/blog/git-tips', '/wp-admin/']) expect(m.test(fine), `${r.id} ${fine}`).toBe(false) }
  })
})

describe('what the add-on believes', () => {
  const good = { format: 1, number: 1, rules: ['web-env'], except: [], sites: { 'a.example.com': 'private' }, fresh: false, friends: ['203.0.113.5', '2001:db8:0::/48'] }
  test('only exactly what it expects', () => {
    expect(readWish(JSON.stringify(good)).friends).toEqual(['203.0.113.5', '2001:db8::/48'])
    for (const bad of [null, [], { ...good, format: 2 }, { ...good, number: -1 }, { ...good, fresh: 'yes' }, { ...good, rules: ['x; }'] }, { ...good, rules: [1] }, { ...good, except: [{ rule: 'web-env' }] }, { ...good, except: [{ rule: 'web-env', site: 'a b' }] }, { ...good, sites: { 'a\nb': 'private' } }, { ...good, sites: { a: 'open' } }, { ...good, sites: [] },
      { ...good, friends: ['0.0.0.0/0'] }, { ...good, friends: ['::/0'] }, { ...good, friends: ['1.2.3.4; }'] }, { ...good, friends: ['home.example.com'] }, { ...good, friends: Array(MOST.friends + 1).fill('203.0.113.5') }]) expect(() => readWish(JSON.stringify(bad)), JSON.stringify(bad)?.slice(0, 80)).toThrow('are not valid')
    expect(() => readWish('secret text')).toThrow(/^The wishes of the worker are not valid \(not JSON\)$/)
    expect(cidr('203.0.113.77/24')).toBe('203.0.113.0/24'); expect(cidr('nobody')).toBeUndefined()
  })
  test('only a normal file of a normal size', () => {
    const f = join(temp, 'wish'), link = join(temp, 'link'); writeFileSync(f, 'x'.repeat(100)); symlinkSync(f, link)
    expect(readCarefully(f)).toHaveLength(100); expect(() => readCarefully(f, 99)).toThrow(); expect(() => readCarefully(link)).toThrow(); expect(() => readCarefully(temp)).toThrow()
    Bun.spawnSync(['mkfifo', join(temp, 'pipe')]); expect(() => readCarefully(join(temp, 'pipe'))).toThrow()
  })
})

describe('the answers', () => {
  test('an add-on that was removed and added again at once is told everything again', () => {
    const { addon, store, w } = make(); w.sync(1000); const before = addon.wish().number
    forgetWebsites(store, addon.folder); w.sync(2000); expect(addon.wish().number).toBeGreaterThan(before)
  })
  test('without the add-on they say how to add it, and nothing is written', async () => {
    const { addon, call, folder } = make(); addon.here = false
    expect((await call('/v1/nginx')).state).toBe('off'); for (const [p, b] of [['/v1/nginx', { fresh: true }], ['/v1/nginx/sites', { name: 'team.example.com', private: true }]] as const) expect(await call(p, b)).toMatchObject({ status: 409, error: expect.stringContaining('addon add nginx') })
    expect((await call('/v1/nginx/refusals')).status).toBe(409); expect(existsSync(join(folder, 'nginx-wishes.json'))).toBe(false)
  })
  test('only full access changes something', async () => {
    const { call, block } = make(); expect((await call('/v1/nginx', undefined, block)).status).toBe(200)
    for (const [p, b] of [['/v1/nginx', { fresh: true }], ['/v1/nginx/sites', { name: 'team.example.com', private: false }], ['/v1/allowed/1', { private: true }], ['/v1/names/1', { private: true }]] as const) expect((await call(p, b, block)).status, p).toBe(403)
  })
  test('say why something was not done', async () => {
    const { addon, store, call, see } = make(); store.allow('203.0.113.5', 'me', 'x', 0); store.mayOpen('allowed', 1, true)
    expect((await call('/v1/nginx/sites', { name: 'odd.example.com', private: true })).error).toContain('it is broken'); expect((await call('/v1/nginx/sites', { name: 'x.example.com', private: true })).status).toBe(404); expect((await call('/v1/allowed/9', { private: true })).status).toBe(404)
    for (let i = 0; i < 12; i++) see('www.shop.example.com', '/', '104.16.1.1'); expect((await call('/v1/nginx/sites', { name: 'shop.example.com', private: true })).error).toContain('proxy'); expect((await call('/v1/nginx/sites', { name: 'shop.example.com', private: true, force: true })).status).toBe(200)
    addon.broken = 'Nginx did not accept the change'; expect(await call('/v1/nginx/sites', { name: 'team.example.com', private: true })).toMatchObject({ status: 409, error: 'Saved, but not done yet: Nginx did not accept the change' }); expect((await call('/v1/nginx')).sites[1]).toMatchObject({ private: true, ready: false })
    addon.write({ closed: 'A panel writes them' }); expect((await call('/v1/nginx/sites', { name: 'team.example.com', private: true })).error).toContain('A panel writes them'); expect((await call('/v1/nginx', { fresh: true })).error).toContain('A panel writes them')
    addon.write({ state: 'ok', at: Date.now() - 3600000 }); expect(await call('/v1/nginx')).toMatchObject({ state: 'problem', text: expect.stringContaining('has not looked') })
  })
  test('what would have been refused, and if it got a normal answer', async () => {
    const { see, call, store } = make(); see('shop.example.com', '/.env'); see('shop.example.com', '/.env', '198.51.100.8', 200); see('team.example.com', '/.git/config'); see('team.example.com', '/nothing'); see('team.example.com', '/', undefined, 200)
    expect(await call('/v1/nginx/refusals')).toMatchObject({ total: 3, passed: 1, list: [{ rule: 'web-env', site: 'shop.example.com', path: '/.env', count: 2, passed: 1 }, { site: 'team.example.com', path: '/.git/config', count: 1, passed: 0 }] })
    store.except('web-env', 'shop.example.com', 'x', 0); await call('/v1/rules/web-git', { action: 'watch' }); expect(await call('/v1/nginx/refusals')).toMatchObject({ total: 0 })
  })
  test('a line that was put back is in the list of changes, once', () => {
    const { addon, store, w } = make(); w.sync(1); addon.write({ repairs: [{ at: 50, site: 'team.example.com' }] }); w.sync(2); w.sync(3); expect(store.changes().filter(c => c.what.includes('put its line back'))).toHaveLength(1)
  })
  test('once the add-on is gone, the next one begins with nothing', () => {
    const { store, w, folder, addon } = make(); w.startPrivate(true); w.setSite('team.example.com', true); w.sync(1); forgetWebsites(store, folder); expect(existsSync(join(folder, 'nginx-wishes.json'))).toBe(false); w.sync(70000); expect(addon.wish()).toMatchObject({ fresh: false, sites: {} })
  })
})

test('which add-ons there are, and if they fit here', () => {
  const lib = join(temp, 'lib'), at = join(lib, 'addons/nginx'); expect(listAddons(lib, () => true)).toMatchObject([{ name: 'nginx', state: 'off', version: '' }]); expect(listAddons(lib, () => false)[0]!.state).toBe('missing')
  mkdirSync(at, { recursive: true }); symlinkSync('1.2.3', join(at, 'current')); expect(listAddons(lib, () => false)).toMatchObject([{ state: 'on', version: '1.2.3', text: '' }])
  for (const a of ADDONS) { expect(a.name).toMatch(/^[a-z]+$/); expect(a.units.every(u => u.startsWith(`lazysec-${a.name}.`))).toBe(true); for (const u of a.units) expect(existsSync(join(import.meta.dir, '../../../addons', a.name, u)), u).toBe(true) }
})
test('a list from an older worker gets the new column, and an older worker can still use it', () => {
  const f = join(temp, 'old.db'), old = new Database(f); old.exec("CREATE TABLE allowed (id INTEGER PRIMARY KEY AUTOINCREMENT, ip TEXT NOT NULL UNIQUE, name TEXT NOT NULL, at INTEGER NOT NULL, by TEXT NOT NULL); INSERT INTO allowed (ip, name, at, by) VALUES ('203.0.113.5', 'me', 1, 'x')"); old.close()
  for (let i = 0; i < 2; i++) { const s = new Store(f); expect(s.allowed()).toMatchObject([{ ip: '203.0.113.5', private: i === 1 }]); s.mayOpen('allowed', 1, true); s.close() }
  const again = new Database(f); again.exec("INSERT INTO allowed (ip, name, at, by) VALUES ('203.0.113.6', 'you', 1, 'x')"); again.close(); const s = new Store(f); expect(s.allowed().map(a => a.private)).toEqual([true, false]); s.close()
})
