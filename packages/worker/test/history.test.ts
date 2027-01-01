import { afterAll, describe, expect, test } from 'bun:test'
import { appendFileSync, mkdirSync, mkdtempSync, rmSync, symlinkSync, utimesSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { gzipSync } from 'node:zlib'
import { FOREVER } from '@lazysec/api'
import { Blocker } from '../src/blocker.ts'
import { Engine } from '../src/engine.ts'
import { Firewall } from '../src/firewall.ts'
import { hideCodes, search, webLogs, type Search } from '../src/history.ts'
import { describe as words, lookup } from '../src/lookup.ts'
import { loadAll } from '../src/modules.ts'
import { Store } from '../src/store.ts'

const all = loadAll(process.env.LAZYSEC_MODULES ?? join(import.meta.dir, '../../../../lazysec-modules')), nginx = all.find(m => m.name === 'nginx')!, temp = mkdtempSync(join(tmpdir(), 'lazysec-history-'))
afterAll(() => rmSync(temp, { recursive: true, force: true }))
const HOUR = 3600000, DAY = 24 * HOUR, NOW = Math.floor(Date.now() / 1000) * 1000
const stamp = (at: number) => { const [, d, m, y, t] = new Date(at).toUTCString().split(/[ ,]+/); return `${d}/${m}/${y}:${t} +0000` }
const line = (at: number, ip: string, path: string, status = 200, host = '', took = '0.120', method = 'GET') => `${ip} - - [${stamp(at)}] "${method} ${path} HTTP/1.1" ${status} 90 "-" "-"${host ? ` host="${host}" port=443 time=${took} upstream="-" upstream_status="-" id=x` : ''}`
let folders = 0
const logs = () => { const folder = join(temp, String(++folders)); mkdirSync(folder); const module = { ...nginx, sources: [{ type: 'file' as const, paths: [join(folder, '*access*.log')] }] }; return { folder, module, file: (name: string, lines: string[], at = NOW) => { const f = join(folder, name); writeFileSync(f, name.endsWith('.gz') ? gzipSync(lines.join('\n') + '\n') : lines.join('\n') + '\n'); utimesSync(f, at / 1000, at / 1000) } } }
const usual: Search = { which: 'all', since: NOW - DAY, until: NOW, bars: 24, group: '', sort: 'at', down: true, limit: 200 }
const make = (module = nginx) => { const store = new Store(':memory:'), engine = new Engine([module, ...all.filter(m => m !== nginx)], store, () => [], 'block'); return { store, engine, find: (q: Partial<Search>, budget?: number) => search(engine, { ...usual, ...q }, undefined, undefined, budget) } }

describe('requests from the log files', () => {
  test('what passed, what is missing, what failed: also from files that were put away', async () => {
    const l = logs(), { find } = make(l.module)
    l.file('access.log', [line(NOW - 2 * HOUR, '192.0.2.1', '/shop', 200, 'www.example.com', '1.500'), line(NOW - HOUR, '192.0.2.2', '/.env', 200, 'www.example.com'), line(NOW - HOUR, '192.0.2.1', '/app.js?v=2', 200, 'www.example.com'), line(NOW - HOUR / 2, '192.0.2.1', '/old-page', 404, 'www.example.com'), line(NOW - HOUR / 3, '192.0.2.3', '/wp-login.php', 404, 'www.example.com'), line(NOW - 60000, '192.0.2.1', '/buy', 502, 'www.example.com')])
    l.file('access.log.1', [line(NOW - 6 * HOUR, '192.0.2.1', '/news', 301), line(NOW - 5 * HOUR, '192.0.2.4', '/old-page', 404)], NOW - 5 * HOUR)
    l.file('access.log.2.gz', [line(NOW - 30 * HOUR, '192.0.2.9', '/too-old'), line(NOW - 20 * HOUR, '192.0.2.5', '/packed')], NOW - 20 * HOUR)
    l.file('access.log.3.gz', [line(NOW - 50 * HOUR, '192.0.2.9', '/too-old')], NOW - 50 * HOUR); l.file('access.log.bak', [line(NOW - HOUR, '192.0.2.9', '/not-a-log')])
    symlinkSync('/etc/hosts', join(l.folder, 'access.log.4'))
    expect(webLogs([l.module], usual.since).map(x => x.file.split('/').pop())).toEqual(['access.log', 'access.log.1', 'access.log.2.gz'])
    const passed = await find({ which: 'passed' }); expect(passed.list.map(r => r.path)).toEqual(['/shop', '/news', '/packed']); expect(passed).toMatchObject({ complete: true, unread: 0, total: 3 }); expect(passed.chart.reduce((a, b) => a + b)).toBe(3)
    expect(passed.list[0]).toMatchObject({ ip: '192.0.2.1', site: 'www.example.com', status: '200', took: 1500, method: 'GET', text: 'GET www.example.com/shop (200)' }); expect(passed.list[1]!.site).toBe('access.log')
    const missing = await find({ which: 'missing', group: 'path', sort: 'count' }); expect(missing.groups).toMatchObject([{ key: '/old-page', count: 2, visitors: 2, statuses: ['404'] }]); expect(missing.total).toBe(2) // /wp-login.php is a known attack
    expect((await find({ which: 'errors' })).list.map(r => r.path)).toEqual(['/buy'])
    const every = await find({}); expect(every.total).toBe(9); expect(every.list.find(r => r.path === '/.env')!.rules.length).toBeGreaterThan(0); expect(every.list.map(r => r.at)).toEqual([...every.list.map(r => r.at)].sort((a, b) => b - a))
  })
  test('every filter, and every order', async () => {
    const l = logs(), { find } = make(l.module)
    l.file('access.log', [line(NOW - 3000, '192.0.2.10', '/b', 200, 'shop.example.com', '0.300'), line(NOW - 2000, '192.0.2.9', '/a', 304, 'blog.example.com', '0.100'), line(NOW - 1000, '2001:db8::5', '/c', 200, 'shop.example.com', '2.000')])
    const paths = async (q: Partial<Search>) => (await find(q)).list.map(r => r.path).join('')
    expect(await paths({ ip: '192.0.2.9' })).toBe('/a'); expect(await paths({ ip: '2001:db8::/64' })).toBe('/c'); expect(await paths({ site: 'shop.example.com' })).toBe('/c/b'); expect(await paths({ status: '304' })).toBe('/a'); expect(await paths({ path: '/b' })).toBe('/b')
    expect(await paths({ find: 'SHOP /c' })).toBe('/c'); expect(await paths({ find: 'nothing' })).toBe(''); expect(await paths({ sort: 'took' })).toBe('/c/b/a'); expect(await paths({ sort: 'ip', down: false })).toBe('/a/b/c'); expect(await paths({ sort: 'path', down: false })).toBe('/a/b/c'); expect(await paths({ sort: 'at', down: false, limit: 2 })).toBe('/b/a')
    const sites = async (q: Partial<Search>) => (await find({ group: 'site', ...q })).groups.map(g => `${g.key.split('.')[0]}${g.count}`).join(); expect(await sites({ sort: 'count' })).toBe('shop2,blog1'); expect(await sites({ sort: 'key', down: false })).toBe('blog1,shop2'); expect(await sites({ sort: 'count', limit: 1 })).toBe('shop2')
  })
  test('secrets stay in the log: nothing behind a question mark, no codes', async () => {
    const l = logs(), { find } = make(l.module), code = 'aB3dE6gH9jK2mN5pQ8sT1vW4'
    l.file('access.log', [line(NOW - 1000, '192.0.2.1', `/reset/${code}?token=hunter2&mail=me@example.com`, 200, 'www.example.com'), line(NOW - 900, '192.0.2.1', `/x/me@example.com/0b7e1c9a-1111-4222-8333-444455556666`, 404, 'www.example.com')])
    for (const q of [{}, { group: 'path' as const, sort: 'count' as const }, { find: 'hunter2' }, { find: code }]) expect(JSON.stringify(await find(q))).not.toMatch(new RegExp(`hunter2|${code}|me@|0b7e1c9a`))
    for (const [a, b] of [['/blog/how-to-install-something-in-2024', ''], ['/wp-content/themes/twentytwentyfour/style.css', ''], ['/orders/12345', ''], [`/s/${code}/edit`, '/s/*/edit'], ['/v/abcdefabcdefabcdefabcdefabcdefabcdef', '/v/*']] as const) expect(hideCodes(a)).toBe(b || a)
  })
  test('a log with an endless line, damaged files and files without an end', async () => {
    const l = logs(), { find } = make(l.module)
    l.file('access.log', [line(NOW - 5000, '192.0.2.1', '/first'), 'x'.repeat(700_000) + line(NOW - 4000, '192.0.2.9', '/inside'), ...Array.from({ length: 9000 }, (_, i) => line(NOW - 3000, '192.0.2.1', `/p${i}`))]); appendFileSync(join(l.folder, 'access.log'), line(NOW - 1000, '192.0.2.1', '/last'))
    writeFileSync(join(l.folder, 'access.log.2.gz'), 'not packed')
    const all = await find({ limit: 1000, sort: 'at' }); expect(all.total).toBe(9002); expect(all.list[0]!.path).toBe('/last'); expect(all.unread).toBe(1); expect((await find({ path: '/first' })).total).toBe(1)
  })
  test('a search that takes too long says how far it got', async () => {
    const l = logs(), { find } = make(l.module); l.file('access.log', [line(NOW - 1000, '192.0.2.1', '/a')]); l.file('access.log.1', [line(NOW - 9 * HOUR, '192.0.2.1', '/b')], NOW - 8 * HOUR)
    expect(await find({}, -1)).toMatchObject({ complete: false, total: 0 }); const gone = new AbortController(); gone.abort(); const { engine } = make(l.module); expect((await search(engine, usual, undefined, gone.signal)).complete).toBe(false)
  })
  test('many different pages do not fill the memory', async () => {
    const l = logs(), { find } = make(l.module); l.file('access.log', [...Array.from({ length: 30000 }, (_, i) => line(NOW - 2000, '192.0.2.1', `/r${i}`)), ...Array.from({ length: 50 }, () => line(NOW - 3000, '192.0.2.1', '/often'))])
    const r = await find({ group: 'path', sort: 'count' }); expect(r.groups[0]).toMatchObject({ key: '/often', count: 50 }); expect(r).toMatchObject({ more: true, total: 30050 }); expect(r.different).toBeLessThanOrEqual(20000)
  })
})

describe('recorded events', () => {
  const see = (e: Engine, at: number, ip: string, path: string, host = '', now = at) => e.take(nginx, [{ text: line(at, ip, path, 404, host) }], now)
  test('by time, rule and website, and through many of them', async () => {
    const { engine, find, store } = make()
    see(engine, NOW - 3 * DAY, '192.0.2.1', '/.env'); for (let i = 0; i < 4500; i++) store.addEvent({ at: NOW - 10 * HOUR + i, module: 'nginx', event: 'request', ip: `192.0.2.${i % 200}`, rules: ['missing-page'], text: `GET /p${i} (404)`, fields: { path: `/p${i}`, host: '', status: '404', method: 'GET' } })
    see(engine, NOW - HOUR, '192.0.2.250', '/.git/config', 'www.example.com')
    const day = await find({ which: 'attacks', group: 'ip', sort: 'count' }); expect(day.total).toBe(4501); expect(day.different).toBe(201); expect(day.complete).toBe(true)
    expect((await find({ which: 'attacks', since: NOW - 7 * DAY })).total).toBe(4502); expect((await find({ which: 'attacks', ip: '192.0.2.250' })).list[0]).toMatchObject({ site: 'www.example.com', path: '/.git/config', status: '404' })
    const rules = await find({ which: 'attacks', group: 'rule', sort: 'count' }); expect(rules.groups[0]!.key).toBe('missing-page'); expect((await find({ which: 'attacks', site: 'www.example.com' })).total).toBe(1)
  })
  test('a rule that is turned off for one website counts everywhere else, also after a restart', () => {
    const { engine, store } = make(), rule = see(engine, NOW, '192.0.2.1', '/wp-login.php', 'shop.example.com')[0]!.rules
    expect(rule.length).toBeGreaterThan(0); for (const r of rule) store.except(r, 'shop.example.com', 'test', NOW); engine.reload()
    const at = (host: string, path = '/wp-login.php') => see(engine, NOW, '192.0.2.2', path, host)[0]!.rules
    expect(at('shop.example.com')).toEqual([]); expect(at('blog.example.com')).toEqual(rule); expect(at('')).toEqual(rule); expect(at('shop.example.com', '/.env').length).toBeGreaterThan(0)
    for (let i = 0; i < 30; i++) store.addEvent({ at: NOW, module: 'nginx', event: 'request', ip: '192.0.2.7', rules: rule, text: '', fields: { host: 'shop.example.com', path: `/${i}` } })
    const again = new Engine(all, store, () => [], 'block'); again.remember(NOW); expect([...again.counters.keys()].some(k => k.includes('192.0.2.7'))).toBe(false)
    store.endException(store.exceptions()[0]!.id); engine.reload(); expect(at('shop.example.com')).toContain(rule[0]!)
  })
})

describe('one address', () => {
  class Fake extends Firewall { got: number[] = []; override add = async (b: { seconds: number }) => { this.got.push(b.seconds); return true }; override remove = async () => true }
  test('blocked forever: still there after years, until somebody unblocks it', async () => {
    const { engine, store } = make(), fake = new Fake(1, '/none'), blocker = new Blocker(engine, store, fake, async () => undefined)
    await blocker.block('192.0.2.1', 24, '', 'test'); await blocker.block('192.0.2.1', 24, '', 'test', true); expect(store.blocks(Date.now())).toHaveLength(1); expect(fake.got[1]).toBeGreaterThan(10 * 365 * 86400)
    const later = Date.now() + 900 * DAY; store.prune(later, 30); expect(store.blocks(later)).toHaveLength(1); expect(lookup(engine, undefined, '192.0.2.1', later)).toMatchObject({ state: 'blocked', until: FOREVER }); expect(words(lookup(engine, undefined, '192.0.2.1', later), later).join('\n')).toContain('Blocked until somebody unblocks it')
    expect(await blocker.unblock([{ v: 4, from: 3221225985n, to: 3221225985n }], 'x')).toEqual(['192.0.2.1']); blocker.close()
  })
})
