import { afterAll, describe, expect, test } from 'bun:test'
import { join } from 'node:path'
import { Blocker } from '../src/blocker.ts'
import { Engine } from '../src/engine.ts'
import { Firewall, table, type Block } from '../src/firewall.ts'
import { network, range } from '../src/ip.ts'
import { loadAll } from '../src/modules.ts'
import { Names } from '../src/names.ts'
import { preview } from '../src/preview.ts'
import { Store } from '../src/store.ts'
import { mask } from '../src/suspects.ts'

const all = loadAll(process.env.LAZYSEC_MODULES ?? join(import.meta.dir, '../../../../lazysec-modules')), web = all.find(m => m.name === 'nginx')!, NOW = Date.UTC(2027, 0, 9, 12), MIN = 60000, HOUR = 60 * MIN, DAY = 24 * HOUR
const line = (ip: string, path: string, { status = 404, at = NOW, method = 'GET', size = 9, host = '' } = {}) => {
  const d = new Date(at).toISOString()
  return { text: `${ip} - - [${d.slice(8, 10)}/Jan/2027:${d.slice(11, 19)} +0000] "${method} ${path} HTTP/1.1" ${status} ${size} "-" "-"${host ? ` host="${host}"` : ''}` }
}
class Fake extends Firewall { override add = async (_: Block) => true; override remove = async () => true; override sync = async () => true; override clear = async () => true }
const open: Blocker[] = []
afterAll(() => { for (const b of open) b.close() })
const make = (mode: 'block' | 'watch' = 'block') => {
  const store = new Store(':memory:'), e = new Engine(all, store, () => [], mode), b = new Blocker(e, store, new Fake(1, '/none'), async () => undefined); open.push(b)
  const see = (ip: string, path: string, o: Parameters<typeof line>[2] = {}) => e.take(web, [line(ip, path, o)], o.at ?? NOW, 'nginx /var/log/nginx/shop.access.log', 'x')
  return { store, e, b, see, decided: () => store.decisions().map(d => `${d.ip} ${d.state}`).reverse() }
}

describe('more limits', () => {
  test('patient attackers: 40 in 24 hours, also across a restart', () => {
    const { store, e, see, decided } = make()
    for (let i = 0; i < 39; i++) see('198.51.100.1', '/.env', { at: NOW + i * 30 * MIN })
    expect(decided()).toEqual([])
    const last = NOW + 39 * 30 * MIN, again = new Engine(all, store, () => [], 'block'); again.remember(last - MIN)
    for (const x of [e, again]) expect([...x.counters].find(([k]) => k === 'web-attacks-slow block 198.51.100.1')![1].times).toHaveLength(39)
    again.take(web, [line('198.51.100.1', '/.env', { at: last })], last)
    expect(store.decisions()[0]!.reason).toContain('40 attacks on websites, also slow ones within 24 hours')
  })
  test('after a block or an unblock, only new attacks count, also after a restart', async () => {
    const { store, b, see } = make(), now = Date.now(), at = { at: now }
    for (let i = 0; i < 5; i++) see('198.51.100.1', '/.env', at)
    expect(store.blocks(now)).toHaveLength(1); await b.unblock([network('198.51.100.1')!], 'test')
    const e = new Engine(all, store, () => [], 'block'); e.remember(Date.now() + 1000); expect(e.counters.size).toBe(0)
  })
  test('program code 3 times, missing pages by IP 10, long addresses 30', () => {
    const { see, decided, store } = make()
    for (let i = 0; i < 2; i++) see('192.0.2.1', '/?x=$%7Bjndi:ldap', { status: 200 })
    for (let i = 0; i < 9; i++) see('192.0.3.1', '/gone', { host: '203.0.113.7' })
    for (let i = 0; i < 29; i++) see('192.0.4.1', `/f/${'a'.repeat(24)}${i}`)
    expect(decided()).toEqual([])
    see('192.0.2.1', '/?x=$%7Bjndi:ldap', { status: 200 }); see('192.0.3.1', '/gone', { host: '203.0.113.7' }); see('192.0.4.1', `/f/${'a'.repeat(30)}`)
    expect(store.decisions().map(d => d.rule).sort()).toEqual(['web-code', 'web-missing-by-ip', 'web-missing-long'])
  })
  test('a browser or an app that keeps asking is not a scanner', () => {
    const { see, decided } = make()
    see('192.0.4.1', '/app.css', { status: 200 })
    for (let i = 0; i < 60; i++) { see('192.0.4.1', `/f/${'a'.repeat(24)}${i}`); see('192.0.5.1', `/api/f/${'a'.repeat(24)}${i}`); see('192.0.6.1', `/orders/${i}`) }
    expect(decided()).toEqual([])
    expect(mask('/orders/12/a@example.com/0123456789abcdef/list')).toBe('/orders/:n/*/*/list')
  })
  test('each limit has its own length of a block', () => {
    const { store, e, see } = make()
    store.set('limit', 'web-attacks', { count: 2, within: 60, hours: 72 }); e.reload()
    for (let i = 0; i < 2; i++) see('192.0.2.1', '/.env')
    expect(store.decisions()[0]!.until - NOW).toBe(3 * DAY)
    for (let i = 0; i < 2; i++) see('192.0.2.1', '/.env', { at: NOW + 4 * DAY }); expect(store.decisions()[0]!.until - NOW).toBe(8 * DAY)
  })
})

describe('neighbours', () => {
  test('a range is what belongs together', () => { expect([range('198.51.100.9'), range('2001:db8:1:2::3'), range('2001:db8:1:2::/64')]).toEqual(['198.51.100.0/24', '2001:db8:1::/48', '2001:db8:1::/48']) })
  test('attackers of one network are blocked together, and others there only if they attack', () => {
    const { store, see, decided } = make()
    see('198.51.100.1', '/.env'); see('198.51.100.2', '/.git/config'); see('198.51.100.1', '/.aws/x'); see('198.51.100.3', '/.env')
    for (let i = 0; i < 9; i++) see('198.51.100.77', `/missing-${i}x`)
    expect(decided()).toEqual([]); see('198.51.100.2', '/.env.local')
    expect(decided().sort()).toEqual(['198.51.100.1 blocked', '198.51.100.2 blocked', '198.51.100.3 blocked']); expect(store.ranges(NOW)[0]).toMatchObject({ net: '198.51.100.0/24', until: NOW + DAY })
    see('198.51.100.77', '/another'); see('198.51.101.5', '/.env'); expect(store.blocks(NOW)).toHaveLength(3)
    see('198.51.100.88', '/.env', { at: NOW + HOUR }); expect(decided()).toContain('198.51.100.88 blocked'); expect(store.decisions()[0]!.reason).toContain('3 addresses of 198.51.100.0/24 together')
    see('198.51.100.89', '/.env', { at: NOW + 25 * HOUR }); expect(store.decisionsOf('198.51.100.89', 0)).toHaveLength(0)
  })
  test('one busy visitor is not a network, and IPv6 neighbours share a /48', () => {
    const { store, see, decided } = make()
    for (let i = 0; i < 4; i++) see('198.51.100.1', '/.env'); expect(store.ranges(NOW)).toEqual([])
    for (let i = 1; i < 6; i++) see(`2001:db8:5:${i}::1`, '/.env'); expect(decided()).toHaveLength(5); expect(store.ranges(NOW)[0]!.net).toBe('2001:db8:5::/48')
  })
  test('unblocking one of them ends the watch; an allowed neighbour stays free and does not count', async () => {
    const { store, e, b, see } = make(), at = { at: Date.now() }
    store.allow('198.51.100.5', 'office', 'test', 0); e.reload()
    for (let i = 0; i < 4; i++) see('198.51.100.5', '/.env', at); see('198.51.100.1', '/.env', at); expect(store.ranges(at.at)).toEqual([])
    for (const n of [1, 2, 3, 4]) see(`198.51.100.${n}`, '/.env', at); expect(store.ranges(at.at)).toHaveLength(1); expect(store.decisionsOf('198.51.100.5', 0)).toEqual([])
    await b.unblock([network('198.51.100.1')!], 'test'); expect(store.ranges(Date.now() + 1)).toEqual([]); see('198.51.100.1', '/.env', { at: Date.now() }); expect(store.blocks(Date.now()).some(d => d.ip === '198.51.100.1')).toBe(false)
  })
})

describe('allowed host names', () => {
  test('the address is followed, and a short problem with DNS locks nobody out', async () => {
    const { store, e, b, see } = make(), now = Date.now(); let answer = ['198.51.100.7', '2001:db8:1:2::3']
    const names = new Names(store, async (_, nets) => { e.reload(); await b.unblock(nets, 'x') }, async () => answer)
    for (let i = 0; i < 5; i++) see('198.51.100.7', '/.env', { at: now }); expect(store.blocks(now)).toHaveLength(1)
    store.allowName('home.example.com', 'home', 'test', now); await names.look(now)
    expect(store.blocks(Date.now())).toHaveLength(0); expect(e.protected('198.51.100.7', now)).toMatchObject({ always: true }); expect(e.protected('2001:db8:1:2::99', now)).toBeDefined()
    answer = ['198.51.100.8']; await names.look(now + MIN); expect(store.names()[0]!.ips).toContain('198.51.100.7') // not yet
    await names.look(now + 6 * MIN); expect(e.protected('198.51.100.8', now)).toBeDefined(); expect(e.protected('198.51.100.7', now)).toBeUndefined()
    answer = []; await names.look(now + 12 * MIN); expect(store.names()[0]).toMatchObject({ ips: ['198.51.100.8'], problem: 'DNS gives no address for it' })
    await names.look(now + 9 * DAY); expect(store.names()[0]!.ips).toEqual([])
  })
  test('a name that leads to Cloudflare or an internal address protects nobody', async () => {
    const { store, e } = make(); store.allowName('www.example.com', 'x', 'test', 0)
    await new Names(store, async () => e.reload(), async () => ['104.16.1.1', '10.0.0.5', 'nonsense']).look(NOW); expect(store.names()[0]).toMatchObject({ ips: [] }); expect(store.names()[0]!.problem).toContain('Cloudflare')
  })
})

describe('preview', () => {
  test('what these limits would have done, and what others would change', async () => {
    const { store, e, see } = make('watch'), none = async () => undefined
    see('192.0.2.9', '/', { status: 200, at: NOW - 2 * HOUR })
    for (let i = 0; i < 3; i++) see('192.0.2.9', '/.env', { at: NOW - HOUR })
    for (let i = 0; i < 9; i++) see('203.0.113.9', '/.env', { at: NOW - HOUR + i * 1000 })
    for (let i = 0; i < 9; i++) see('203.0.114.9', '/.env', { at: NOW - 8 * DAY })
    const before = JSON.stringify([store.decisions(), store.settings('limit').size]), now = await preview(e, store, () => [], undefined, NOW, none)
    expect(now).toMatchObject({ total: 1, added: 0, gone: 0, stopped: 4, list: [{ ip: '203.0.113.9', stopped: 4, times: 1, change: 'same' }] })
    const other = await preview(e, store, () => [], new Map([['web-attacks', { count: 3, within: 600 }]]), NOW, none)
    expect(other).toMatchObject({ total: 2, added: 1, stopped: 6 }); expect(other.list[0]).toMatchObject({ ip: '192.0.2.9', change: 'new', passed: 1 })
    expect((await preview(e, store, () => [], new Map([['web-attacks', { count: 100, within: 600 }]]), NOW, none)).list).toMatchObject([{ change: 'gone' }])
    expect((await preview(e, store, () => [], undefined, NOW, async () => 'crawl.googlebot.com')).total).toBe(0)
    expect(JSON.stringify([store.decisions(), store.settings('limit').size])).toBe(before)
  })
  test('a long history does not stop the worker meanwhile', async () => {
    const { store, e } = make('watch')
    store.together(() => { for (let i = 0; i < 60000; i++) store.addEvent({ at: NOW - DAY + i, module: 'nginx', event: 'request', ip: `20.${i % 200}.${i % 250}.1`, rules: ['web-env'], text: '', fields: { path: '/.env' } }) })
    let slow = 0, last = performance.now(); const t = setInterval(() => { slow = Math.max(slow, performance.now() - last); last = performance.now() }, 1)
    await preview(e, store, () => [], new Map([['web-attacks', { count: 3, within: 600 }]]), NOW, async () => undefined); clearInterval(t); expect(slow).toBeLessThan(500)
  })
})

test('the firewall keeps the list apart from blocks, and lets answers and tunnels through', () => {
  const t = table([{ ip: '192.0.2.1', seconds: 9 }], 9119, ['203.0.113.5', '2001:db8::5', 'x; flush ruleset'])
  expect(t).toContain('set list4 { type ipv4_addr; elements = { 203.0.113.5 } }'); expect(t).toContain('set list6 { type ipv6_addr; elements = { 2001:db8::5 } }'); expect(t).not.toContain('flush')
  expect(t.match(/^ {4}(?!#|type)(.*)$/gm)).toHaveLength(10)
  expect(t.indexOf('ct direction reply accept')).toBeLessThan(t.indexOf('@blocked4 counter drop')); expect(t).toContain('@list4 meta l4proto tcp')
})
