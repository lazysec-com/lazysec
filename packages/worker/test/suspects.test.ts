import { describe, expect, test } from 'bun:test'
import { join } from 'node:path'
import { Engine } from '../src/engine.ts'
import { loadAll } from '../src/modules.ts'
import { Store } from '../src/store.ts'

const all = loadAll(process.env.LAZYSEC_MODULES ?? join(import.meta.dir, '../../../../lazysec-modules')), web = all.find(m => m.name === 'nginx')!, DAY = 86400000
const stamp = (at: number) => { const [, d, m, y, t] = new Date(at).toUTCString().split(/[ ,]+/); return `${d}/${m}/${y}:${t} +0000` }
const make = () => {
  const store = new Store(':memory:'), e = new Engine(all, store, () => [], 'block'); let now = Date.now()
  const see = (ip: string, path: string, status = 200, { method = 'GET', size = 100, site = 'shop' } = {}) => e.take(web, [{ text: `${ip} - - [${stamp(now)}] "${method} ${path} HTTP/1.1" ${status} ${size} "-" "-"`, at: now }], ++now, `nginx /var/log/nginx/${site}.log`, 'x')
  const list = async () => { await e.people.tidy(now, async () => undefined, ip => !!e.spared(ip)); return e.people.list(() => false).map(s => `${s.ip} ${s.level}`) }
  return { store, e, see, list, later: (ms: number) => { now += ms }, at: () => now }
}

describe('suspects', () => {
  test('only attackers that got something, by how serious it is', async () => {
    const { see, list, e } = make()
    for (const ip of ['192.0.2.1', '192.0.2.2', '192.0.2.3', '192.0.2.4']) see(ip, '/.env', 404)
    see('192.0.2.1', '/', 200); see('192.0.2.1', '/app.js', 200) // everybody gets these
    see('192.0.2.2', '/login', 200, { method: 'POST' }); see('192.0.2.5', '/login', 200, { method: 'POST' }) // the last one never attacked
    for (const [i, p] of ['/a', '/b', '/c'].entries()) see('192.0.2.3', p, 200, { size: 1000 * (i + 1) })
    for (const p of ['/a', '/b', '/c', '/d']) see('192.0.2.4', p, 200, { size: 500 }) // an app with one page for everything
    expect(await list()).toEqual(['192.0.2.2 check', '192.0.2.3 look']); expect(e.people.list(() => false)[0]!.text).toContain('sent data once (POST shop.log/login)')
  })
  test('two websites are also a reason to look', async () => { const { see, list } = make(); see('192.0.2.1', '/.env', 404); see('192.0.2.1', '/x', 200); see('192.0.2.1', '/x', 200, { site: 'blog' }); expect(await list()).toEqual(['192.0.2.1 look']) })
  test('an attack that got an answer, but not from a website that answers everything', async () => {
    const { see, list, e } = make()
    see('192.0.2.1', '/.env', 200, { size: 812 }); expect(await list()).toEqual(['192.0.2.1 check']); expect(e.people.list(() => false)[0]!.text).toContain('got an answer for /.env')
    const other = make(); for (const p of ['/.env', '/.git/config', '/.aws/credentials']) other.see('192.0.2.1', p, 200, { size: 3000 }); expect(await other.list()).toEqual([])
  })
  test('a normal visitor that a rule hit by mistake', async () => {
    const { see, list } = make(); see('192.0.2.1', '/wp-login.php', 404); for (let i = 0; i < 6; i++) { see('192.0.2.1', `/i${i}.png`); see('192.0.2.1', `/page-${i}x`, 200, { size: 100 * 3 ** i }) }
    expect(await list()).toEqual(['192.0.2.1 wrong'])
  })
  test('checked ones come back only for something new; all of it survives a restart', async () => {
    const { see, list, e, store, at, later } = make()
    see('192.0.2.1', '/.env', 404); see('192.0.2.1', '/login', 200, { method: 'POST' }); await list(); later(10); expect(e.people.done('192.0.2.1', at())).toBe(true); expect(await list()).toEqual([])
    later(2000); see('192.0.2.1', '/login', 200, { method: 'POST' }); see('192.0.2.1', '/.env', 404); expect(await list()).toEqual([])
    see('192.0.2.1', '/upload', 200, { method: 'POST' }); expect(await list()).toEqual(['192.0.2.1 check']); expect(new Engine(all, store).people.list(() => false)).toHaveLength(1)
    later(8 * DAY); expect(await list()).toEqual([]); expect(store.people()).toEqual([])
  })
  test('suspects reach smaller limits, allowed addresses are never suspects, search engines are left out', async () => {
    const { see, e, store, list, at } = make()
    see('192.0.2.1', '/.env', 404); see('192.0.2.1', '/login', 200, { method: 'POST' }); see('192.0.2.1', '/.env', 404); expect(store.decisions()).toEqual([]); see('192.0.2.1', '/.env', 404)
    expect(store.decisions()[0]!.reason).toContain('a suspect, 3 clear attacks')
    store.allow('198.51.100.1', 'me', 'x', 0); e.reload(); see('198.51.100.1', '/.env', 404); see('198.51.100.1', '/login', 200, { method: 'POST' }); expect(await list()).toEqual(['192.0.2.1 check'])
    const other = make(); other.see('192.0.2.9', '/.env', 404); other.see('192.0.2.9', '/login', 200, { method: 'POST' }); await other.e.people.tidy(at(), async () => 'crawl.googlebot.com', () => false); expect(await other.list()).toEqual([])
  })
  test('hostile names neither break nor fill it', async () => {
    const { see, e } = make(); see('192.0.2.1', '/.env', 404)
    for (const p of ['/__proto__', '/constructor', '/%1b[31m', '/%E2%80%AE']) see('192.0.2.1', p, 200, { method: 'POST' })
    for (let i = 0; i < 200; i++) see('192.0.2.1', `/x${i}y`, 200, { method: 'POST', size: 1.2 ** i })
    await e.people.tidy(Date.now(), async () => undefined, () => false); const [s] = e.people.list(() => false); expect(s!.text.length).toBeLessThan(600); expect(s!.text).not.toMatch(/\p{C}/u); expect(JSON.stringify([...(e.people as any).people.values()]).length).toBeLessThan(20000)
  })
})
