import { afterAll, describe, expect, test } from 'bun:test'
import { join } from 'node:path'
import { Abuse } from '../src/abuse.ts'
import { Blocker } from '../src/blocker.ts'
import { Engine } from '../src/engine.ts'
import { Firewall, type Block } from '../src/firewall.ts'
import { network } from '../src/ip.ts'
import { loadAll } from '../src/modules.ts'
import { Store } from '../src/store.ts'

const all = loadAll(process.env.LAZYSEC_MODULES ?? join(import.meta.dir, '../../../../lazysec-modules')), web = all.find(m => m.name === 'nginx')!, KEY = 'a1'.repeat(40)
class Fake extends Firewall { did: string[] = []; override add = async (b: Block) => { this.did.push(b.ip); return true }; override remove = async () => true; override sync = async () => true; override clear = async () => true }
const closing: (() => void)[] = []
afterAll(() => { for (const c of closing) c() })
/** Now, as Nginx writes it: only attacks of the last day are reported. */
const stamp = () => { const [, day, month, year, time] = new Date().toUTCString().split(' '); return `${day}/${month}/${year}:${time} +0000` }
/** A stand-in for AbuseIPDB. */
const make = async ({ scores = {} as Record<string, number>, mode = 'block' as 'block' | 'watch', answer = undefined as (() => Response) | undefined, list = [] as unknown[], crawler = async (_: string): Promise<string | undefined> => undefined, key = true } = {}) => {
  const asked: string[] = [], seen: { url: string; key: string | null; body: string }[] = []
  const server = Bun.serve({ port: 0, hostname: '127.0.0.1', async fetch(r) {
    const u = new URL(r.url), what = u.pathname.split('/').pop()!, body = await r.text(), ip = u.searchParams.get('ipAddress') ?? new URLSearchParams(body).get('ip') ?? ''
    seen.push({ url: r.url, key: r.headers.get('key'), body }); asked.push(`${r.method} ${what} ${ip}`.trim())
    if (r.headers.get('key') !== KEY) return Response.json({ errors: [] }, { status: 401 })
    if (answer && ip !== '127.0.0.1') return answer()
    return Response.json({ data: what === 'check' ? { abuseConfidenceScore: scores[ip] ?? 0, totalReports: 3, numDistinctUsers: 2, isp: 'Example\u001b[31m Hosting', countryCode: 'NL' } : what === 'blacklist' ? list : { numReportsDeleted: 1 } })
  } })
  const store = new Store(':memory:'), e = new Engine(all, store, () => [network('203.0.113.1')!], mode), f = new Fake(1, '/none'), b = new Blocker(e, store, f, crawler), a = new Abuse(e, store, b, () => [network('203.0.113.1')!], crawler, `http://127.0.0.1:${server.port}`)
  closing.push(() => { a.close(); b.close(); void server.stop(true) })
  if (key) expect(await a.change({ key: KEY })).toBe('')
  await Bun.sleep(20); asked.length = 0
  const see = (ip: string, path = '/.env', status = 404) => e.take(web, [{ text: `${ip} - - [${stamp()}] "GET ${path} HTTP/1.1" ${status} 9 "-" "-"` }], Date.now())
  return { store, e, f, a, b, asked, seen, see, done: () => Bun.sleep(60) }
}

describe('AbuseIPDB', () => {
  test('without a key nobody is asked', async () => { const { see, asked, done } = await make({ key: false }); for (let i = 0; i < 9; i++) see('198.51.100.1'); await done(); expect(asked).toEqual([]) })
  test('one attack and a bad score is enough; the answer is kept for a day', async () => {
    const { see, asked, done, store } = await make({ scores: { '198.51.100.1': 25, '203.0.113.9': 24 } })
    see('198.51.100.1'); see('203.0.113.9'); await done(); expect(store.blocks(Date.now()).map(d => d.ip)).toEqual(['198.51.100.1']); expect(store.decisions()[0]!.reason).toBe('Looks for .env files with passwords, and AbuseIPDB says 25%')
    see('203.0.113.9'); await done(); expect(asked.filter(a => a.startsWith('GET')).sort()).toEqual(['GET check 198.51.100.1', 'GET check 203.0.113.9'])
  })
  test('missing pages: asked only after 5, and only a very bad score blocks', async () => {
    const { see, asked, done, store } = await make({ scores: { '198.51.100.1': 74, '203.0.113.9': 75 } })
    for (const ip of ['198.51.100.1', '203.0.113.9']) { for (let i = 0; i < 4; i++) see(ip, `/old-${i}x`) } await done(); expect(asked).toEqual([])
    for (const ip of ['198.51.100.1', '203.0.113.9']) see(ip, '/old'); await done(); expect(store.blocks(Date.now()).map(d => d.ip)).toEqual(['203.0.113.9'])
  })
  test('never asks about allowed, internal, own, Cloudflare and normal visitors, nor search engines', async () => {
    const { see, asked, done, store, e } = await make({ crawler: async ip => ip === '198.51.100.4' ? 'crawl.googlebot.com' : undefined }); store.allow('198.51.100.5', 'me', 'x', 0); e.reload()
    for (const ip of ['198.51.100.5', '10.0.0.1', '100.64.1.1', '127.0.0.1', '203.0.113.1', '104.16.1.1', '198.51.100.4']) see(ip)
    see('192.0.2.50', '/', 200); await done(); expect(asked).toEqual([])
  })
  test('sends only the address, and the key only in a header', async () => {
    const { see, done, seen } = await make(); see('198.51.100.1', '/secret-shop/.env?token=x'); await done()
    const r = seen.at(-1)!; expect(r.url).toMatch(/\/check\?ipAddress=198\.51\.100\.1&maxAgeInDays=90$/); expect(r.body).toBe(''); expect(seen.some(s => s.url.includes(KEY))).toBe(false)
  })
  test('reports blocks with a clear attack, in fixed words, once a day', async () => {
    const { see, done, seen, asked, store, a } = await make(); const reports = () => asked.filter(x => x.startsWith('POST'))
    for (let i = 0; i < 5; i++) see('198.51.100.1', i % 2 ? '/.git/config' : '/private-name/.env'); for (let i = 0; i < 5; i++) see('192.0.2.1', '/wp-login.php'); for (let i = 0; i < 5; i++) see('104.28.1.1'); await done()
    expect(reports()).toEqual(['POST report 198.51.100.1']); expect(Object.fromEntries(new URLSearchParams(seen.find(s => s.url.endsWith('/report'))!.body))).toEqual({ ip: '198.51.100.1', categories: '21', comment: 'Automated probing of a web server for .env files, Git repositories.' })
    expect(store.reported()).toHaveLength(1); store.endDecision(store.decisionsOf('198.51.100.1', 0)[0]!.id, 'undone', '', 0); for (let i = 0; i < 5; i++) see('198.51.100.1'); await done(); expect(reports()).toHaveLength(1)
    expect(await a.retract('198.51.100.1')).toBe(''); expect(asked.at(-1)).toBe('DELETE clear-address 198.51.100.1'); expect(store.reported()).toEqual([])
  })
  test('no reports when they are off, when only watching, or for a search engine', async () => {
    for (const o of [{ mode: 'watch' as const }, { crawler: async () => 'crawl.googlebot.com' }, {}]) { const t = await make(o); if (!Object.keys(o).length) await t.a.change({ report: false }); for (let i = 0; i < 5; i++) t.see('198.51.100.1'); await t.done(); expect(t.asked.filter(x => x.startsWith('POST'))).toEqual([]) }
  })
  test('the daily number, a full account and a broken service never stop the rest', async () => {
    const one = await make(); await one.a.change({ daily: 3 }); for (let i = 1; i < 9; i++) one.see(`198.51.${i}.1`); await one.done(); expect(one.asked).toHaveLength(2) // the first was the test of the key
    for (const answer of [() => new Response('', { status: 429, headers: { 'retry-after': '7200' } }), () => new Response('<html>'), () => Response.json({ data: { abuseConfidenceScore: 'x' } }), () => new Response('', { status: 302, headers: { location: 'http://198.51.100.99/' } })]) {
      const t = await make({ answer }); for (let i = 0; i < 5; i++) t.see('198.51.100.1'); await t.done(); expect(t.store.blocks(Date.now())).toHaveLength(1); for (const s of t.seen) expect(s.url).toContain('127.0.0.1')
    }
    const full = await make({ answer: () => new Response('', { status: 429 }) }); full.see('198.51.1.1'); await full.done(); full.see('198.51.2.1'); await full.done(); expect(full.asked).toHaveLength(1); expect(full.a.facts().problem).toContain('used up')
  })
  test('a wrong key is not saved, and the key is never told', async () => {
    const { a } = await make(); expect(await a.change({ key: 'b2'.repeat(40) })).toContain('does not accept the key'); expect(a.settings().key).toBe(KEY); expect(JSON.stringify(a.facts())).not.toContain(KEY)
    await a.change({ key: '' }); expect(a.facts().key).toBe(false)
  })
  test('the list: without everything that must stay reachable, and dropped when it is old', async () => {
    const list = ['198.51.100.1', '198.51.100.2', '198.51.100.3', '10.0.0.1', '104.16.1.1', '104.28.1.1', '66.249.64.9', '203.0.113.1', '2001:db8::7', 'nonsense', '192.0.2.77'].map(ipAddress => ({ ipAddress, abuseConfidenceScore: 100 }))
    const { a, store, e, asked, see, done } = await make({ list: [...list, null, 7, { ipAddress: 5 }] }); await done(); store.allow('198.51.100.2', 'x', 'x', 0); store.trust('192.0.2.77', Date.now()); e.reload()
    expect(a.worst().ips.sort()).toEqual(['198.51.100.1', '198.51.100.3', '2001:db8::7']); await a.tick(); expect(asked.filter(x => x.includes('blacklist'))).toHaveLength(0) // once a day; the first came with the key
    await a.skip('198.51.100.3'); expect(a.has('198.51.100.3')).toBe(false); see('198.51.100.1'); await done(); expect(store.decisions()[0]!.reason).toContain('AbuseIPDB says 100%')
    expect(a.worst(Date.now() + 4 * 86400000).ips).toEqual([]); const off = await make({ list, mode: 'watch' }); await off.a.tick(); expect(off.a.worst().ips).toEqual([])
  })
  test('asked by hand: clean texts, and a reason when it is not possible', async () => {
    const { a, store, e } = await make({ scores: { '198.51.100.1': 90 } }); expect(await a.look('198.51.100.1')).toMatchObject({ score: 90, reports: 3, provider: 'Example [31m Hosting', country: 'NL' }); expect(a.score('198.51.100.1')).toBe(90)
    store.allow('198.51.100.5', 'me', 'x', 0); e.reload(); for (const ip of ['198.51.100.5', '10.0.0.1']) expect(typeof await a.look(ip)).toBe('string')
  })
})
