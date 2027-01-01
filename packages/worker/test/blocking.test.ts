import { afterAll, describe, expect, test } from 'bun:test'
import { join } from 'node:path'
import { Blocker, crawler } from '../src/blocker.ts'
import { Engine } from '../src/engine.ts'
import { Firewall, table, type Block } from '../src/firewall.ts'
import { network } from '../src/ip.ts'
import { loadAll } from '../src/modules.ts'
import { Store } from '../src/store.ts'

const all = loadAll(process.env.LAZYSEC_MODULES ?? join(import.meta.dir, '../../../../lazysec-modules')), web = all.find(m => m.name === 'nginx')!, ssh = all.find(m => m.name === 'ssh')!
class Fake extends Firewall {
  did: string[] = []
  override add = async (b: Block) => { this.did.push(`+${b.ip}`); return true }
  override remove = async (ip: string) => { this.did.push(`-${ip}`); return true }
  override sync = async () => true
  override clear = async () => true
}
const open: Blocker[] = []
afterAll(() => { for (const b of open) b.close() })
const setup = ({ mode = 'block' as 'block' | 'watch', own = [] as string[], find = async (_: string): Promise<string | undefined> => undefined } = {}) => {
  const store = new Store(':memory:'), e = new Engine(all, store, () => own.map(x => network(x)!), mode), f = new Fake(9119, '/none'), b = new Blocker(e, store, f, find)
  open.push(b)
  const scan = (ip: string) => e.take(web, ['/.env', '/.git/config', '/.aws/credentials', '/wp-login.php', '/.env.local'].map(p => ({ text: `${ip} - - [01/Jan/2027:10:00:00 +0000] "GET ${p} HTTP/1.1" 404 9 "-" "-"` })), Date.now())
  return { store, e, f, b, scan }
}

describe('the firewall table', () => {
  test('only real addresses, never a network or a command', () => {
    for (const ip of ['0.0.0.0/0', '192.0.2.0/24', '2001:db8::/32', '::/0', '192.0.2.1; flush ruleset', '192.0.2.1 }', '', 'x']) expect(() => table([{ ip, seconds: 9 }], 9119), ip).toThrow()
    const t = table([{ ip: '192.0.2.1', seconds: 60.7 }, { ip: '2001:db8:1:2::/64', seconds: 0 }], 9119)
    expect(t).toContain('elements = { 192.0.2.1 timeout 60s }'); expect(t).toContain('elements = { 2001:db8:1:2:: timeout 1s }')
    expect(t).not.toContain('flush')
  })
  test('a missing or failing program is reported, not fatal', async () => {
    const f = new Firewall(9119, '/usr/bin/false')
    expect(await f.add({ ip: '192.0.2.1', seconds: 9 })).toBe(false); expect(f.state).toBe('problem'); expect(f.text).not.toBe('')
  })
})

describe('blocking', () => {
  test('blocks when on, and only says so when watching', () => {
    const on = setup(), off = setup({ mode: 'watch' })
    on.scan('198.51.100.1'); off.scan('198.51.100.1')
    expect(on.f.did).toEqual(['+198.51.100.1']); expect(on.store.blocks(Date.now())).toHaveLength(1)
    expect(off.f.did).toEqual([]); expect(off.store.decisionsOf('198.51.100.1', 0)[0]!.state).toBe('would-block')
  })
  test('IPv6: not when this server or an allowed address is in the same /64', () => {
    const { e, f, scan, store } = setup({ own: ['2001:db8:1:1::1'] })
    store.allow('2001:db8:2:2::5', 'office', 'test', 0); e.reload()
    for (const ip of ['2001:db8:1:1::99', '2001:db8:2:2::99']) { scan(ip); expect(e.protected(ip, Date.now())?.always).toBe(true) }
    expect(f.did).toEqual([]); scan('2001:db8:3:3::1'); expect(f.did).toEqual(['+2001:db8:3:3::/64'])
  })
  test('an SSH login is trusted for 7 days; a failed one is not', () => {
    const { e, f, scan } = setup(), now = Date.now(), day = 86400000
    const line = (text: string) => ({ text: JSON.stringify({ SYSLOG_IDENTIFIER: 'sshd', MESSAGE: text }), at: now })
    const good = 'Accepted publickey for deploy from 198.51.100.2 port 5 ssh2: ED25519 SHA256:x', bad = 'Failed password for deploy from 198.51.100.3 port 5 ssh2'
    e.take(ssh, [line(good), line(bad), { text: good, at: now }, { text: bad, at: now }], now)
    expect(e.protected('198.51.100.2', now)).toMatchObject({ always: false }); expect(e.protected('198.51.100.2', now + 8 * day)).toBeUndefined(); expect(e.protected('198.51.100.3', now)).toBeUndefined()
    scan('198.51.100.2'); expect(f.did).toEqual([])
  })
  test('a flood: few calls of the firewall program, few DNS questions at once, everybody blocked', async () => {
    const calls: string[] = [], f = new Firewall(9119, '/x'); (f as any).nft = async (_: string[], text: string) => { calls.push(text); await Bun.sleep(5); return '' }
    const ips = Array.from({ length: 500 }, (_, i) => `198.51.${i >> 8}.${i & 255}`)
    await Promise.all(ips.map(ip => f.add({ ip, seconds: 9 }))); expect(calls.length).toBeLessThan(5); for (const ip of ips) expect(calls.join('')).toContain(`{ ${ip} timeout 9s }`)
    calls.length = 0; await Promise.all([f.add({ ip: '192.0.2.1', seconds: 9 }), f.remove('192.0.2.1'), f.add({ ip: '192.0.2.1', seconds: 8 })]); expect(calls.at(-1)).toContain('timeout 8s')
    let now = 0, most = 0, all = 0
    const { scan } = setup({ find: async () => { most = Math.max(most, ++now); all++; await Bun.sleep(1); now--; return undefined } })
    for (const ip of ips.slice(0, 200)) scan(ip)
    await Bun.sleep(300); expect(most).toBeLessThanOrEqual(10); expect(all).toBe(200)
  })
  test('a search engine is let in again, and not blocked again on its next hits', async () => {
    const { f, scan, store } = setup({ find: async () => 'crawl-1.googlebot.com' })
    scan('198.51.100.4'); await Bun.sleep(5); scan('198.51.100.4'); await Bun.sleep(5)
    expect(f.did).toEqual(['+198.51.100.4', '-198.51.100.4']); expect(store.blocks(Date.now())).toHaveLength(0)
  })
  test('a name in DNS only counts if it leads back', async () => {
    const names = (name: string, back: string[]) => ({ reverse: async () => [name], forward: async () => back })
    expect(await crawler('198.51.100.4', names('crawl.googlebot.com', ['198.51.100.4']))).toBe('crawl.googlebot.com')
    expect(await crawler('198.51.100.4', names('crawl.googlebot.com', ['198.51.100.5']))).toBeUndefined()
    for (const fake of ['googlebot.com.example.com', 'fakegooglebot.com', 'x.bc.googleusercontent.com']) expect(await crawler('198.51.100.4', names(fake, ['198.51.100.4'])), fake).toBeUndefined()
  })
  test('unblocking a network ends what is in it; turning blocking off ends all', async () => {
    const { b, f, scan, store } = setup()
    for (const ip of ['198.51.100.1', '198.51.100.200', '203.0.113.1']) scan(ip)
    expect((await b.unblock([network('198.51.100.0/24')!], 'test')).sort()).toEqual(['198.51.100.1', '198.51.100.200']); expect(f.did).toContain('-198.51.100.200')
    open.push(new Blocker(new Engine(all, store), store, new Fake(9119, '/none'))); expect(store.blocks(Date.now())).toHaveLength(0)
  })
  test('the next block after a few days is longer', () => {
    const { e, store } = setup(), day = 86400000, now = Date.now(), long = () => { const d = store.decisionsOf('198.51.100.7', 0).sort((a, b) => b.id - a.id)[0]!; return Math.round((d.until - d.at) / day) }
    for (const [i, want] of [[0, 1], [2, 2], [5, 3]]) { e.take(web, Array.from({ length: 5 }, (_, n) => ({ text: `198.51.100.7 - - [01/Jan/2020:10:00:00 +0000] "GET /.env?${n} HTTP/1.1" 404 9 "-" "-"` })), now + i! * day); expect(long()).toBe(want!) }
  })
})
