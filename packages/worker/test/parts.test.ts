import { afterAll, describe, expect, test } from 'bun:test'
import { appendFileSync, chmodSync, cpSync, existsSync, mkdirSync, mkdtempSync, readFileSync, renameSync, rmSync, statSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import type { Event } from '@lazysec/api'
import { Engine, MOST_COUNTERS } from '../src/engine.ts'
import { INTERNAL, PROXIES, address, inside, network, visitor } from '../src/ip.ts'
import { addKey, Keys, readKeys, removeKey } from '../src/keys.ts'
import { loadAll, seconds, type Module } from '../src/modules.ts'
import { pattern } from '../src/pattern.ts'
import { readLine } from '../src/read.ts'
import { testModules } from '../src/samples.ts'
import { JournalSource, Sources } from '../src/sources.ts'
import { Store } from '../src/store.ts'

const MODULES = process.env.LAZYSEC_MODULES ?? join(import.meta.dir, '../../../../lazysec-modules')
const temp = mkdtempSync(join(tmpdir(), 'lazysec-'))
afterAll(() => rmSync(temp, { recursive: true, force: true }))
let n = 0
const folder = () => { const f = join(temp, String(n++)); mkdirSync(f); return f }
const NOW = Date.UTC(2027, 0, 1, 12)
const nginx = (ip: string, path: string, status = 404, at = NOW, user = '-') => {
  const d = new Date(at).toISOString()
  return `${ip} - ${user} [${d.slice(8, 10)}/Jan/2027:${d.slice(11, 19)} +0000] "GET ${path} HTTP/1.1" ${status} 9 "-" "-"`
}
const all = loadAll(MODULES), web = all.find(m => m.name === 'nginx')!, ssh = all.find(m => m.name === 'ssh')!
const engine = (modules = all, file = ':memory:') => { const store = new Store(file); return { store, e: new Engine(modules, store) } }

describe('addresses', () => {
  test('one way to write each', () => {
    for (const [a, b] of [['192.0.2.1', '192.0.2.1'], ['2001:DB8:0:0::1', '2001:db8::1'], ['::ffff:192.0.2.1', '192.0.2.1'], ['::', '::'], ['1:0:0:2:0:0:0:3', '1:0:0:2::3'], ['::1', '::1']]) expect(address(a!)).toBe(b!)
    for (const bad of ['', '1.2.3', '1.2.3.256', '01.2.3.4', '1:2', ':::', '1::2::3', 'g::1', '1.2.3.4.5', '1:2:3:4:5:6:7:8:9', '::1%eth0']) expect(address(bad)).toBeUndefined()
  })
  test('networks', () => {
    expect(inside('203.0.113.77', [network('203.0.113.0/24')!])).toBe(true)
    expect(inside('203.0.114.1', [network('203.0.113.0/24')!])).toBe(false)
    expect(inside('104.16.1.1', PROXIES) && inside('2606:4700::1', PROXIES) && inside('192.168.3.4', INTERNAL)).toBe(true)
    expect(inside('8.8.8.8', [...PROXIES, ...INTERNAL]) || inside('2001:db8::1', INTERNAL)).toBe(false)
    for (const bad of ['1.2.3.4/33', '1.2.3.4/', '1.2.3.4/8/8', '::/129']) expect(network(bad)).toBeUndefined()
    expect(visitor('2001:db8:1:2:3:4:5:6')).toBe('2001:db8:1:2::/64')
  })
})

describe('patterns', () => {
  test('refuses what is dangerous or what Rust does not know', () => {
    for (const bad of ['(a+)+$', '(a|b)*', '(a*b?){2,}', 'a(?=b)', '(?<!a)b', '(a)\\1', '\\p{L}', '(', 'a)', 'a**', '[a', '(?P<x>a', '((a|b)c)+']) expect(() => pattern(bad), bad).toThrow()
    const start = performance.now()
    for (const slow of ['.*.*.*.*x$', '.*.*.*.*.*.*.*.*x$', '\\s*\\s*\\s*\\s*x$', '^a*a*a*a*b$']) expect(() => pattern(slow), slow).toThrow('Too slow')
    expect(performance.now() - start).toBeLessThan(5000)
    expect(() => pattern('abc', true)).toThrow('from ^ to $')
    expect(() => pattern('^abc\\$', true)).toThrow('from ^ to $')
  })
  test('accepts the usual', () => {
    for (const good of ['^a(?:bc)+$', '(a|b)?', '(?i)x{2,5}', '[^\\]"]+', 'a{3}', '^(?P<ip>[0-9.]+) x$']) pattern(good)
    expect(pattern('(?i)abc').test('xABC')).toBe(true)
  })
})

describe('reading lines', () => {
  const path = (line: string) => readLine(web, line)?.fields.path
  test('addresses are decoded, and the part after ? is not kept', () => {
    expect(path(nginx('192.0.2.1', '/%252e%2565nv?password=x'))).toBe('/.env')
    expect(path(nginx('192.0.2.1', 'http://a.example/x?y'))).toBe('/x')
    expect(path(nginx('192.0.2.1', '/100%zz%ff'))).toBe('/100%zz\ufffd')
    const { e, store } = engine()
    e.take(web, [{ text: nginx('192.0.2.1', '/.env?token=VERYSECRET', 404, NOW, 'SECRETUSER') }], NOW)
    expect(JSON.stringify(store.events({ limit: 9 }))).not.toMatch(/SECRET/)
  })
  test('control and direction-changing characters are replaced', () => {
    const { e } = engine(), [x] = e.take(web, [{ text: nginx('192.0.2.1', '/.env%1b[31m%E2%80%AEx') }], NOW)
    expect(x!.fields.path).toBe('/.env\ufffd[31m\ufffdx')
  })
  test('very long parts do not hide an attack', () => {
    const long = 'a'.repeat(50000)
    for (const line of [nginx('192.0.2.1', '/.env', 404, NOW, long), nginx('192.0.2.1', `/.env?${long}`), nginx('192.0.2.1', `/${long}/.git/config`), nginx('192.0.2.1', '/.env') + long]) {
      const f = readLine(web, line)
      expect(f?.ip).toBe('192.0.2.1')
      expect(engine().e.take(web, [{ text: line }], NOW)[0]!.rules.length).toBeGreaterThan(0)
    }
  })
  test('the time of the log is used, but never the future', () => {
    const { e } = engine()
    expect(e.take(web, [{ text: nginx('192.0.2.1', '/', 200, NOW - 5000) }], NOW)[0]!.at).toBe(NOW - 5000)
    expect(e.take(web, [{ text: nginx('192.0.2.1', '/', 200, NOW + 3600000) }], NOW)[0]!.at).toBe(NOW)
    expect(readLine(web, '192.0.2.1 - - [01/Jan/2027:10:00:00 +0200] "GET / HTTP/1.1" 200 1')!.at).toBe(Date.UTC(2027, 0, 1, 8))
  })
})

describe('limits', () => {
  const bad = ['/.env', '/.git/config', '/wp-login.php', '/.aws/x', '/redfish/v1']
  test('different attacks of one visitor count together', () => {
    const { e, store } = engine()
    for (const p of bad.slice(0, 4)) e.take(web, [{ text: nginx('198.51.100.1', p) }], NOW)
    e.take(web, [{ text: nginx('203.0.113.2', bad[4]!) }], NOW)
    expect(store.decisions()).toEqual([])
    e.take(web, [{ text: nginx('198.51.100.1', bad[4]!) }], NOW)
    expect(store.decisions()).toMatchObject([{ ip: '198.51.100.1', state: 'would-block', until: NOW + 86400000 }])
    for (const p of bad) e.take(web, [{ text: nginx('198.51.100.1', p) }], NOW) // while it lasts, nothing new
    expect(store.decisions()).toHaveLength(1)
  })
  test('one day longer for each return, at most 7', () => {
    const { e, store } = engine()
    let now = NOW
    for (let i = 0; i < 9; i++) { for (const p of bad) e.take(web, [{ text: nginx('198.51.100.1', p, 404, now) }], now + i); now = store.decisions()[0]!.until + 1000 }
    // The log lines above keep the month January, so use the worker's own times.
    const days = store.decisions().toReversed().map(d => Math.round((d.until - d.at) / 86400000))
    expect(days.slice(0, 7)).toEqual([1, 2, 3, 4, 5, 6, 7])
    expect(Math.max(...days)).toBe(7)
  })
  test('slow visitors do not reach the limit', () => {
    const { e, store } = engine()
    for (let i = 0; i < 20; i++) e.take(web, [{ text: nginx('198.51.100.1', '/.env', 404, NOW - 20 * 180000 + i * 180000) }], NOW)
    expect(store.decisions()).toEqual([])
  })
  test('scanning counts different pages only', () => {
    const { e, store } = engine()
    for (let i = 0; i < 100; i++) e.take(web, [{ text: nginx('198.51.100.1', '/gone') }], NOW)
    for (let i = 0; i < 100; i++) e.take(web, [{ text: nginx('198.51.100.1', `/a${i}.js`) }], NOW)
    expect(store.decisions()).toEqual([])
    for (let i = 0; i < 20; i++) e.take(web, [{ text: nginx('198.51.100.1', `/p${i}`) }], NOW)
    expect(store.decisions()).toMatchObject([{ state: 'would-block', rule: 'web-missing' }])
  })
  test('one IPv6 connection is one visitor', () => {
    const { e, store } = engine()
    bad.forEach((p, i) => e.take(web, [{ text: nginx(`2001:db8:5:5::${i + 1}`, p) }], NOW))
    expect(store.decisions()).toMatchObject([{ ip: '2001:db8:5:5::/64' }])
  })
  test('never blocked: local, internal, Tailscale, own, allowed and Cloudflare', () => {
    const store = new Store(':memory:'), e = new Engine(all, store, () => [network('203.0.113.50')!])
    store.allow('203.0.113.64/26', 'office', 'test', NOW); e.reload()
    const ips = ['127.0.0.1', '::1', '10.1.2.3', '172.17.0.1', '100.64.3.4', '203.0.113.50', '203.0.113.70', '104.16.5.5', 'fe80::1']
    for (const ip of ips) for (const p of bad) e.take(web, [{ text: nginx(ip, p) }], NOW)
    const d = store.decisions()
    expect(d).toHaveLength(ips.length)
    expect(d.every(x => x.state === 'spared' && x.why)).toBe(true)
  })
  test('shared VPN addresses for one hour', () => {
    const { e, store } = engine()
    for (const p of bad) e.take(web, [{ text: nginx('104.28.1.1', p) }], NOW)
    expect(store.decisions()[0]!.until - NOW).toBe(3600000)
  })
  test('rules and limits can be changed', () => {
    const { e, store } = engine()
    store.set('rule', 'web-env', 'off'); store.set('limit', 'web-attacks', { count: 2, within: 60 }); e.reload()
    for (let i = 0; i < 5; i++) e.take(web, [{ text: nginx('198.51.100.1', '/.env', 403) }], NOW)
    expect(store.events({ limit: 9 })).toEqual([])
    for (let i = 0; i < 2; i++) e.take(web, [{ text: nginx('198.51.100.1', '/.git/x', 403) }], NOW)
    expect(store.decisions()).toMatchObject([{ rule: 'web-git' }])
  })
  test('a restart does not reset the count', () => {
    const file = join(folder(), 'x.db'), first = engine(all, file)
    for (const p of bad.slice(0, 4)) first.e.take(web, [{ text: nginx('198.51.100.1', p, 403) }], NOW)
    first.store.close()
    const second = engine(all, file)
    second.e.remember(NOW + 1000)
    second.e.take(web, [{ text: nginx('198.51.100.1', bad[4]!, 403) }], NOW + 2000)
    expect(second.store.decisions()).toHaveLength(1)
  })
  test('a login is new once per user and address', () => {
    const { e } = engine(), login = (u: string, ip: string) => e.take(ssh, [{ text: `Accepted publickey for ${u} from ${ip} port 1 ssh2: ED25519 SHA256:x` }], NOW)[0]!.rules
    expect(login('a', '198.51.100.1')).toEqual(['ssh-new-login'])
    expect(login('a', '198.51.100.1')).toEqual([])
    expect(login('b', '198.51.100.1')).toEqual(['ssh-new-login'])
  })
  test('a flood of new addresses does not hide an attacker', () => {
    const { e, store } = engine()
    for (const p of bad.slice(0, 4)) e.take(web, [{ text: nginx('198.51.100.1', p) }], NOW)
    e.take(web, Array.from({ length: 50000 }, (_, i) => ({ text: nginx(`20.${i >> 8}.${i & 255}.7`, '/.env', 403) })), NOW)
    expect(e.counters.size).toBeLessThanOrEqual(MOST_COUNTERS)
    e.take(web, [{ text: nginx('198.51.100.1', bad[4]!) }], NOW)
    expect(store.decisions().map(d => d.ip)).toEqual(['198.51.100.1'])
  })
  test('memory for counters and events is limited', () => {
    const { e, store } = engine()
    for (let i = 0; i < 3000; i++) e.counters.set(`x ${i}`, { times: [NOW - 2 * 86400000], values: [''] })
    e.tidy(NOW); expect(e.counters.size).toBe(0)
    for (let i = 0; i < 50; i++) e.take(web, [{ text: nginx('198.51.100.1', `/p${i}`) }], NOW)
    store.prune(NOW, 30, 10); expect(store.events({ limit: 100 })).toHaveLength(10)
    store.prune(NOW + 31 * 86400000, 30); expect(store.events({ limit: 100 })).toHaveLength(0)
  })
})

describe('modules', () => {
  test('the official ones pass their samples', () => expect(testModules(MODULES).problems).toEqual([]))
  const broken = (file: string, from: string | RegExp, to: string) => {
    const f = folder(); cpSync(MODULES, f, { recursive: true, filter: s => !s.includes('.git/') })
    const old = readFileSync(join(f, file), 'utf8'), changed = old.replace(from, () => to)
    expect(changed).not.toBe(old); writeFileSync(join(f, file), changed)
    return f
  }
  test('mistakes are found by the samples', () => {
    const says = (f: string) => testModules(f).problems.join('\n')
    expect(says(broken('ssh/module.toml', "port [0-9]+$'", "port [0-9]+.*$'"))).toContain('ip is "203.0.113.9"') // a forged IP
    expect(says(broken('nginx/rules.toml', '\\.env([./_-]|$)', '\\.env'))).toContain('expected none')
    expect(says(broken('nginx/rules.toml', 'count = 5', 'count = 6'))).toContain('would not block after 5')
    expect(says(broken('nginx/rules.toml', 'count = 5', 'count = 3'))).toContain('would already block')
    expect(says(broken('nginx/samples.toml', /forged = true\n/g, ''))).toContain('no sample with a forged IP')
  })
  test('invalid modules are refused', () => {
    const refuse = (file: string, from: string | RegExp, to: string, why: string) => expect(() => loadAll(broken(file, from, to))).toThrow(why)
    refuse('nginx/module.toml', '/var/log/nginx/*access*.log"', '/etc/shadow"', 'paths')
    refuse('nginx/module.toml', '/var/log/nginx/*access*.log"', '/var/log/../../etc/shadow"', '..')
    refuse('nginx/module.toml', 'format = 1', 'format = 2', 'another worker')
    refuse('nginx/module.toml', 'name = "request"', 'name = "request"\nrun = "id"', 'unknown setting "run"')
    refuse('nginx/rules.toml', 'limit = "web-scanning"', 'limit = "nothing"', 'no limit')
    refuse('nginx/rules.toml', 'action = "block"', 'action = "run"', 'action')
    refuse('ssh/rules.toml', 'ssh-guessing"\ncount', 'web-attacks"\ncount', 'no limit')
    refuse('ssh/rules.toml', /ssh-guessing/g, 'web-attacks', 'used twice')
    expect(() => seconds('9s')).toThrow(); expect(seconds('10m')).toBe(600)
  })
})

describe('keys', () => {
  test('only hashes are stored, and a removed key stops working', () => {
    const file = join(folder(), 'keys.json'), a = addKey(file, 'laptop', 'write'), keys = new Keys(file)
    expect(a).toMatch(/^lzs_[A-Za-z0-9_-]{43}$/)
    expect(readFileSync(file, 'utf8')).not.toContain(a.slice(4))
    expect(statSync(file).mode & 0o777).toBe(0o640)
    expect(keys.find(a)).toMatchObject({ name: 'laptop', right: 'write' })
    expect(keys.find(a.slice(0, -1) + (a.endsWith('A') ? 'B' : 'A'))).toBeUndefined()
    expect(() => addKey(file, 'laptop', 'read')).toThrow('already')
    expect(() => addKey(file, '../x', 'read')).toThrow('name')
    removeKey(file, 'laptop'); keys.refresh(); expect(keys.find(a)).toBeUndefined()
    // Workers before 0.4 know only read and write, and refuse a file with anything else.
    const phone = addKey(file, 'phone', 'block'); keys.refresh(); expect(keys.find(phone)).toMatchObject({ name: 'phone', right: 'block' })
    expect(JSON.parse(readFileSync(file, 'utf8')).every((k: any) => ['read', 'write'].includes(k.right))).toBe(true)
    addKey(file, 'other', 'read'); keys.refresh(); expect(keys.find(phone)?.right).toBe('block')
    // Without sudo it must not look as if there were no keys.
    if (process.getuid?.() !== 0) { chmodSync(join(file, '..'), 0); try { expect(() => removeKey(file, 'phone')).toThrow('Use sudo') } finally { chmodSync(join(file, '..'), 0o700) } }
    writeFileSync(file, 'broken'); keys.refresh(); expect(keys.find(a)).toBeUndefined()
    expect(() => readKeys(file)).toThrow()
  })
})

describe('following a log file', () => {
  const setup = (log: string, db: string) => {
    const m: Module = { ...web, sources: [{ type: 'file', paths: [log] }] }, store = new Store(db), e = new Engine([m], store), got: Event[] = []
    return { store, got, sources: new Sources(e, x => got.push(...x)), paths: () => got.map(x => x.fields.path) }
  }
  const until = async (done: () => boolean) => { for (let i = 0; i < 100 && !done(); i++) await Bun.sleep(30) }
  const write = (log: string, ...paths: string[]) => appendFileSync(log, paths.map(p => nginx('198.51.100.1', p) + '\n').join(''))
  test('from the end at first, through renaming, emptying and restarts, each line once', async () => {
    const f = folder(), log = join(f, 'access.log'), db = join(f, 'x.db')
    write(log, '/old')
    let w = setup(log, db)
    write(log, '/a', '/b'); await until(() => w.got.length >= 2); expect(w.paths()).toEqual(['/a', '/b'])
    appendFileSync(log, nginx('198.51.100.1', '/half').slice(0, 30)); await Bun.sleep(400); expect(w.got).toHaveLength(2)
    appendFileSync(log, nginx('198.51.100.1', '/half').slice(30) + '\n'); await until(() => w.got.length >= 3); expect(w.paths()[2]).toBe('/half')
    renameSync(log, log + '.1'); write(log + '.1', '/last'); write(log, '/new'); await until(() => w.got.length >= 5); expect(w.paths().slice(3)).toEqual(['/last', '/new'])
    writeFileSync(log, ''); await Bun.sleep(400); write(log, '/emptied'); await until(() => w.got.length >= 6); expect(w.paths()[5]).toBe('/emptied')
    w.sources.close(); await Bun.sleep(250); w.store.close()
    write(log, '/while-away'); renameSync(log, log + '.2'); write(log, '/after-rename')
    w = setup(log, db); await until(() => w.got.length >= 2); await Bun.sleep(300)
    expect(w.paths()).toEqual(['/while-away', '/after-rename'])
    w.sources.close(); await Bun.sleep(250); w.store.close()
  })
  test('a line without an end does not fill the memory', async () => {
    const f = folder(), log = join(f, 'access.log'); writeFileSync(log, '')
    const w = setup(log, join(f, 'x.db'))
    for (let i = 0; i < 5; i++) { appendFileSync(log, 'x'.repeat(3_000_000)); await Bun.sleep(50) }
    appendFileSync(log, '\n'); write(log, '/next'); await until(() => w.got.length >= 1); expect(w.paths()).toEqual(['/next'])
    expect(existsSync(log)).toBe(true)
    w.sources.close(); await Bun.sleep(250); w.store.close()
  })
})

test('the journal: a login whose service is unknown counts only if root wrote it', async () => {
  const folder = mkdtempSync(join(tmpdir(), 'lazysec-journal-')), file = join(folder, 'journalctl'), store = new Store(':memory:'), ssh = loadAll(MODULES).find(m => m.name === 'ssh')!, engine = new Engine([ssh], store), got: string[] = []
  const line = (user: string, more: object) => JSON.stringify({ __CURSOR: 'c', __REALTIME_TIMESTAMP: String(Date.now() * 1000), SYSLOG_IDENTIFIER: 'sshd', MESSAGE: `Invalid user ${user} from 192.0.2.7 port 1`, ...more })
  const lines = [line('normal', { _SYSTEMD_UNIT: 'ssh.service', _UID: '0' }), line('lost', { _UID: '0' }), line('forged', { _UID: '1000' }), line('nobody', {}), line('elsewhere', { _SYSTEMD_UNIT: 'cron.service', _UID: '0' })]
  writeFileSync(file, `#!/bin/sh\ncase "$*" in *--follow*) cat <<'X'\n${lines.join('\n')}\nX\nsleep 5;; esac\n`, { mode: 0o755 })
  const j = new JournalSource(ssh.sources.find(s => s.type === 'journal')! as any, ssh, engine, e => got.push(...e.map(x => x.fields.user!)), file)
  for (let i = 0; i < 100 && got.length < 2; i++) await Bun.sleep(20)
  j.close(); store.close(); rmSync(folder, { recursive: true }); expect(got).toEqual(['normal', 'lost'])
})
