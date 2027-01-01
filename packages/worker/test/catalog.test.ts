import { afterAll, describe, expect, test } from 'bun:test'
import { appendFileSync, cpSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import type { Event } from '@lazysec/api'
import { Catalog, found } from '../src/catalog.ts'
import { Engine } from '../src/engine.ts'
import { loadAll, loadModule, type Module } from '../src/modules.ts'
import { Sources } from '../src/sources.ts'
import { Store } from '../src/store.ts'

const MODULES = process.env.LAZYSEC_MODULES ?? join(import.meta.dir, '../../../../lazysec-modules'), temp = mkdtempSync(join(tmpdir(), 'lazysec-')), all = loadAll(MODULES)
afterAll(() => rmSync(temp, { recursive: true, force: true }))
const only = (...names: string[]) => (m: Module) => names.includes(m.name) ? 'seen' : ''
const states = (c: Catalog) => Object.fromEntries(c.list(Date.now()).map(m => [m.name, m.state]))
const own = (name: string, change = (t: string) => t) => { const f = join(temp, 'own', name); mkdirSync(f, { recursive: true }); for (const x of ['module.toml', 'rules.toml']) writeFileSync(join(f, x), change(readFileSync(join(MODULES, 'nginx', x), 'utf8').replace('name = "nginx"', `name = "${name}"`).replaceAll('"web-', `"${name}-`))) }

describe('which modules are on', () => {
  test('the first start takes what is found; what comes later is only suggested', () => {
    const store = new Store(':memory:'), first = new Catalog(MODULES, '/none', store, undefined, only('ssh'))
    expect(states(first)).toEqual({ nginx: 'missing', ssh: 'on' })
    const later = new Catalog(MODULES, '/none', store, undefined, only('ssh', 'nginx')); expect(states(later)).toEqual({ nginx: 'suggested', ssh: 'on' }); expect(later.active().map(m => m.name)).toEqual(['ssh'])
    expect(later.switch('nginx', true, 'mac', 1)).toBe(true); expect(later.switch('nginx', true, 'mac', 1)).toBe(false); later.switch('ssh', false, 'mac', 2)
    expect(states(new Catalog(MODULES, '/none', store, undefined, only('ssh', 'nginx')))).toEqual({ nginx: 'on', ssh: 'off' }); expect(store.changes().map(c => c.what)).toEqual(['module ssh switched off', 'module nginx switched on'])
    expect(() => later.switch('other', true, 'mac', 1)).toThrow('no module')
  })
  test('config.toml decides if it names them', () => {
    const c = new Catalog(MODULES, '/none', new Store(':memory:'), ['ssh'], only('nginx')); expect(states(c)).toEqual({ nginx: 'off', ssh: 'on' }); expect(() => c.switch('nginx', true, 'mac', 1)).toThrow('config.toml')
    expect(() => new Catalog(MODULES, '/none', new Store(':memory:'), ['other'])).toThrow('no module')
  })
  test('found: a running service, then a program, then a log', () => {
    const m = { ...all[0]!, detect: { services: ['x.service'], files: [join(temp, 'program')], on: true }, sources: [{ type: 'file' as const, paths: [join(temp, 'x.log')] }] }
    expect(found(m, [temp])).toBe(''); writeFileSync(join(temp, 'x.log'), ''); expect(found(m, [temp])).toContain('x.log'); writeFileSync(join(temp, 'program'), ''); expect(found(m, [temp])).toContain('program is there')
    mkdirSync(join(temp, 'x.service')); expect(found(m, [temp])).toBe('x is running')
  })
})
describe('modules of the owner', () => {
  test('they start switched off and only watch; a mistake in one does not stop the others', () => {
    own('shop'); own('bad', t => t.replace('format = 1', 'format = 9')); own('copy', t => t.replaceAll('"copy-', '"web-')); own('evil', t => t.replace('"/var/log/nginx/*access*.log"', '"/etc/shadow"'))
    const c = new Catalog(MODULES, join(temp, 'own'), new Store(':memory:'), undefined, () => 'seen')
    expect(states(c)).toEqual({ nginx: 'on', ssh: 'on', shop: 'suggested', bad: 'broken', copy: 'broken', evil: 'broken' }); expect(c.broken.find(b => b.name === 'copy')!.text).toContain('another module')
    const shop = c.modules.find(m => m.name === 'shop')!; expect(shop.rules.length).toBeGreaterThan(5); expect(shop.rules.some(r => r.action === 'block')).toBe(false); expect(all[0]!.rules.some(r => r.action === 'block')).toBe(true)
  })
  test('detection reads only names in known places', () => {
    const f = join(temp, 'detect'); cpSync(join(MODULES, 'ssh'), f, { recursive: true }); const good = readFileSync(join(f, 'module.toml'), 'utf8')
    for (const [a, b] of [['"/usr/sbin/sshd"', '"/home/x/.ssh/id"'], ['"/usr/sbin/sshd"', '"/etc/../root/x"'], ['"ssh.service"', '"../x.service"'], ['default = "on"', 'default = "yes"'], ['default = "on"', 'command = "id"']] as const) { writeFileSync(join(f, 'module.toml'), good.replace(a, b)); expect(() => loadModule(f), b).toThrow() }
  })
})
test('switching off stops reading at once; what happened meanwhile is not read later', async () => {
  const log = join(temp, 'access.log'), line = (p: string) => appendFileSync(log, `198.51.100.1 - - [01/Jan/2027:10:00:00 +0000] "GET ${p} HTTP/1.1" 404 9 "-" "-"\n`); writeFileSync(log, '')
  const m: Module = { ...all.find(x => x.name === 'nginx')!, sources: [{ type: 'file', paths: [log] }] }, store = new Store(':memory:'), e = new Engine([m], store), got: Event[] = [], s = new Sources(e, x => got.push(...x)), paths = () => got.map(x => x.fields.path)
  const until = async (n: number) => { for (let i = 0; i < 100 && got.length < n; i++) await Bun.sleep(20) }
  line('/one'); await until(1); e.use([]); s.use(); expect(s.states()).toHaveLength(0); expect(e.listRules(1)).toHaveLength(0); line('/while-off'); await Bun.sleep(300)
  e.use([m]); s.use(); line('/two'); await until(2); await Bun.sleep(250); expect(paths()).toEqual(['/one', '/two']); s.close(); store.close()
})
test('after an update to 0.5 the journal goes on where it was, once', () => {
  const store = new Store(':memory:'), units = all.find(m => m.name === 'ssh')!.sources.flatMap(s => s.type === 'journal' ? s.units : []).join(', '), old = `journal: ${units}`
  store.setPosition(old, '--after-cursor=x'); store.setPosition(`before ${old}`, 'done'); new Catalog(MODULES, '/none', store, undefined, only('ssh'))
  expect([store.position(`ssh ${old}`), store.position(`before ssh ${old}`), store.position(old)]).toEqual(['--after-cursor=x', 'done', '--after-cursor=x']) // an older worker can still use its own
  store.dropPosition(`ssh ${old}`); new Catalog(MODULES, '/none', store, undefined, only('ssh')); expect(store.position(`ssh ${old}`)).toBeUndefined()
})
