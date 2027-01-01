import { afterAll, describe, expect, test } from 'bun:test'
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { decide, newer, readRelease, verify, type Release } from '../src/release.ts'
import { withSetting } from '../src/setup.ts'

const f = mkdtempSync(join(tmpdir(), 'lazysec-')), HOUR = 3600000, NOW = Date.UTC(2027, 0, 5)
afterAll(() => rmSync(f, { recursive: true, force: true }))
const good = `lazysec-release 1\nversion 1.2.3\ndate 2027-01-04T10:00:00Z\nurgent no\n${'a'.repeat(64)}  lazysec-worker-linux-x64.tar.gz\n`

describe('releases', () => {
  test('which version is newer', () => {
    for (const [a, b] of [['1.0.0', '0.9.9'], ['0.10.0', '0.9.0'], ['1.2.4', '1.2.3']]) { expect(newer(a!, b!)).toBe(true); expect(newer(b!, a!)).toBe(false) }
    expect(newer('1.2.3', '1.2.3')).toBe(false); for (const bad of ['1.2', '1.2.3-x', '01.2.3', '', '1.2.3\n', '9999999.0.0']) expect(() => newer(bad, '1.0.0')).toThrow()
  })
  test('the list is read strictly', () => {
    expect(readRelease(good)).toMatchObject({ version: '1.2.3', urgent: false }); expect(readRelease(good).files.size).toBe(1)
    for (const bad of ['', good.slice(0, -1), good + 'x\n', good + good.split('\n')[4] + '\n', good.replace('1.2.3', '../x'), good.replace('urgent no', 'urgent maybe'), good.replace('lazysec-worker-', '../'), good.replace('01-04', '13-40'), good.replaceAll('\n', '\r\n'), good.replace('release 1', 'release 2')]) expect(() => readRelease(bad), bad).toThrow()
  })
  test('when it is installed', () => {
    const r = (o: Partial<Release> = {}): Release => ({ version: '1.1.0', date: NOW - 23 * HOUR, urgent: false, files: new Map(), ...o })
    expect(decide(r(), '1.0.0', 'on', false, null, NOW)).toBe('waiting'); expect(decide(r({ date: NOW - 24 * HOUR }), '1.0.0', 'on', false, null, NOW)).toBe('install')
    expect(decide(r({ urgent: true }), '1.0.0', 'on', false, null, NOW)).toBe('install'); expect(decide(r(), '1.0.0', 'early', false, null, NOW)).toBe('install'); expect(decide(r(), '1.0.0', 'on', true, '1.1.0', NOW)).toBe('install')
    expect(decide(r({ urgent: true }), '1.0.0', 'early', false, '1.1.0', NOW)).toBe('failed'); for (const have of ['1.1.0', '1.1.1', '2.0.0']) expect(decide(r({ urgent: true }), have, 'early', true, null, NOW)).toBe('newest')
  })
  test('the signature must fit the key, the text and the purpose', async () => {
    const gen = (n: string) => { Bun.spawnSync(['ssh-keygen', '-q', '-t', 'ed25519', '-N', '', '-f', join(f, n)]); return readFileSync(join(f, `${n}.pub`), 'utf8').split(' ').slice(0, 2).join(' ') }
    const signers = `lazysec namespaces="lazysec-release" ${gen('a')}\n`; gen('b'); writeFileSync(join(f, 't'), good)
    const sign = (key: string, purpose: string) => { rmSync(join(f, 't.sig'), { force: true }); Bun.spawnSync(['ssh-keygen', '-q', '-Y', 'sign', '-f', join(f, key), '-n', purpose, join(f, 't')]); return readFileSync(join(f, 't.sig')) }
    const text = Buffer.from(good), right = sign('a', 'lazysec-release')
    await verify(text, right, f, signers)
    await verify(text, sign('a', 'lazysec-modules'), f, signers.replace('release"', 'release,lazysec-modules"'), 'lazysec-modules'); expect(() => readRelease(good, 'lazysec-modules')).toThrow()
    for (const [t, s, k] of [[text, sign('b', 'lazysec-release'), signers], [text, sign('a', 'file'), signers], [Buffer.from(good + ' '), right, signers], [text, Buffer.from('x'), signers], [text, right, '']] as const) expect(verify(t, s, f, k)).rejects.toThrow('not valid')
  })
  test('changing a setting leaves the rest alone', () => {
    expect(withSetting('', 'updates', '"on"')).toBe('updates = "on"\n'); expect(withSetting('# updates = x\nname = "a"', 'updates', '"on"')).toBe('# updates = x\nname = "a"\nupdates = "on"\n')
    expect(withSetting('# hi\nblocking = true # $& note\nport = 9\n', 'blocking', 'false')).toBe('# hi\nblocking = false\nport = 9\n')
  })
})
