import { expect, test } from 'bun:test'
import { inviteProblem, isTailscale, readInvite, writeInvite } from '../src/index.ts'

const good = { name: 'web-1', address: '100.64.0.9', port: 9119, key: 'lzs_' + 'a'.repeat(43) }
test('one text holds everything, also after a line break from a terminal', () => {
  const t = writeInvite(good)
  expect(t).toMatch(/^lzc_[A-Za-z0-9_-]+$/); expect(readInvite(t)).toEqual(good); expect(readInvite(`  ${t.slice(0, 40)}\n${t.slice(40)}\n`)).toEqual(good)
  for (const bad of ['', 'lzc_', t.slice(0, -9), good.key, 'lzc_' + btoa('{"a":1}').padEnd(30, 'A')]) expect(readInvite(bad)).toBeString()
  expect(readInvite('lzc_' + btoa(JSON.stringify([2, 'future-version'])).replaceAll('=', ''))).toContain('newer')
})
test('a key is never sent to an address outside Tailscale', () => {
  for (const ip of ['100.64.0.1', '100.127.255.255']) expect(isTailscale(ip)).toBe(true)
  for (const ip of ['100.63.0.1', '100.128.0.1', '100.64.0.256', '100.064.0.1', '203.0.113.5', '100.64.0.1.example.com', '192.168.1.1', '']) expect(isTailscale(ip)).toBe(false)
  for (const address of ['203.0.113.5', 'example.com', '192.168.1.1', '169.254.169.254', 'localhost', 5]) expect(readInvite(writeInvite({ ...good, address } as any))).toContain('Tailscale')
  for (const wrong of [{ port: 80 }, { port: '9119' }, { key: 'x' }, { name: '<b>' }, { name: '' }]) expect(inviteProblem({ ...good, ...wrong })).toBeString()
})
