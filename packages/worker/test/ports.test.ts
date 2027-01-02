import { describe, expect, test } from 'bun:test'
import { Ports, portsTable, publicLinks, serviceOf, socket, TRIAL, type Look, type Socket } from '../src/ports.ts'
import { Store } from '../src/store.ts'

const sock = (port: number, service = '', more: Partial<Socket> = {}): Socket => ({ port, udp: false, address: '0.0.0.0', service, ...more })
/** A stand-in for nft: remembers what was loaded. */
const make = (more: Partial<Look> = {}) => {
  const store = new Store(':memory:'), loaded: string[] = [], it = { broken: '', links: new Map([['eth0', ['203.0.113.1']]]) }
  const sockets = [sock(22, 'ssh'), sock(80, 'nginx'), sock(10250, 'k3s'), sock(58961, 'webmin'), sock(41641, 'tailscaled', { udp: true }), sock(3478, 'tailscaled', { udp: true }), sock(5001, 'app', { address: '127.0.0.1' }), sock(5002, 'app', { address: '203.0.113.1' }), sock(5003, 'app', { address: '100.64.0.5' })]
  const ports = new Ports(store, { links: () => it.links, sockets: async () => sockets, tunnels: async () => [51820], tailscale: () => true, ...more }, async (args, input) => { if (it.broken) throw new Error(it.broken); if (args[0] === '-f') { loaded.push(input!); return '' } throw new Error('No such file or directory') })
  return { store, ports, loaded, it, facts: async (now = 1000) => (await ports.facts(now)).list }
}

describe('private ports', () => {
  test('shows what the internet can reach, with its service, and what must stay open', async () => {
    const { facts } = make(), list = await facts()
    expect(list.map(p => p.port)).toEqual([22, 80, 3478, 5002, 10250, 41641, 58961])
    expect(list.find(p => p.port === 58961)).toMatchObject({ service: 'webmin', what: 'Webmin', fixed: '', private: false }); expect(list.find(p => p.port === 10250)!.what).toBe('Kubernetes node control')
    expect(list.filter(p => p.fixed).map(p => p.port)).toEqual([80, 3478, 41641])
  })
  test('websites, DHCP and tunnels can never be closed, also if one is hidden between others', async () => {
    const { ports, loaded } = make()
    for (const p of [80, 443, 68, 546, 41641, 3478, 51820]) { expect(await ports.change([p], true, 'me', 1000)).toContain('must stay open'); expect(await ports.change([10250, p], true, 'me', 1000)).toContain('must stay open') }
    for (const p of [0, 65536, 1.5, -1, NaN]) expect(await ports.change([p], true, 'me', 1000)).toContain('number')
    expect(ports.closed).toEqual([]); await ports.sync(1000); expect(loaded.join()).not.toContain('chain')
  })
  test('a new one is on trial: nobody confirms it, so it opens again; a confirmed one stays', async () => {
    const { ports, loaded, store } = make()
    expect(await ports.change([10250], true, 'me', 1000)).toBe(''); expect(await ports.sync(1000)).toBe(''); expect(loaded.at(-1)).toContain('10250 timeout 600s')
    expect(ports.confirm('me', 2000)).toBe(''); await ports.sync(2000); expect(loaded.at(-1)).toContain('elements = { 10250 }')
    await ports.change([58961, 5002], true, 'me', 3000); await ports.sync(4000); expect(loaded.at(-1)).toContain('5002 timeout 599s'); expect(loaded.at(-1)).toMatch(/[ ,]10250,/)
    expect((await ports.facts(4000)).until).toBe(3000 + TRIAL); expect((await ports.facts(4000)).list.filter(p => p.trial).map(p => p.port)).toEqual([5002, 58961])
    await ports.sync(3000 + TRIAL); expect(ports.closed).toEqual([10250]); expect(loaded.at(-1)).toContain('elements = { 10250 }'); expect(store.changes()[0]!.what).toContain('nobody confirmed')
    expect(ports.confirm('me', 3000 + TRIAL)).toContain('Nothing waits')
  })
  test('opening one on trial ends its trial, and leaves the others as they are', async () => {
    const { ports, loaded } = make()
    await ports.change([10250], true, 'me', 1000); ports.confirm('me', 1000); await ports.change([5002], true, 'me', 2000); expect(await ports.change([5002], false, 'me', 3000)).toBe('')
    expect((await ports.facts(3000)).until).toBe(0); await ports.sync(2000 + TRIAL); expect(ports.closed).toEqual([10250])
    await ports.change([10250], false, 'me', 9000); await ports.sync(9000); expect(ports.closed).toEqual([]); expect(loaded.at(-1)).not.toContain('chain'); const n = loaded.length; await ports.sync(99000); expect(loaded.length).toBe(n)
  })
  test('only addresses with the mark get in, and a new address of a host name is followed', async () => {
    const { ports, store, loaded } = make({ tailscale: () => false })
    store.allow('203.0.113.7', 'payment', 'me', 1); expect(await ports.change([10250], true, 'me', 1000)).toContain('Nobody could reach it')
    store.allow('198.51.100.0/24', 'office', 'me', 1); store.allow('198.51.100.9', 'one of them', 'me', 1); store.allowName('home.example.com', 'home', 'me', 1)
    for (const a of store.allowed()) if (a.name !== 'payment') store.mayOpen('allowed', a.id, true); const id = store.names()[0]!.id; store.mayOpen('names', id, true); store.foundName(id, ['192.0.2.8', '2001:db8:1:2::3'], 1, 1, '')
    expect(await ports.change([10250], true, 'me', 1000)).toBe(''); await ports.sync(1000)
    const set = loaded.at(-1)!; expect(set).toContain('198.51.100.0/24'); expect(set).toContain('192.0.2.8'); expect(set).toContain('2001:db8:1:2::/64'); expect(set).not.toContain('198.51.100.9'); expect(set).not.toContain('203.0.113.7')
    store.foundName(id, ['192.0.2.9'], 2, 2, ''); await ports.sync(2000); expect(loaded.at(-1)).toContain('192.0.2.9'); expect(loaded.at(-1)).not.toContain('192.0.2.8')
  })
  test('another program that empties the firewall does not open them for long; without a network, what is there stays', async () => {
    const { ports, loaded, it } = make(); await ports.change([10250], true, 'me', 1000); ports.confirm('me', 1000); await ports.sync(1000); const n = loaded.length
    await ports.sync(6000); expect(loaded.length).toBe(n); await ports.sync(17000); expect(loaded.length).toBe(n + 1)
    it.links = new Map(); expect(await ports.sync(40000)).toBe(''); expect(loaded.length).toBe(n + 1)
    it.links = new Map([['eth1', []]]); it.broken = 'made up'; expect(await ports.sync(50000)).toBe('made up'); expect((await ports.facts(50000)).state).toBe('problem'); it.broken = ''; expect(await ports.sync(50001)).toBe(''); expect(loaded.at(-1)).toContain('"eth1"')
  })
  test('nothing strange can become part of the firewall', () => {
    expect(() => portsTable(new Map([[22, 0]]), [], ['eth0" } accept; #'])).toThrow(); expect(() => portsTable(new Map([[70000, 0]]), [], ['eth0'])).toThrow()
  })
})
test('interfaces to the internet: with a default route or a public address, never a tunnel or the network of containers', () => {
  const a = (address: string) => [{ address }] as any, v4 = 'Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\neth0\t00000000\t010011AC\t0003\t0\t0\t0\t00000000\t0\t0\t0\n', v6 = `${'0'.repeat(32)} 00 ${'0'.repeat(32)} 00 ${'0'.repeat(32)} ffffffff 1 0 200200 lo\n${'0'.repeat(32)} 00 ${'0'.repeat(32)} 00 ${'0'.repeat(32)} 400 1 0 3 eth6\n`
  expect([...publicLinks({ lo: a('127.0.0.1'), eth0: a('10.0.0.5'), eth6: a('fe80::1%eth6'), ens9: a('203.0.113.9'), inner: a('192.168.1.2'), tailscale0: a('100.64.0.5'), wg0: a('203.0.113.80'), docker0: a('2001:db8::1') }, v4, v6).keys()].sort()).toEqual(['ens9', 'eth0', 'eth6'])
})
test('sockets and their services', () => {
  expect(socket('tcp LISTEN 0 128 0.0.0.0:58961 0.0.0.0:* cgroup:/system.slice/webmin.service')).toEqual(sock(58961, 'webmin'))
  expect(socket('tcp   LISTEN 0 4096 *:10250 *:* cgroup:/system.slice/k3s.service')).toEqual(sock(10250, 'k3s', { address: '::' }))
  expect(socket('udp UNCONN 0 0 127.0.0.53%lo:53 0.0.0.0:*')).toMatchObject({ address: '127.0.0.1', udp: true }); expect(socket('udp UNCONN 0 0 [fe80::1]%eth0:546 [::]:* cgroup:unreachable:1f')).toMatchObject({ port: 546, address: 'fe80::1', service: '' }); expect(socket('')).toBeUndefined()
  expect(serviceOf('/system.slice/docker-0a1b.scope')).toBe('a container'); expect(serviceOf('/kubepods.slice/x/cri-containerd-1.scope')).toBe('a container of Kubernetes'); expect(serviceOf('/user.slice/user-0.slice/session-1.scope')).toBe('a program started by a user'); expect(serviceOf('/init.scope')).toBe('')
})
