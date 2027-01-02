/** Private ports: closed on the network interfaces that lead to the internet, except for addresses that the owner chose. In a firewall table of its own, so it also works on a server that only watches. */
import { existsSync, readFileSync, readdirSync } from 'node:fs'
import { networkInterfaces } from 'node:os'
import type { Ports as Facts } from '@lazysec/api'
import { NFT, nft } from './firewall.ts'
import { INTERNAL, address, inside, network, visitor } from './ip.ts'
import { cidr, MOST } from './nginx-exchange.ts'
import type { Store } from './store.ts'

export const PORTS_TABLE = 'inet lazysec_ports'
/** So long a newly closed port waits for a confirmation. Then it opens again by itself, so that a mistake locks nobody out. */
export const TRIAL = 10 * 60000
const WEBSITES = [80, 443], DHCP = [68, 546], TAILSCALE_PORT = 41641
/** What should rarely be open to everybody. */
const KNOWN: Record<number, string> = {
  2375: 'Docker control', 2376: 'Docker control', 2379: 'the database of Kubernetes', 3306: 'MySQL', 5432: 'PostgreSQL', 5984: 'CouchDB', 6379: 'Redis', 6443: 'Kubernetes control', 8006: 'Proxmox', 9200: 'Elasticsearch',
  10000: 'Webmin', 10250: 'Kubernetes node control', 11211: 'Memcached', 27017: 'MongoDB',
}
const PROGRAMS: Record<string, string> = { webmin: 'Webmin', usermin: 'Usermin', cockpit: 'Cockpit', mysql: 'MySQL', mariadb: 'MariaDB', mongod: 'MongoDB', 'redis-server': 'Redis' }

export type Socket = { port: number; udp: boolean; address: string; service: string }
/** What this needs to know about the server. Tests give their own. */
export type Look = { links: () => Map<string, string[]>; sockets: () => Promise<Socket[]>; tunnels: () => Promise<number[]>; tailscale: () => boolean }

const plain = (file: string) => { try { return readFileSync(file, 'utf8') } catch { return '' } }
/** Interfaces with a way to the internet, and their addresses. Never a tunnel, and not the inner networks of containers. */
export function publicLinks(all = networkInterfaces(), v4 = plain('/proc/net/route'), v6 = plain('/proc/net/ipv6_route')): Map<string, string[]> {
  const routed = new Set<string>(), out = new Map<string, string[]>()
  for (const w of v4.split('\n').map(l => l.trim().split(/\s+/))) if (w[1] === '00000000' && w[7] === '00000000') routed.add(w[0]!)
  for (const w of v6.split('\n').map(l => l.trim().split(/\s+/))) if (/^0{32}$/.test(w[0]!) && w[1] === '00') routed.add(w.at(-1)!)
  for (const name of new Set([...routed, ...Object.keys(all)])) {
    if (!/^[A-Za-z0-9_.:@-]{1,15}$/.test(name) || /^(lo$|tailscale|wg)/.test(name)) continue
    const own = (all[name] ?? []).map(a => address(a.address.split('%')[0]!)).filter(a => a !== undefined)
    if (routed.has(name) || (!/^(docker|br-|cni|flannel|veth|virbr|cali)/.test(name) && own.some(a => !inside(a, INTERNAL)))) out.set(name, own)
  }
  return out
}

/** The service behind a socket, from the part of the system it was started in. So nobody needs the right to look into other programs. */
export function serviceOf(group: string): string {
  if (/kubepods/.test(group)) return 'a container of Kubernetes'
  if (/\/(docker|libpod|cri-containerd)[-/]/.test(group)) return 'a container'
  if (/^\/user\.slice/.test(group)) return 'a program started by a user'
  const last = group.split('/').at(-1) ?? ''
  return last.endsWith('.service') ? last.slice(0, -8).replace(/[^\x21-\x7e]/g, '').slice(0, 60) : ''
}
/** One line of "ss -H -tuln --cgroup". */
export function socket(line: string): Socket | undefined {
  const w = line.trim().split(/\s+/), m = /^(.*):([0-9]{1,5})$/.exec(w[4] ?? '')
  if (!m || !['tcp', 'udp'].includes(w[0]!)) return
  const [ip, link] = m[1]!.replace(/[[\]]/g, '').split('%')
  return { port: Number(m[2]), udp: w[0] === 'udp', address: link === 'lo' ? '127.0.0.1' : ip === '*' ? '::' : address(ip!) ?? '', service: serviceOf(/ cgroup:(\S+)/.exec(line)?.[1] ?? '') }
}
async function ask(...command: string[]): Promise<string> {
  try {
    const p = Bun.spawn(command, { stdin: 'ignore', stdout: 'pipe', stderr: 'ignore', env: { PATH: '/usr/sbin:/usr/bin:/sbin:/bin', LANG: 'C' } }), timer = setTimeout(() => p.kill(9), 10000), text = await new Response(p.stdout).text(), code = await p.exited
    clearTimeout(timer)
    return code ? '' : text
  } catch { return '' }
}
const HERE: Look = {
  links: () => publicLinks(),
  sockets: async () => (await ask('ss', '-H', '-tuln', '--cgroup') || await ask('ss', '-H', '-tuln')).split('\n').map(socket).filter(s => s !== undefined),
  /** WireGuard belongs to no service: the kernel listens itself. */
  tunnels: async () => {
    const some = (() => { try { return readdirSync('/sys/class/net').some(n => plain(`/sys/class/net/${n}/uevent`).includes('DEVTYPE=wireguard')) } catch { return false } })()
    return some ? [51820, 51821, ...(await ask('wg', 'show', 'all', 'listen-port')).split('\n').map(l => Number(l.split('\t')[1])).filter(n => n > 0)] : []
  },
  tailscale: () => Object.keys(networkInterfaces()).some(n => /^tailscale[0-9]*$/.test(n)),
}

/** Addresses that may open what is private: websites and ports. */
export function friends(store: Store): string[] {
  const nets = [...store.allowed().filter(a => a.private).map(a => cidr(a.ip)), ...store.names().filter(n => n.private).flatMap(n => n.ips.map(ip => cidr(visitor(ip))))]
  return [...new Set(nets.filter(n => n !== undefined))].slice(0, MOST.friends)
}

/** closed: ports, with the seconds left if nobody has confirmed them yet. The kernel opens those itself, also if the worker no longer runs. */
export function portsTable(closed: Map<number, number>, allowed: string[], links: string[]): string {
  const nets = allowed.map(a => ({ a, n: network(a)! })), widest = nets.filter(x => !nets.some(y => y !== x && y.n.v === x.n.v && y.n.from <= x.n.from && y.n.to >= x.n.to && (y.n.from < x.n.from || y.n.to > x.n.to)))
  const of = (v: 4 | 6) => { const l = widest.filter(x => x.n.v === v).map(x => cidr(x.a)!); return l.length ? ` elements = { ${l.join(', ')} }` : '' }
  for (const l of links) if (!/^[A-Za-z0-9_.:@-]{1,15}$/.test(l)) throw new Error('This is not the name of a network interface')
  for (const p of closed.keys()) if (!isPort(p)) throw new Error('This is not a port')
  return `add table ${PORTS_TABLE}
delete table ${PORTS_TABLE}
table ${PORTS_TABLE} {
  set allowed4 { type ipv4_addr; flags interval;${of(4)} }
  set allowed6 { type ipv6_addr; flags interval;${of(6)} }
  set closed { type inet_service; flags timeout; elements = { ${[...closed].map(([p, s]) => s ? `${p} timeout ${Math.max(1, Math.floor(s))}s` : p).join(', ')} } }
  chain strangers {
    ip saddr @allowed4 accept
    ip6 saddr @allowed6 accept
    counter drop
  }
  chain incoming {
    # Before Docker's own rules (-100), so that its published ports are covered too.
    type filter hook prerouting priority -150; policy accept;
    iifname != { ${links.map(l => `"${l}"`).join(', ')} } accept
    # Answers to connections that this server opened itself.
    ct direction reply accept
    tcp dport @closed jump strangers
    udp dport @closed jump strangers
  }
}
`
}
export const isPort = (p: unknown): p is number => Number.isInteger(p) && (p as number) >= 1 && (p as number) <= 65535

/** before: what was closed before the change that waits for a confirmation, until the time `until`. */
type State = { closed: number[]; before: number[] | null; until: number }

export class Ports {
  text = ''
  private busy: Promise<unknown> = Promise.resolve()
  private stamp = ''
  private looked = 0
  constructor(private store: Store, private at: Look = HERE, private run: ((args: string[], input?: string) => Promise<string>) | undefined = NFT ? (args, input) => nft(NFT!, args, input) : undefined) {}

  private state(): State {
    const s = this.store.settings<Partial<State>>('port').get('state') as Partial<State> | undefined, ports = (l: unknown) => Array.isArray(l) ? [...new Set(l.filter(isPort))].sort((a, b) => a - b) : []
    return { closed: ports(s?.closed), before: Array.isArray(s?.before) ? ports(s.before) : null, until: Number(s?.until) || 0 }
  }
  private save(s: State) { this.store.set('port', 'state', s.closed.length || s.before ? s : undefined) }
  get closed() { return this.state().closed }

  /** Why a port must stay open, or ''. */
  private async fixed(): Promise<(port: number, udpOf: string[]) => string> {
    const tunnels = new Set([TAILSCALE_PORT, ...await this.at.tunnels()])
    return (port, udpOf) => WEBSITES.includes(port) ? 'Websites: make them private under “Websites”' : DHCP.includes(port) ? 'DHCP: gives this server its address' : tunnels.has(port) || udpOf.some(s => /^(tailscaled|headscale|wg-quick@.*)$/.test(s)) ? 'Needed by Tailscale or WireGuard' : ''
  }
  async facts(now: number): Promise<Facts> {
    const s = this.state(), links = this.at.links(), sockets = (await this.at.sockets()).filter(x => ['0.0.0.0', '::'].includes(x.address) || [...links.values()].flat().includes(x.address)), fixed = await this.fixed()
    return {
      state: !this.run ? 'missing' : this.text ? 'problem' : 'ok', text: !this.run ? 'Closing ports needs the package nftables: sudo apt install nftables' : this.text,
      links: [...links.keys()], friends: friends(this.store).length, tailscale: this.at.tailscale(), until: s.before && s.until > now ? s.until : 0,
      list: [...new Set([...sockets.map(x => x.port), ...s.closed])].sort((a, b) => a - b).map(port => {
        const here = sockets.filter(x => x.port === port), services = [...new Set(here.map(x => x.service).filter(Boolean))], what = services.map(x => PROGRAMS[x]).find(Boolean) ?? KNOWN[port] ?? ''
        return { port, protocols: [...new Set(here.map(x => x.udp ? 'udp' : 'tcp'))].sort(), service: services.join(', '), what, fixed: fixed(port, here.filter(x => x.udp).map(x => x.service)), private: s.closed.includes(port), trial: !!s.before && s.closed.includes(port) && !s.before.includes(port) }
      }),
    }
  }

  /** Changes what is wanted; sync does it. Returns why not, or ''. */
  async change(ports: number[], close: boolean, by: string, now: number): Promise<string> {
    if (!ports.length || !ports.every(isPort)) return 'A port is a number from 1 to 65535'
    if (close) {
      const f = await this.facts(now), fixed = await this.fixed()
      if (f.state === 'missing') return f.text
      if (!f.links.length) return 'No network interface to the internet was found here'
      for (const p of ports) { const why = f.list.find(x => x.port === p)?.fixed || fixed(p, []); if (why) return `Port ${p} must stay open. ${why}` }
      if (!f.friends && !f.tailscale) return 'Nobody could reach it. First choose an address that may open what is private, under “Never blocked”'
    }
    return this.store.together(() => {
      const s = this.state(), next = close ? [...new Set([...s.closed, ...ports])] : s.closed.filter(p => !ports.includes(p))
      if (next.length === s.closed.length) return close ? '' : 'It is not private'
      if (close) this.save({ closed: next, before: s.before ?? s.closed, until: now + TRIAL })
      else { const before = s.before?.filter(p => !ports.includes(p)), waits = before && before.length !== next.length; this.save({ closed: next, before: waits ? before : null, until: waits ? s.until : 0 }) }
      this.store.changed(by, `${ports.length === 1 ? 'port' : 'ports'} ${ports.join(', ')} ${ports.length === 1 ? 'is' : 'are'} ${close ? 'private' : 'public'}`, now)
      return ''
    })
  }
  confirm(by: string, now: number): string {
    return this.store.together(() => {
      const s = this.state()
      if (!s.before || s.until <= now) return 'Nothing waits for a confirmation'
      this.save({ closed: s.closed, before: null, until: 0 }); this.store.changed(by, `kept private: ports ${s.closed.filter(p => !s.before!.includes(p)).join(', ')}`, now)
      return ''
    })
  }

  /** Makes the firewall equal to what is wanted: after a change, a restart, a new address of a host name, or if another program emptied it. Returns what is wrong. */
  sync(now: number): Promise<string> {
    const done = this.busy.then(() => this.work(now)).then(() => '', e => (e as Error).message).then(text => {
      if (text !== this.text) console[text ? 'error' : 'log'](text ? `Private ports: ${text}` : 'The private ports work again')
      return this.text = text
    })
    this.busy = done
    return done
  }
  private async work(now: number) {
    let s = this.state()
    if (s.before && s.until <= now) {
      const open = s.closed.filter(p => !s.before!.includes(p))
      this.store.together(() => { this.save({ closed: s.before!, before: null, until: 0 }); this.store.changed('the server', `public again, because nobody confirmed it: ports ${open.join(', ')}`, now) })
      s = this.state()
    }
    if (!this.run) { if (s.closed.length) throw new Error('nftables is not installed (package nftables)'); return }
    if (!s.closed.length) {
      if (this.stamp === 'none') return
      await this.run(['-f', '-'], `add table ${PORTS_TABLE}\ndelete table ${PORTS_TABLE}\n`); this.stamp = 'none'
      return
    }
    const links = [...this.at.links().keys()].sort(), allowed = friends(this.store).sort(), stamp = JSON.stringify([s, links, allowed])
    if (!links.length) { if (this.stamp) return; throw new Error('There is no network interface to the internet yet') } // while it restarts, what is there stays
    if (stamp === this.stamp) { if (now - this.looked < 15000) return; this.looked = now; if (await this.stands(s.closed)) return }
    await this.run(['-f', '-'], portsTable(new Map(s.closed.map(p => [p, s.before && !s.before.includes(p) ? (s.until - now) / 1000 : 0])), allowed, links))
    this.stamp = stamp; this.looked = now
  }
  private async stands(want: number[]): Promise<boolean> {
    const list = async (what: string) => (JSON.parse(await this.run!(['-j', 'list', ...what.split(' ')])) as { nftables: Record<string, any>[] }).nftables
    try {
      const [chain, strangers, set] = await Promise.all([list(`chain ${PORTS_TABLE} incoming`), list(`chain ${PORTS_TABLE} strangers`), list(`set ${PORTS_TABLE} closed`)]), there = new Set(set.filter(x => x.set).flatMap(x => x.set.elem ?? []).map((e: any) => Number(e.elem?.val ?? e)))
      return chain.filter(x => x.rule).length === 4 && strangers.filter(x => x.rule).length === 3 && there.size === want.length && want.every(p => there.has(p))
    } catch (e) { if (/No such file|does not exist/.test((e as Error).message)) return false; throw e }
  }
}
/** For a command on the server, before it gives up its root rights. So it also helps while the service does not run. */
export async function openNow(ports: number[]): Promise<void> { for (const p of ports) if (NFT) await nft(NFT, ['-f', '-'], `delete element ${PORTS_TABLE} closed { ${p} }\n`).catch(() => {}) }
export const portsTableExists = async () => !!NFT && existsSync(NFT) && nft(NFT, ['list', 'set', ...PORTS_TABLE.split(' '), 'closed']).then(() => true, () => false)
