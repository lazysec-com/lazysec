/** Blocks addresses in lazysec's own nftables table. Other firewall rules are never read or changed. */
import { existsSync } from 'node:fs'
import { address, network } from './ip.ts'

export type Block = { ip: string; seconds: number }
const TABLE = 'inet lazysec'

/** IPv4 addresses, and IPv6 as the /64 one connection gets. Everything else is refused before it can become part of a command. */
function element({ ip, seconds }: Block): { set: string; text: string; value: string } {
  const net = network(ip), one = address(ip.split('/')[0]!)
  if (!net || !one || (net.v === 4 ? net.from !== net.to : net.to - net.from !== (1n << 64n) - 1n)) throw new Error(`Cannot block ${ip}`)
  return { set: net.v === 4 ? 'blocked4' : 'blocked6', value: one, text: `${one} timeout ${Math.max(1, Math.min(Math.floor(seconds), 400 * 86400))}s` }
}

/** The whole table, replaced in one step: there is no moment without it. */
export function table(blocks: Block[], port: number): string {
  const of = (set: string) => { const list = blocks.map(element).filter(e => e.set === set).map(e => e.text); return list.length ? `elements = { ${list.join(', ')} }` : '' }
  return `add table ${TABLE}
delete table ${TABLE}
table ${TABLE} {
  set blocked4 { type ipv4_addr; flags timeout; size 100000; ${of('blocked4')} }
  set blocked6 { type ipv6_addr; flags timeout; size 100000; ${of('blocked6')} }
  chain incoming {
    # Before Docker's own rules (-100), which would otherwise pass its published ports around this one.
    type filter hook prerouting priority -150; policy accept;
    iif "lo" accept
    iifname "tailscale*" accept
    ip daddr 100.64.0.0/10 tcp dport ${port} drop comment "lazysec API: only through Tailscale"
    ip saddr @blocked4 counter drop
    ip6 saddr & ffff:ffff:ffff:ffff:: @blocked6 counter drop
  }
}
`
}

export class Firewall {
  state: 'on' | 'off' | 'problem' = 'off'
  text = ''
  /** The first time it is always written anew: the port or the rules may have changed since. */
  private written = false
  private busy: Promise<unknown> = Promise.resolve()
  constructor(readonly port: number, private program = ['/usr/sbin/nft', '/sbin/nft', '/usr/bin/nft'].find(existsSync)) {}

  private async nft(args: string[], input = ''): Promise<string> {
    if (!this.program) throw new Error('nftables is not installed (package nftables)')
    const p = Bun.spawn([this.program, ...args], { stdin: new Blob([input]), stdout: 'pipe', stderr: 'pipe', env: { PATH: '/usr/sbin:/usr/bin:/sbin:/bin', LANG: 'C' } })
    const timer = setTimeout(() => p.kill(9), 20000)
    const [out, problem, code] = await Promise.all([new Response(p.stdout).text(), new Response(p.stderr).text(), p.exited])
    clearTimeout(timer)
    if (code) throw new Error(problem.trim().split('\n')[0]?.slice(0, 200) || `nft ended with ${code}`)
    return out
  }
  /** One change after the other. */
  private next<T>(work: () => Promise<T>): Promise<T> {
    const done = this.busy.then(work)
    this.busy = done.catch(() => {})
    return done
  }
  private async tell(work: () => Promise<void>): Promise<boolean> {
    try { await this.next(work); if (this.state === 'problem') console.log('The firewall works again'); this.state = 'on'; this.text = ''; return true } catch (e) {
      const text = (e as Error).message
      if (text !== this.text) console.error(`Firewall: ${text}`)
      this.state = 'problem'; this.text = text
      return false
    }
  }

  private async current(): Promise<Set<string> | undefined> {
    let all: { nftables: Record<string, any>[] }
    try { all = JSON.parse(await this.nft(['-j', 'list', 'table', ...TABLE.split(' ')])) } catch (e) { if (/No such file|does not exist/.test((e as Error).message)) return; throw e }
    if (!all.nftables.some(x => x.chain?.name === 'incoming') || all.nftables.filter(x => x.rule).length !== 5) return
    return new Set(all.nftables.filter(x => x.set).flatMap(x => x.set.elem ?? []).map(e => address(String(e.elem?.val ?? e)) ?? ''))
  }
  /** Makes the firewall equal to the list, also after a restart or when another program emptied it. */
  sync(list: () => Block[]) {
    return this.tell(async () => {
      const now = this.written ? await this.current() : undefined, want = list(), names = new Set(want.map(b => element(b).value))
      if (now && now.size === names.size && [...now].every(x => names.has(x))) return
      await this.nft(['-f', '-'], table(want, this.port))
      this.written = true
    })
  }
  /** In a flood, all blocks that come in while nft is busy go into the next call together. */
  private waiting: { list: Map<string, string>; done: Promise<boolean> } | undefined
  add(b: Block): Promise<boolean> {
    const e = element(b), set = `element ${TABLE} ${e.set}`
    // Added, removed and added: this also changes the time of an address that is there already.
    const text = `add ${set} { ${e.value} }\ndelete ${set} { ${e.value} }\nadd ${set} { ${e.text} }\n`
    if (this.waiting) { this.waiting.list.set(e.value, text); return this.waiting.done }
    const list = new Map([[e.value, text]])
    const done = this.tell(async () => { if (this.waiting?.list === list) this.waiting = undefined; await this.nft(['-f', '-'], [...list.values()].join('')) })
    this.waiting = { list, done }
    return done
  }
  remove(ip: string) {
    this.waiting = undefined // a later block of the same address must come after this
    const e = element({ ip, seconds: 1 }), set = `element ${TABLE} ${e.set}`
    return this.tell(async () => { await this.nft(['-f', '-'], `add ${set} { ${e.value} }\ndelete ${set} { ${e.value} }\n`) })
  }
  /** Takes the whole table away. True if there is none left. */
  async clear(): Promise<boolean> {
    try { await this.next(() => this.nft(['-f', '-'], `add table ${TABLE}\ndelete table ${TABLE}\n`)); return true } catch (e) { this.text = (e as Error).message; return !this.program }
  }
}
