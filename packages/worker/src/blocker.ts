/** Carries out what the engine decided, and undoes it where needed. The database says who is blocked; the firewall follows. */
import { promises as dns } from 'node:dns'
import { FOREVER, type Decision } from '@lazysec/api'
import { SEARCH_ENGINE, type Engine } from './engine.ts'
import type { Firewall } from './firewall.ts'
import { address, network, overlap, range, type Net } from './ip.ts'
import type { Store } from './store.ts'

const CRAWLERS = /\.(googlebot\.com|google\.com|search\.msn\.com|applebot\.apple\.com|yandex\.(com|net|ru))$/
type Names = { reverse(ip: string): Promise<string[]>; forward(name: string): Promise<string[]> }
const DNS: Names = {
  reverse: ip => dns.reverse(ip),
  forward: async name => (await Promise.allSettled([dns.resolve4(name), dns.resolve6(name)])).flatMap(r => r.status === 'fulfilled' ? r.value : []),
}
/** A search engine says who it is in DNS, and the name has to lead back to the address. Anyone can claim only the first half. */
export async function crawler(ip: string, names = DNS): Promise<string | undefined> {
  const wait = <T>(p: Promise<T>) => Promise.race([p, Bun.sleep(5000).then(() => { throw new Error('too slow') })])
  try {
    for (const name of (await wait(names.reverse(ip))).slice(0, 3)) {
      const plain = name.toLowerCase().replace(/\.$/, '')
      if (CRAWLERS.test(plain) && (await wait(names.forward(plain))).some(a => address(a) === ip)) return plain
    }
  } catch { /* no name */ }
}

/** Ends blocks that touch any of these networks. */
export function undo(store: Store, nets: Net[] | 'all', why: string, now: number): string[] {
  const ended = store.blocks(now).filter(b => nets === 'all' || nets.some(n => overlap(n, network(b.ip)!)))
  store.together(() => { for (const b of ended) store.endDecision(b.id, 'undone', why, now) })
  return ended.map(b => b.ip)
}

export class Blocker {
  private timer: ReturnType<typeof setInterval>
  constructor(private engine: Engine, private store: Store, readonly firewall: Firewall, private find: (ip: string) => Promise<string | undefined> = crawler, keep = false) {
    if (!this.on && !keep) undo(store, 'all', 'blocking was turned off', Date.now())
    engine.decided = d => void this.decided(d)
    this.timer = setInterval(() => void this.sync(), 15000)
  }
  /** Called for a block that stands: the visitor is not a search engine. */
  confirmed: ((d: Decision & { address: string }) => void) | undefined
  /** Addresses from a list, which are blocked too. */
  worst: (() => { stamp: string; ips: string[] }) | undefined
  get on() { return this.engine.mode === 'block' }
  private list = () => { const now = Date.now(); return this.store.blocks(now).map(b => ({ ip: b.ip, seconds: (b.until - now) / 1000 })) }

  /** When only watching, a table left from before is taken away. */
  async sync() { if (this.on) await this.firewall.sync(this.list, this.worst); else if (this.firewall.state !== 'off' || !this.looked) { this.looked = true; await this.firewall.clear(); this.firewall.state = 'off' } }
  private looked = false

  /** Blocks at once; a search engine is let in again as soon as DNS proves it, so a slow answer cannot delay a block. */
  private async decided(d: Decision & { address: string }) {
    if (d.state === 'blocked') void this.firewall.add({ ip: d.ip, seconds: (d.until - Date.now()) / 1000 })
    if (this.toFind.length >= 1000) return
    this.toFind.push(d)
    if (this.finding < 10) { this.finding++; while (this.toFind.length) await this.look(this.toFind.shift()!); this.finding-- }
  }
  /** Ten lookups at a time, so a flood of attackers does not become a flood of DNS questions. */
  private toFind: (Decision & { address: string })[] = []
  private finding = 0
  private async look(d: Decision & { address: string }) {
    const name = await this.find(d.address).catch(() => undefined)
    if (!name) return this.confirmed?.(d)
    this.store.endDecision(d.id, 'spared', `${SEARCH_ENGINE}${name}`, d.until)
    if (d.state === 'blocked') await this.firewall.remove(d.ip)
  }
  async block(ip: string, hours: number, reason: string, by: string, forever = false) {
    const now = Date.now(), until = forever ? FOREVER : now + hours * 3600000
    this.store.together(() => {
      for (const b of this.store.blocks(now)) if (b.ip === ip) this.store.endDecision(b.id, 'blocked', b.why, now)
      this.store.addDecision({ ip, at: now, until, rule: 'by-hand', reason: reason || 'Blocked by hand', state: 'blocked', why: `by ${by}` })
    })
    return this.firewall.add({ ip, seconds: (until - now) / 1000 })
  }
  async unblock(nets: Net[], why: string) {
    const ips = undo(this.store, nets, why, Date.now())
    for (const net of new Set(ips.map(range))) if (this.store.endRange(net, Date.now())) this.engine.ranges.delete(net) // otherwise one more mistake would block it again
    for (const ip of ips) { this.engine.forget(ip); if (this.on) await this.firewall.remove(ip) }
    return ips
  }
  close() { clearInterval(this.timer); this.engine.decided = undefined }
}
