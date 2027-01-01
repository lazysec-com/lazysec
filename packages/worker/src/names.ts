/** Host names whose address is never blocked, also after it changes: for example a home connection. */
import { promises as dns } from 'node:dns'
import { address, inside, INTERNAL, network, PROXIES, visitor, type Net } from './ip.ts'
import type { Store } from './store.ts'

const EVERY = 5 * 60000, AGAIN = 60000, FORGET = 7 * 86400000
const resolve = async (host: string) => (await Promise.allSettled([dns.resolve4(host), dns.resolve6(host)])).flatMap(r => r.status === 'fulfilled' ? r.value : [])

export class Names {
  private busy = false
  /** found: called with the new addresses, which must no longer be blocked. */
  constructor(private store: Store, private found: (host: string, nets: Net[]) => Promise<unknown>, private find = resolve) {}
  async look(now: number) {
    if (this.busy) return
    this.busy = true
    try {
      for (const n of this.store.names()) {
        if (n.looked > now - (n.problem ? AGAIN : EVERY)) continue
        const all = [...new Set((await Promise.race([this.find(n.host), Bun.sleep(5000).then(() => [])]).catch(() => [])).map(a => address(a)).filter(a => !!a))] as string[]
        const good = all.filter(a => !inside(a, PROXIES) && !inside(a, INTERNAL)).slice(0, 10).sort()
        if (!this.store.names().some(x => x.id === n.id)) continue // removed meanwhile
        const problem = good.length ? '' : all.length ? "It leads to Cloudflare or an internal address, not to a computer of its own" : 'DNS gives no address for it'
        // A short problem with DNS must not lock anybody out: the last address counts for another week.
        const ips = good.length ? good : n.found > now - FORGET ? n.ips : []
        this.store.foundName(n.id, ips, now, good.length ? now : n.found, problem)
        if (ips.join() === n.ips.join()) continue
        if (ips.length) this.store.changed('the server', `${n.host} is now at ${ips.join(', ')}`, now)
        await this.found(n.host, ips.map(ip => network(visitor(ip))!))
      }
    } finally { this.busy = false }
  }
}
