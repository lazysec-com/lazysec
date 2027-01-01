/** What these limits would have done with the events of the last days. Changes nothing. */
import type { Amount, Preview } from '@lazysec/api'
import { SEARCH_ENGINE, Engine } from './engine.ts'
import { visitor, type Net } from './ip.ts'
import { Store } from './store.ts'

type Facts = { ip: string; address: string; first: number; times: number; stopped: number; reason: string }
class Trial {
  private store = new Store(':memory:')
  private engine: Engine
  private until = new Map<string, number>()
  readonly out = new Map<string, Facts>()
  constructor(real: Engine, from: Store, own: () => Net[], limits: Map<string, Partial<Amount>>) {
    from.copyTo(this.store)
    for (const [id, v] of limits) this.store.set('limit', id, v)
    this.engine = new Engine(real.modules, this.store, own, 'block')
    this.engine.decided = d => {
      const f = this.out.get(d.ip) ?? { ip: d.ip, address: d.address, first: d.at, times: 0, stopped: 0, reason: d.reason }
      f.times++; this.out.set(d.ip, f); this.until.set(d.ip, d.until)
    }
  }
  step(events: (Parameters<Engine['judge']>[1])[]) {
    this.store.together(() => {
      for (const e of events) {
        const who = visitor(e.ip)
        if ((this.until.get(who) ?? 0) > e.at) { this.out.get(who)!.stopped++; continue }
        this.engine.again(e)
      }
    })
  }
  tidy(at: number) { this.engine.tidy(at) }
  close() { this.store.close() }
}

export async function preview(engine: Engine, store: Store, own: () => Net[], limits: Map<string, Partial<Amount>> | undefined, now: number, crawler: (ip: string) => Promise<string | undefined>): Promise<Preview> {
  const since = now - 7 * 86400000, trials = [new Trial(engine, store, own, new Map()), ...(limits?.size ? [new Trial(engine, store, own, limits)] : [])]
  try {
    let events = 0, first = now
    for (let after = 0; ;) {
      const some = store.events({ after, since, limit: 1000 })
      if (!events && some.length) first = some[0]!.at
      events += some.length
      for (const t of trials) { t.step(some); if (some.length) t.tidy(some.at(-1)!.at) }
      if (some.length < 1000) break
      after = some.at(-1)!.id
      await Bun.sleep(0) // logs and other requests go on in between
    }
    const [before, after = before] = trials.map(t => t.out) as [Map<string, Facts>, Map<string, Facts>?], all = new Map([...before, ...after])
    // Search engines would be let in again at once.
    const known = new Set(store.decisions(5000).filter(d => d.why.startsWith(SEARCH_ENGINE)).map(d => d.ip)), ask = [...all.values()].filter(f => !known.has(f.ip)).slice(0, 300)
    await Promise.all(Array.from({ length: 20 }, async () => { for (let f; (f = ask.pop());) if (await crawler(f.address).catch(() => undefined)) known.add(f.ip) }))
    for (const ip of known) for (const m of [all, before, after]) m.delete(ip)
    const list = [...all.values()].map(f => ({ ip: f.ip, first: f.first, times: f.times, stopped: f.stopped, passed: engine.people.passed(f.ip), reason: f.reason, change: !before.has(f.ip) ? 'new' as const : !after.has(f.ip) ? 'gone' as const : 'same' as const }))
    const order = { new: 0, gone: 1, same: 2 }
    return {
      since: first, events, total: after.size, stopped: [...after.values()].reduce((n, f) => n + f.stopped, 0), added: list.filter(f => f.change === 'new').length, gone: list.filter(f => f.change === 'gone').length,
      list: list.sort((a, b) => order[a.change] - order[b.change] || b.passed - a.passed || b.first - a.first).slice(0, 500),
    }
  } finally { for (const t of trials) t.close() }
}
