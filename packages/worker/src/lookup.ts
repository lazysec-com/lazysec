/** What this server knows about one address, without asking anybody. */
import { FOREVER, range, type Lookup } from '@lazysec/api'
import type { Abuse } from './abuse.ts'
import type { Engine } from './engine.ts'
import { INTERNAL, PROXIES, SHARED, inside, visitor } from './ip.ts'

export function lookup(engine: Engine, abuse: Abuse | undefined, ip: string, now: number): Lookup {
  const { store } = engine, who = visitor(ip), block = store.blockOf(who, now), recent = store.decisionsOf(who, now - 400 * 86400000), decisions = (block && !recent.some(d => d.id === block.id) ? [block, ...recent] : recent).slice(0, 20), listed = abuse?.has(ip) ?? false, spared = engine.protected(ip, now)
  const counts = new Map<string, number>(), { total, rules } = store.countsOf(ip)
  for (const r of rules) counts.set(r.rule, r.n)
  const r = engine.ranges.get(range(ip)), careful = inside(ip, SHARED) ? 'A VPN address that many people share: blocked for one hour only' : inside(ip, PROXIES) ? "One of Cloudflare's own servers, shared by many websites and visitors" : inside(ip, INTERNAL) ? 'An internal address' : ''
  return {
    ip, state: block ? 'blocked' : listed ? 'listed' : spared ? 'allowed' : '', text: block?.reason ?? (listed ? 'On the AbuseIPDB list of the worst addresses' : spared?.why ?? ''), until: block?.until ?? 0, events: total,
    rules: [...counts].map(([id, count]) => ({ id, explain: engine.rules.get(id)?.explain ?? id, count })), decisions, suspect: engine.people.one(who, !!block), score: abuse?.score(ip) ?? null, listed, reported: store.reportedAt(ip), careful, range: r && r.until > now ? r.reason : '',
  }
}

const date = (at: number) => { const d = new Date(at), two = (n: number) => String(n).padStart(2, '0'); return `${d.getFullYear()}-${two(d.getMonth() + 1)}-${two(d.getDate())} ${two(d.getHours())}:${two(d.getMinutes())}` }
export const left = (until: number, now: number) => until >= FOREVER ? 'until somebody unblocks it' : `until ${date(until)} (${Math.ceil((until - now) / 3600000)} h)`
/** For the terminal. */
export function describe(l: Lookup, now: number): string[] {
  const state = { blocked: `Blocked ${left(l.until, now)}: ${l.text}`, listed: 'Blocked: it is on the AbuseIPDB list of the worst addresses', allowed: `Never blocked: ${l.text}`, '': 'Not blocked' }[l.state]
  return [
    l.ip, `  ${state}`, ...(l.careful ? [`  ${l.careful}`] : []), ...(l.range ? [`  Its network is watched: ${l.range}`] : []), ...(l.suspect ? [`  Suspect: ${l.suspect.text}`] : []), ...(l.reported ? [`  Reported to AbuseIPDB ${date(l.reported)}`] : []),
    l.events ? `  ${l.events} suspicious event${l.events === 1 ? '' : 's'} on this server:` : '  Nothing suspicious in the history of this server', ...l.rules.slice(0, 15).map(r => `  ${String(r.count).padStart(6)}x ${r.explain}`),
    ...(l.decisions.length ? ['  Decisions:', ...l.decisions.slice(0, 5).map(d => `    ${date(d.at)} ${d.state}: ${d.reason}`)] : []),
  ]
}
