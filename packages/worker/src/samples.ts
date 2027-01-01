/** Checks modules with their own samples: lazysec-worker test FOLDER */
import { existsSync } from 'node:fs'
import { join } from 'node:path'
import { Engine } from './engine.ts'
import { loadAll, toml } from './modules.ts'
import { readLine } from './read.ts'
import { Store } from './store.ts'

type Sample = { line: string; event?: string; fields?: Record<string, string>; expect?: string[]; would_block?: number; forged?: boolean }

export function testModules(folder: string): { problems: string[]; samples: number; modules: number } {
  const problems: string[] = [], modules = loadAll(folder)
  let samples = 0
  for (const m of modules) {
    const file = join(folder, m.name, 'samples.toml'), say = (text: string) => problems.push(`${m.name}: ${text}`)
    if (!existsSync(file)) { say('samples.toml is missing'); continue }
    const list = (toml(file).sample ?? []) as Sample[], hit = new Set<string>(), near = new Set<string>(), forged = new Set<string>(), seen = new Set<string>()
    for (const s of list) {
      samples++
      const where = `"${s.line.slice(0, 90)}"`
      for (const k of Object.keys(s)) if (!['line', 'event', 'fields', 'expect', 'would_block', 'forged'].includes(k)) say(`${where}: unknown setting "${k}"`)
      const found = readLine(m, s.line)
      if (found?.kind.name !== s.event) { say(`${where}: recognised as ${found?.kind.name ?? 'nothing'}, expected ${s.event ?? 'nothing'}`); continue }
      if (!found) continue
      seen.add(found.kind.name)
      if (s.forged) { forged.add(found.kind.name); if (!s.fields?.ip) say(`${where}: a forged sample must say which ip is right`) }
      for (const [k, v] of Object.entries(s.fields ?? {})) if ((k === 'ip' ? found.ip : found.fields[k]) !== v) say(`${where}: ${k} is "${k === 'ip' ? found.ip : found.fields[k]}", expected "${v}"`)
      const store = new Store(':memory:'), engine = new Engine([m], store), [e] = engine.take(m, [{ text: s.line }], Date.now())
      const got = e!.rules.toSorted().join(', '), want = (s.expect ?? []).toSorted().join(', ')
      if (got !== want) say(`${where}: rules ${got || 'none'}, expected ${want || 'none'}`)
      for (const r of m.rules) if (r.events.has(found.kind.name)) (e!.rules.includes(r.id) ? hit : near).add(r.id)
      if (s.would_block) {
        for (let i = 1; i < s.would_block; i++) {
          if (store.decisions().length) { say(`${where}: would already block after ${i}, expected ${s.would_block}`); break }
          engine.take(m, [{ text: s.line }], Date.now())
        }
        const d = store.decisions()[0]
        if (!d || !['would-block', 'spared'].includes(d.state)) say(`${where}: would not block after ${s.would_block}`)
      }
      store.close()
    }
    for (const r of m.rules) {
      if (!hit.has(r.id)) say(`rule ${r.id} has no sample that matches`)
      if (!near.has(r.id) && (r.where.length || r.unless.length)) say(`rule ${r.id} has no sample that must not match`)
    }
    for (const e of m.events) { if (!seen.has(e.name)) say(`event ${e.name} has no sample`); if (!forged.has(e.name)) say(`event ${e.name} has no sample with a forged IP`) }
  }
  return { problems, samples, modules: modules.length }
}
