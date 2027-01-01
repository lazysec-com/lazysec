/** Which modules there are, which of them this server has a use for, and which are switched on. */
import { existsSync, readdirSync } from 'node:fs'
import { join } from 'node:path'
import type { ModuleInfo } from '@lazysec/api'
import { fits, type Container } from './docker.ts'
import { loadAll, loadModule, type Module } from './modules.ts'
import { findFiles } from './sources.ts'
import type { Store } from './store.ts'

const CHOSEN = 'modules chosen', NAMED = 'journals named'
/** systemd gives every running service a folder here. Reading it needs no rights and starts no program. */
const SLICES = ['/sys/fs/cgroup/system.slice', '/sys/fs/cgroup/systemd/system.slice']

/** Why this server seems to have what the module is for, or nothing. */
export function found(m: Module, slices = SLICES): string {
  const service = m.detect.services.find(s => slices.some(f => existsSync(join(f, s))))
  if (service) return `${service.replace(/\.service$/, '')} is running`
  const file = m.detect.files.find(f => existsSync(f))
  if (file) return `${file} is there`
  const log = m.sources.flatMap(s => s.type === 'file' ? findFiles(s.paths) : [])[0]
  return log ? `${log} is there` : ''
}

export class Catalog {
  readonly modules: Module[]
  /** Running containers, if their logs may be read. */
  containers: () => Container[] = () => []
  readonly own = new Set<string>()
  readonly broken: { name: string; text: string }[] = []
  constructor(official: string, ownFolder: string, private store: Store, private fixed: string[] | undefined, private find = found) {
    this.modules = loadAll(official)
    const used = new Set(this.modules.flatMap(m => [...m.rules, ...m.limits]).map(x => x.id))
    let names: string[] = []
    try { names = readdirSync(ownFolder).filter(n => !n.startsWith('.') && existsSync(join(ownFolder, n, 'module.toml'))).sort() } catch { /* none */ }
    for (const name of names) try {
      const m = watching(loadModule(join(ownFolder, name))), ids = [...m.rules, ...m.limits].map(x => x.id), twice = ids.find(id => used.has(id))
      if (m.name !== name) throw new Error(`the folder must be called ${m.name}`)
      if (this.modules.some(x => x.name === name)) throw new Error('there is an official module with this name')
      if (twice) throw new Error(`"${twice}" is used by another module`)
      for (const id of ids) used.add(id)
      this.modules.push(m); this.own.add(name)
    } catch (e) { const text = (e as Error).message; this.broken.push({ name: name.replace(/[^A-Za-z0-9._-]/g, '?').slice(0, 60), text }); console.error(`Module ${name} is not used: ${text}`) }
    for (const n of fixed ?? []) if (!this.modules.some(m => m.name === n)) throw new Error(`There is no module "${n}"`)
    if (!store.position(NAMED)) store.together(() => {
      for (const m of this.modules) if (!this.own.has(m.name)) for (const s of m.sources) if (s.type === 'journal') store.oldPositions(m.name, `journal: ${s.units.join(', ')}`)
      store.setPosition(NAMED, 'done')
    })
    this.choose()
  }
  /** Once, at the first start: what is on by default and found here. Anything found later is only suggested. */
  private choose() {
    if (this.fixed || this.store.position(CHOSEN)) return
    const set = this.store.settings<boolean>('module')
    this.store.together(() => {
      for (const m of this.modules) if (!set.has(m.name) && !this.own.has(m.name) && m.detect.on && this.find(m)) this.store.set('module', m.name, true)
      this.store.setPosition(CHOSEN, 'done')
    })
  }
  private on(m: Module, set: Map<string, boolean>) { return this.fixed ? this.fixed.includes(m.name) : set.get(m.name) === true }
  active() { const set = this.store.settings<boolean>('module'); return this.modules.filter(m => this.on(m, set)) }

  list(now: number): ModuleInfo[] {
    const set = this.store.settings<boolean>('module'), today = this.store.today(now)
    return [...this.modules.map((m): ModuleInfo => {
      const c = this.containers().filter(c => fits(m, c)), why = [this.find(m), c.length ? `container ${c.slice(0, 3).map(x => x.name).join(', ')}${c.length > 3 ? ` and ${c.length - 3} more` : ''}` : ''].filter(Boolean).join(', ')
      return {
        name: m.name, description: m.description, state: this.on(m, set) ? 'on' : set.get(m.name) === false || this.fixed ? 'off' : why ? 'suggested' : 'missing', found: why, own: this.own.has(m.name),
        rules: m.rules.length, today: m.rules.reduce((n, r) => n + (today.get(r.id) ?? 0), 0), protects: m.events.some(e => e.trusts), fixed: !!this.fixed, text: '',
      }
    }), ...this.broken.map((b): ModuleInfo => ({ name: b.name, description: '', state: 'broken', found: '', own: true, rules: 0, today: 0, protects: false, fixed: !!this.fixed, text: b.text }))]
  }
  /** True if this changed anything. */
  switch(name: string, on: boolean, by: string, now: number): boolean {
    if (!this.modules.some(m => m.name === name)) throw new Error(`There is no module "${name}"`)
    if (this.fixed) throw new Error('The modules are chosen in config.toml. Remove the line "modules" there first')
    if (this.store.settings<boolean>('module').get(name) === on) return false
    this.store.together(() => { this.store.set('module', name, on); this.store.changed(by, `module ${name} switched ${on ? 'on' : 'off'}`, now) })
    return true
  }
}

/** Modules from others begin by watching. The owner can let a rule block later, one by one. */
const watching = (m: Module): Module => ({ ...m, rules: m.rules.map(r => r.action === 'block' ? { ...r, action: 'watch' } : r) })
