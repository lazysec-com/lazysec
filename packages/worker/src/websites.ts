/** What the owner wants from the add-on nginx, and what it says back. The worker itself cannot change Nginx. */
import { readFileSync, renameSync, rmSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import type { Nginx, Refusals } from '@lazysec/api'
import { ADDONS, installedAddon } from './addons.ts'
import type { Engine } from './engine.ts'
import { visitor } from './ip.ts'
import { cidr, MOST, refusables, type Result, type Wish } from './nginx-exchange.ts'
import type { Store } from './store.ts'

const ADDON = ADDONS.find(a => a.name === 'nginx')!, DAY = 86400000
/** It looks every 5 minutes. After this time something is wrong. */
const SILENT = 20 * 60000
type Places = { here: () => boolean; state: string }

export class Websites {
  private wishes: string
  private asked: string
  private sent = ''
  private number = 0
  private seen = 0
  constructor(private engine: Engine, private store: Store, folder: string, private at: Places = { here: () => !!installedAddon('nginx'), state: ADDON.state }) { this.wishes = join(folder, 'nginx-wishes.json'); this.asked = join(folder, ADDON.asked) }

  get here() { return this.at.here() }
  /** Written by root, but by another program, so look at it again. */
  result(): Result | undefined { try { const r = JSON.parse(readFileSync(this.at.state, 'utf8')) as Result; return r.format === 1 && Array.isArray(r.sites) && Array.isArray(r.repairs) ? r : undefined } catch { return undefined } }

  private skipped() { return new Set((this.store.settings<object>('nginx').get('skip') as string[] | undefined) ?? []) }
  private on(what: 'refuse' | 'fresh') { return this.store.settings<boolean>('nginx').get(what) === true }
  private friends(): string[] {
    const nets = [...this.store.allowed().filter(a => a.private).map(a => cidr(a.ip)), ...this.store.names().filter(n => n.private).flatMap(n => n.ips.map(ip => cidr(visitor(ip))))]
    return [...new Set(nets.filter(n => n !== undefined))].slice(0, MOST.friends)
  }
  private wish(): Omit<Wish, 'number'> {
    const skip = this.skipped(), { engine, store } = this
    return {
      format: 1, refuse: this.on('refuse'), rules: refusables(engine.modules).filter(r => !skip.has(r.id) && engine.action(r) === 'block').map(r => r.id),
      except: store.exceptions().slice(0, MOST.except).map(x => ({ rule: x.rule, site: x.site })), sites: Object.fromEntries([...store.settings<object>('site')].slice(0, MOST.sites)) as unknown as Wish['sites'], fresh: this.on('fresh'), friends: this.friends(),
    }
  }
  /** Writes down what is wanted, if it is something new, and asks for it. Called after every change and every few seconds, because a host name can get another address. */
  sync(now: number): void {
    if (!this.here) { this.sent = ''; return }
    const wish = JSON.stringify(this.wish()), r = this.result()
    for (const x of r?.repairs ?? []) if (x.at > this.seen) { if (this.seen) this.store.changed('the add-on nginx', `put its line back into the settings of ${String(x.site).slice(0, 253) || 'a website without a name'}, where it was missing`, now); this.seen = x.at }
    this.seen ||= 1
    if (wish === this.sent && !(r && r.done < this.number && now - this.number > 60000)) return
    this.number = Math.max(now, this.number + 1); this.sent = wish
    writeFileSync(`${this.wishes}.new`, JSON.stringify({ ...JSON.parse(wish), number: this.number }), { mode: 0o600 }); renameSync(`${this.wishes}.new`, this.wishes)
    try { writeFileSync(this.asked, '', { flag: 'wx' }) } catch (e) { if ((e as { code?: string }).code !== 'EEXIST') throw e }
  }
  /** Waits until it is done, as long as somebody waits for an answer. Returns what went wrong. */
  async done(most = 10000): Promise<string> {
    this.sync(Date.now())
    for (const end = Date.now() + most; Date.now() < end; await Bun.sleep(100)) { const r = this.result(); if (r && r.done >= this.number) return r.state === 'ok' ? '' : r.text; if (r && r.state === 'problem' && r.at > this.number) return r.text }
    return ''
  }

  facts(now: number): Nginx {
    const here = this.here, r = here ? this.result() : undefined, skip = this.skipped(), want = this.store.settings<object>('site') as unknown as Map<string, string>
    const silent = r && now - r.at > SILENT
    return {
      state: !here ? 'off' : !r ? 'waiting' : r.state === 'problem' || silent ? 'problem' : r.done < this.number ? 'waiting' : 'ok',
      text: silent ? 'The add-on has not looked for some time. On the server: journalctl -u lazysec-nginx' : r?.text ?? '', at: r?.at ?? 0, closed: r?.closed ?? '', refuse: this.on('refuse'), fresh: this.on('fresh'), friends: this.friends().length,
      rules: refusables(this.engine.modules).map(x => ({ id: x.id, explain: x.explain, on: !skip.has(x.id), active: this.engine.action(x) === 'block' })),
      sites: (r?.sites ?? []).map(s => { const w = want.get(s.name), yes = w ? w === 'private' : s.private; return { name: s.name, names: s.names, private: yes, ready: s.ready && yes === s.private, problem: s.problem, own: s.own, forwards: s.forwards } }),
      repairs: r?.repairs ?? [],
    }
  }
  set(what: 'refuse' | 'fresh', on: boolean) { this.store.set('nginx', what, on) }
  refuseRule(id: string, on: boolean): boolean {
    if (!refusables(this.engine.modules).some(r => r.id === id)) return false
    const skip = this.skipped(); if (on) skip.delete(id); else skip.add(id)
    this.store.set('nginx', 'skip', [...skip]); return true
  }
  site(name: string) { return this.result()?.sites.find(s => s.name === name) }
  setSite(name: string, closed: boolean) { this.store.set('site', name, closed ? 'private' : 'public') }

  /** From what was recorded anyway. */
  refusals(now: number): Refusals {
    const ids = refusables(this.engine.modules).map(r => r.id), since = now - 7 * DAY, groups = new Map<string, Refusals['list'][number]>()
    let total = 0, passed = 0
    const from = this.store.idAt(since)
    for (let before = this.store.lastEvent() + 1, n = 0; from !== undefined && n < 20; n++) {
      const events = this.store.between(from, before, undefined, 5000)
      for (const e of events) {
        const rule = e.rules.find(r => ids.includes(r))
        if (!rule || e.at < since) continue
        const ok = /^[23]/.test(e.fields.status ?? ''), site = e.fields.host ?? '', path = e.fields.path ?? '', key = `${rule} ${site} ${path}`
        let g = groups.get(key)
        total++; if (ok) passed++
        if (!g) { if (groups.size >= 20000) continue; groups.set(key, g = { rule, site, path, count: 0, passed: 0, last: 0 }) }
        g.count++; if (ok) g.passed++; g.last = Math.max(g.last, e.at)
      }
      if (events.length < 5000) break
      before = events.at(-1)!.id
    }
    return { since, total, passed, list: [...groups.values()].sort((a, b) => b.passed - a.passed || b.count - a.count).slice(0, 200) }
  }
}
/** After the add-on is gone: a new one must begin with nothing refused and nothing private. */
export function forgetWebsites(store: Store, folder: string) { store.clear('site'); store.clear('nginx'); rmSync(join(folder, 'nginx-wishes.json'), { force: true }) }
