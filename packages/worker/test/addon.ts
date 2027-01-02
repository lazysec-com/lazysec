/** A stand-in for the add-on nginx, for tests: answers the wishes of the worker, but changes no Nginx. */
import { existsSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { readCarefully, readWish, type Result, type SiteState } from '../src/nginx-exchange.ts'

export const websiteState = (name: string, more: Partial<SiteState> = {}): SiteState => ({ name, names: [name], files: ['/etc/nginx/sites-enabled/x'], private: false, ready: true, problem: '', own: false, forwards: false, ...more })
export function standIn(folder: string, sites: SiteState[], more: Partial<Result> = {}) {
  const state = join(folder, 'state.json'), asked = join(folder, 'nginx-asked')
  let result: Result = { format: 1, version: 'test', at: Date.now(), done: 0, state: 'ok', text: '', closed: '', refuse: false, rules: [], friends: 0, fresh: false, sites, repairs: [], ...more }
  const write = (r: Partial<Result>) => { result = { ...result, ...r }; writeFileSync(state, JSON.stringify(result)) }
  const it = { state, here: true, broken: '', write, wish: () => readWish(readCarefully(join(folder, 'nginx-wishes.json'))),
    look() {
      if (!existsSync(asked)) return
      rmSync(asked)
      const w = it.wish()
      if (it.broken) return write({ at: Date.now() + 1, state: 'problem', text: it.broken })
      write({ at: Date.now(), done: w.number, state: 'ok', text: '', refuse: w.refuse, rules: w.rules, friends: w.friends.length, fresh: w.fresh, sites: result.sites.map(s => ({ ...s, private: w.sites[s.name] ? w.sites[s.name] === 'private' : s.private })) })
    },
    close: () => clearInterval(timer) }
  const timer = setInterval(() => it.look(), 20)
  write({})
  return it
}
export const readState = (file: string) => JSON.parse(readFileSync(file, 'utf8')) as Result
