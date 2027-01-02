/** Where things are on a server. */
import { existsSync, realpathSync } from 'node:fs'
import { join } from 'node:path'
import { toml } from './modules.ts'
import { VERSION } from './build.ts'
import { newer } from './version.ts'

export const LIB = '/usr/local/lib/lazysec'
export const packageOf = (folder: string) => {
  try { const t = toml(join(folder, 'package/package.toml')), { version, needs_worker: needs } = t; if (typeof version === 'string' && /^\d+\.\d+\.\d+$/.test(version) && typeof needs === 'string' && /^\d+\.\d+$/.test(needs)) return { version, runs: !newer(`${needs}.0`, VERSION) } } catch { /* below */ }
  return { version: '0.0.0', runs: false }
}
/** The modules that came with the worker in `mine`, or newer ones that were downloaded since. */
export function newestModules(mine: string) {
  try { const later = realpathSync(join(LIB, 'modules-current')), p = packageOf(later); if (p.runs && existsSync(later) && newer(p.version, packageOf(mine).version)) return later } catch { /* none */ }
  return mine
}
