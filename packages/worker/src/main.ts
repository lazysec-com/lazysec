/** lazysec-worker: reads logs and decides what is an attack. This version only watches. */
import { existsSync, mkdirSync } from 'node:fs'
import { hostname } from 'node:os'
import { join } from 'node:path'
import { PORT } from '@lazysec/api'
import { Engine } from './engine.ts'
import { addKey, Keys, readKeys, removeKey } from './keys.ts'
import { loadAll, toml } from './modules.ts'
import { testModules } from './samples.ts'
import { Api, ownAddresses, tailscaleAddress, VERSION } from './server.ts'
import { findFiles, Sources } from './sources.ts'
import { Store } from './store.ts'

const HELP = `lazysec-worker ${VERSION} (only watches, does not block yet)

  lazysec-worker run                          start (the service does this)
  lazysec-worker key add NAME --read|--write  make a key for the API; it is shown once
  lazysec-worker key list
  lazysec-worker key remove NAME              stops working at once
  lazysec-worker sources                      which logs would be read
  lazysec-worker test FOLDER                  check modules with their samples
  lazysec-worker version

Options: --config FOLDER (/etc/lazysec)  --data FOLDER (/var/lib/lazysec)  --modules FOLDER (/usr/local/share/lazysec/modules)`

type Config = { name: string; port: number; tailscale: boolean; modules: string[] | undefined; keep_days: number }
function readConfig(folder: string): Config {
  const file = join(folder, 'config.toml'), c = existsSync(file) ? toml(file) : {}
  for (const k of Object.keys(c)) if (!['name', 'port', 'tailscale', 'modules', 'keep_days'].includes(k)) throw new Error(`${file}: unknown setting "${k}"`)
  const { name = hostname(), port = PORT, tailscale = true, modules, keep_days = 30 } = c as Partial<Config>
  if (typeof name !== 'string' || !/^[A-Za-z0-9._-]{1,60}$/.test(name)) throw new Error(`${file}: "name" is not valid`)
  if (!Number.isInteger(port) || port < 1024 || port > 65535) throw new Error(`${file}: "port" must be between 1024 and 65535`)
  if (typeof tailscale !== 'boolean') throw new Error(`${file}: "tailscale" must be true or false`)
  if (modules !== undefined && (!Array.isArray(modules) || modules.some(m => typeof m !== 'string'))) throw new Error(`${file}: "modules" must be a list`)
  if (!Number.isInteger(keep_days) || keep_days < 1 || keep_days > 365) throw new Error(`${file}: "keep_days" must be between 1 and 365`)
  return { name, port, tailscale, modules, keep_days }
}

function options(args: string[]) {
  const words: string[] = [], given = new Map<string, string>(), flags = new Set<string>()
  for (let i = 0; i < args.length; i++) {
    const a = args[i]!
    if (['--config', '--data', '--modules'].includes(a)) { const v = args[++i]; if (!v) throw new Error(`${a} needs a folder`); given.set(a, v) } else if (['--read', '--write'].includes(a)) flags.add(a)
    else if (a.startsWith('-') && !['--help', '--version', '-h'].includes(a)) throw new Error(`Unknown option ${a}`)
    else words.push(a)
  }
  return { words, flags, config: given.get('--config') ?? '/etc/lazysec', data: given.get('--data') ?? '/var/lib/lazysec', modules: given.get('--modules') ?? '/usr/local/share/lazysec/modules' }
}

async function main(args: string[]): Promise<number> {
  const { words, flags, ...folders } = options(args), [command, second, third] = words, keyFile = join(folders.config, 'keys.json')
  switch (command) {
    case 'run': {
      const config = readConfig(folders.config), modules = loadAll(folders.modules, config.modules)
      if (!modules.length) throw new Error(`There are no modules in ${folders.modules}`)
      mkdirSync(folders.data, { recursive: true, mode: 0o700 })
      const store = new Store(join(folders.data, 'lazysec.db')), engine = new Engine(modules, store, ownAddresses)
      engine.remember(Date.now())
      const api = new Api(engine, store, new Keys(keyFile), config.port, config.name, config.tailscale), sources = new Sources(engine, api.publish)
      api.sources = sources
      const tidy = () => { engine.tidy(Date.now()); store.prune(Date.now(), config.keep_days) }
      tidy()
      const timer = setInterval(tidy, 600000)
      console.log(`lazysec-worker ${VERSION} watches with: ${modules.map(m => m.name).join(', ')}. API on ${api.listening().join(' and ')}`)
      if (!readKeys(keyFile).length) console.log('There is no key yet: sudo lazysec-worker key add NAME --write')
      await new Promise<void>(stop => { process.on('SIGTERM', stop); process.on('SIGINT', stop) })
      clearInterval(timer); sources.close(); api.close(); store.close()
      return 0
    }
    case 'key':
      if (second === 'add' && third && flags.size === 1) {
        const key = addKey(keyFile, third, flags.has('--write') ? 'write' : 'read')
        console.log(`${key}\n\nKeep it now: it is not shown again. It may ${flags.has('--write') ? 'read and change things' : 'only read'}.`)
        return 0
      }
      if (second === 'remove' && third) { removeKey(keyFile, third); console.log(`The key ${third} no longer works.`); return 0 }
      if (second === 'list') {
        for (const k of readKeys(keyFile)) console.log(`${k.name.padEnd(40)} ${k.right.padEnd(6)} ${new Date(k.made).toISOString().slice(0, 10)}`)
        return 0
      }
      throw new Error('Usage: lazysec-worker key add NAME --read|--write, key list, or key remove NAME')
    case 'sources': {
      for (const m of loadAll(folders.modules, readConfig(folders.config).modules)) {
        console.log(`${m.name}: ${m.description}`)
        for (const s of m.sources) for (const text of s.type === 'journal' ? [`journal of ${s.units.join(', ')}`] : findFiles(s.paths)) console.log(`  ${text}`)
        if (m.sources.every(s => s.type === 'file' && !findFiles(s.paths).length)) console.log('  nothing found')
      }
      console.log(`Tailscale address: ${tailscaleAddress() ?? 'none'}`)
      return 0
    }
    case 'test': {
      if (!second) throw new Error('Usage: lazysec-worker test FOLDER')
      const { problems, samples, modules } = testModules(second)
      for (const p of problems) console.log(`PROBLEM ${p}`)
      console.log(`${modules} modules, ${samples} samples, ${problems.length} problems`)
      return problems.length || !modules ? 1 : 0
    }
    case 'version': case '--version': console.log(VERSION); return 0
    case undefined: case 'help': case '--help': case '-h': console.log(HELP); return 0
    default: throw new Error(`Unknown command ${command}. Try: lazysec-worker help`)
  }
}

try { process.exit(await main(process.argv.slice(2))) } catch (e) { console.error(`Error: ${(e as Error).message}`); process.exit(1) }
