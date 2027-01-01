/** lazysec-worker: reads logs and decides what is an attack. Blocks it if `blocking = true` in config.toml. */
import { existsSync, mkdirSync, readFileSync, statSync } from 'node:fs'
import { hostname } from 'node:os'
import { join } from 'node:path'
import { PORT, writeInvite, type Right } from '@lazysec/api'
import { Blocker, undo } from './blocker.ts'
import { Catalog } from './catalog.ts'
import { BUILD, VERSION } from './build.ts'
import { HELPER, listContainers, serveLogs } from './docker.ts'
import { Engine } from './engine.ts'
import { Firewall } from './firewall.ts'
import { address, network, visitor } from './ip.ts'
import { addKey, Keys, readKeys, removeKey } from './keys.ts'
import { loadAll, toml } from './modules.ts'
import type { Setting } from './release.ts'
import { testModules } from './samples.ts'
import { Api, ownAddresses, tailscaleAddress } from './server.ts'
import { addModule, askUpdate, dockerOff, dockerOn, install, modulesFolder, readState, remove, removeModule, REQUEST, setSetting, updateNow } from './setup.ts'
import { findFiles, Sources } from './sources.ts'
import { Store } from './store.ts'

const HELP = `lazysec-worker ${VERSION}

  lazysec-worker run                          start (the service does this)
  lazysec-worker key add NAME --block         make a key for the interface: read, block and unblock
  lazysec-worker key add NAME --read|--write  one that only reads, or may change everything
  lazysec-worker key list
  lazysec-worker key remove NAME              stops working at once
  lazysec-worker blocks                       who is blocked now
  lazysec-worker unblock IP|--all             let an address, or everybody, in again
  lazysec-worker allow IP NAME                never block an address or network, and unblock it
  lazysec-worker update                       look for a newer version now, and install it
  lazysec-worker update --auto on|off|early   by itself: a day after it came out, never, or at once
  lazysec-worker remove                       remove it, with its settings, keys, history and blocks
  lazysec-worker modules                      what it can read, and what this server could use
  lazysec-worker module on|off NAME           switch one on or off
  lazysec-worker module add FOLDER            one of your own; it only watches until you change its rules
  lazysec-worker module remove NAME           one of your own
  lazysec-worker docker on|off                read the logs of Docker containers, or stop that
  lazysec-worker sources                      which logs would be read
  lazysec-worker install [--yes] [--blocking on|off] [--updates on|off|early]   from the unpacked download
  lazysec-worker test FOLDER                  check modules with their samples
  lazysec-worker version

Options: --config FOLDER (/etc/lazysec)  --data FOLDER (/var/lib/lazysec)  --modules FOLDER`

const SETTINGS = ['on', 'off', 'early']
type Config = { blocking: boolean; name: string; port: number; tailscale: boolean; modules: string[] | undefined; keep_days: number; updates: Setting }
function readConfig(folder: string): Config {
  const file = join(folder, 'config.toml'), c = existsSync(file) ? toml(file) : {}
  for (const k of Object.keys(c)) if (!['blocking', 'name', 'port', 'tailscale', 'modules', 'keep_days', 'updates'].includes(k)) throw new Error(`${file}: unknown setting "${k}"`)
  const { blocking = false, name = hostname(), port = PORT, tailscale = true, modules, keep_days = 30, updates = 'on' } = c as Partial<Config>
  if (typeof blocking !== 'boolean') throw new Error(`${file}: "blocking" must be true or false`)
  if (typeof name !== 'string' || !/^[A-Za-z0-9._-]{1,60}$/.test(name)) throw new Error(`${file}: "name" is not valid`)
  if (!Number.isInteger(port) || port < 1024 || port > 65535) throw new Error(`${file}: "port" must be between 1024 and 65535`)
  if (typeof tailscale !== 'boolean') throw new Error(`${file}: "tailscale" must be true or false`)
  if (modules !== undefined && (!Array.isArray(modules) || modules.some(m => typeof m !== 'string'))) throw new Error(`${file}: "modules" must be a list`)
  if (!Number.isInteger(keep_days) || keep_days < 1 || keep_days > 365) throw new Error(`${file}: "keep_days" must be between 1 and 365`)
  if (!SETTINGS.includes(updates)) throw new Error(`${file}: "updates" must be "on", "off" or "early"`)
  return { blocking, name, port, tailscale, modules, keep_days, updates }
}

function options(args: string[]) {
  const words: string[] = [], given = new Map<string, string>(), flags = new Set<string>()
  for (let i = 0; i < args.length; i++) {
    const a = args[i]!
    if (['--config', '--data', '--modules', '--auto', '--blocking', '--updates'].includes(a)) {
      const v = args[++i], allowed = a === '--blocking' ? ['on', 'off'] : ['--auto', '--updates'].includes(a) ? SETTINGS : undefined
      if (!v) throw new Error(`${a} needs a value`)
      if (allowed && !allowed.includes(v)) throw new Error(`${a} can be ${allowed.join(', ')}`)
      given.set(a, v)
    } else if (['--read', '--block', '--write', '--all', '--yes', '--now'].includes(a)) flags.add(a)
    else if (a.startsWith('-') && !['--help', '--version', '-h'].includes(a)) throw new Error(`Unknown option ${a}`)
    else words.push(a)
  }
  return { words, flags, given, config: given.get('--config') ?? '/etc/lazysec', data: given.get('--data') ?? '/var/lib/lazysec', modules: given.get('--modules') ?? modulesFolder() }
}

/** So that looking for logs gives the same answer as in the service. */
const logGroups = () => readFileSync('/etc/group', 'utf8').split('\n').map(l => l.split(':')).filter(g => g[0] === 'adm').map(g => Number(g[2]))

/** The commands of the owner work while the service runs, and also when it does not. Files must stay its own, not root's. */
function openStore(folder: string, alsoReads = false): Store {
  const file = join(folder, 'lazysec.db')
  if (!existsSync(file)) throw new Error(`There is no history in ${folder}. Is this run with sudo?`)
  if (process.getuid?.() === 0) { const s = statSync(file); process.setgroups?.(alsoReads ? [s.gid, ...logGroups()] : []); process.setgid!(s.gid); process.setuid!(s.uid) }
  process.umask(0o077)
  return new Store(file)
}

async function main(args: string[]): Promise<number> {
  const { words, flags, given, ...folders } = options(args), [command, second, third] = words, keyFile = join(folders.config, 'keys.json')
  switch (command) {
    case 'run': {
      const config = readConfig(folders.config)
      mkdirSync(folders.data, { recursive: true, mode: 0o700 })
      const store = new Store(join(folders.data, 'lazysec.db')), catalog = new Catalog(folders.modules, join(folders.config, 'modules'), store, config.modules)
      if (!catalog.modules.length) throw new Error(`There are no modules in ${folders.modules}`)
      const engine = new Engine(catalog.active(), store, ownAddresses, config.blocking ? 'block' : 'watch')
      const blocker = new Blocker(engine, store, new Firewall(config.port))
      engine.remember(Date.now())
      const api = new Api(engine, store, new Keys(keyFile), config.port, config.name, config.tailscale), sources = new Sources(engine, api.publish)
      api.sources = sources; api.blocker = blocker; api.catalog = catalog
      catalog.containers = () => sources.containers
      if (BUILD.signers) api.updates = { setting: config.updates, state: readState, request: REQUEST }
      await blocker.sync()
      const tidy = () => { engine.tidy(Date.now()); store.prune(Date.now(), config.keep_days) }
      tidy()
      const timer = setInterval(tidy, 600000)
      console.log(`lazysec-worker ${VERSION} ${config.blocking ? 'watches and blocks' : 'only watches'}, with: ${engine.modules.map(m => m.name).join(', ') || 'no modules'}. API on ${api.listening().join(' and ')}`)
      if (!readKeys(keyFile).length) console.log('There is no key yet: sudo lazysec-worker key add NAME --write')
      await new Promise<void>(stop => { process.on('SIGTERM', stop); process.on('SIGINT', stop) })
      clearInterval(timer); sources.close(); blocker.close(); api.close(); store.close()
      return 0
    }
    case 'install': return install({ yes: flags.has('--yes'), blocking: given.get('--blocking'), updates: given.get('--updates') })
    case 'remove': return remove(flags.has('--yes'))
    case 'update': {
      const auto = given.get('--auto')
      if (flags.has('--now')) { // the service
        let setting: Setting = 'off' // with damaged settings only when asked, which may be the repair
        try { setting = readConfig(folders.config).updates } catch (e) { console.error((e as Error).message) }
        return updateNow(setting)
      }
      if (!auto) return askUpdate()
      setSetting('updates', `"${auto}"`); Bun.spawnSync(['/usr/bin/systemctl', 'try-restart', 'lazysec-worker.service'])
      console.log({ on: 'Updates are installed by themselves, one day after they come out.', off: 'Updates are no longer installed by themselves. By hand: sudo lazysec-worker update', early: 'Updates are installed as soon as they come out.' }[auto])
      return 0
    }
    case 'key':
      if (second === 'add' && third && flags.size === 1) {
        const right = (['read', 'block', 'write'] as Right[]).find(r => flags.has(`--${r}`))
        if (!right) throw new Error('Choose --read, --block or --write')
        const config = readConfig(folders.config), address = config.tailscale ? tailscaleAddress() : undefined, key = addKey(keyFile, third, right)
        console.log(`${key}\n\nKeep it now: it is not shown again. It may ${{ read: 'only read', block: 'read, block and unblock', write: 'read and change everything' }[right]}.`)
        if (address) console.log(`\nFor the lazysec interface, paste this instead. It contains the address and the key, so it is just as secret:\n\n${writeInvite({ name: config.name, address, port: config.port, key })}`)
        return 0
      }
      if (second === 'remove' && third) { removeKey(keyFile, third); console.log(`The key ${third} no longer works.`); return 0 }
      if (second === 'list') {
        for (const k of readKeys(keyFile)) console.log(`${k.name.padEnd(40)} ${k.right.padEnd(6)} ${new Date(k.made).toISOString().slice(0, 10)}`)
        return 0
      }
      throw new Error('Usage: lazysec-worker key add NAME --read|--block|--write, key list, or key remove NAME')
    case 'blocks': {
      const store = openStore(folders.data), now = Date.now(), list = store.blocks(now)
      for (const b of list) console.log(`${b.ip.padEnd(24)} ${String(Math.ceil((b.until - now) / 3600000)).padStart(4)} h left  ${b.reason}${b.rule === 'by-hand' ? ` (${b.why})` : ''}`)
      console.log(list.length ? `${list.length} blocked` : 'Nobody is blocked'); store.close()
      return 0
    }
    case 'unblock': {
      const all = flags.has('--all'), ip = second ? address(second.split('/')[0]!) : undefined
      if (all === !!second || (!all && !ip)) throw new Error('Usage: lazysec-worker unblock IP, or lazysec-worker unblock --all')
      const firewall = new Firewall(readConfig(folders.config).port)
      // First the firewall, so this helps even when the history is damaged. The service then sets up an empty table again.
      if (all ? !await firewall.clear() : false) throw new Error(`The firewall could not be changed: ${firewall.text}. Is this run with sudo?`)
      if (!all && !await firewall.remove(visitor(ip!))) console.log('It was not in the firewall')
      const store = openStore(folders.data), ended = undo(store, all ? 'all' : [network(visitor(ip!))!], 'unblocked on the server', Date.now())
      store.changed('the server', `unblocked ${all ? 'everybody' : ip}`, Date.now()); store.close()
      console.log(ended.length ? `Unblocked: ${ended.length > 20 ? `${ended.length} addresses` : ended.join(', ')}` : 'Nobody was blocked')
      return 0
    }
    case 'allow': {
      const net = second ? network(second) : undefined
      if (!net || !third || third.length > 80 || /\p{C}/u.test(third)) throw new Error('Usage: lazysec-worker allow IP NAME')
      const firewall = new Firewall(readConfig(folders.config).port)
      if (net.from === net.to) await firewall.remove(visitor(address(second!)!)).catch(() => {})
      const store = openStore(folders.data), [ip, size] = second!.split('/')
      if (!store.allow(size ? `${address(ip!)}/${size}` : address(ip!)!, third, 'the server', Date.now())) console.log('It was already on the list')
      undo(store, [net], 'allowed on the server', Date.now()); store.changed('the server', `allowed ${second} (${third})`, Date.now()); store.close()
      console.log(`${second} is never blocked from now on.`)
      return 0
    }
    case 'modules': {
      const store = openStore(folders.data, true), catalog = new Catalog(folders.modules, join(folders.config, 'modules'), store, readConfig(folders.config).modules), inside = existsSync(HELPER) ? await listContainers().catch(() => []) : []
      catalog.containers = () => inside
      const list = catalog.list(Date.now())
      for (const m of list) console.log(`${m.name.padEnd(16)} ${m.state.padEnd(10)} ${m.text || [m.description, m.own ? 'your own' : '', m.found].filter(Boolean).join('; ')}`)
      if (list.some(m => m.state === 'suggested')) console.log('\nSwitch on what is suggested: sudo lazysec-worker module on NAME')
      store.close()
      return 0
    }
    case 'module': {
      if ((second === 'on' || second === 'off') && third) {
        const store = openStore(folders.data, true), catalog = new Catalog(folders.modules, join(folders.config, 'modules'), store, readConfig(folders.config).modules), changed = catalog.switch(third, second === 'on', 'the server', Date.now())
        store.close(); console.log(`${third} ${changed ? 'is' : 'was already'} switched ${second}.`)
        return 0
      }
      if (second === 'add' && third) return addModule(third, folders.modules, folders.config)
      if (second === 'remove' && third) return removeModule(third, folders.config)
      throw new Error('Usage: lazysec-worker module on|off NAME, module add FOLDER, or module remove NAME')
    }
    case 'docker': {
      if (second === 'on') return dockerOn(flags.has('--yes'), loadAll(folders.modules))
      if (second === 'off') return dockerOff()
      throw new Error('Usage: lazysec-worker docker on, or docker off')
    }
    case 'docker-logs': { // the service lazysec-docker
      const server = serveLogs()
      await new Promise<void>(stop => { process.on('SIGTERM', stop); process.on('SIGINT', stop) })
      await server.stop(true)
      return 0
    }
    case 'sources': {
      for (const m of loadAll(folders.modules, readConfig(folders.config).modules)) {
        console.log(`${m.name}: ${m.description}`)
        for (const s of m.sources) for (const text of s.type === 'docker' ? [] : s.type === 'journal' ? [`journal of ${s.units.join(', ')}`] : findFiles(s.paths)) console.log(`  ${text}`)
        if (m.sources.every(s => s.type === 'docker' || (s.type === 'file' && !findFiles(s.paths).length))) console.log('  nothing found')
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
