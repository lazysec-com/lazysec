/** lazysec-worker: reads logs and decides what is an attack. Blocks it if `blocking = true` in config.toml. */
import { existsSync, mkdirSync, readFileSync, statSync } from 'node:fs'
import { hostname } from 'node:os'
import { join } from 'node:path'
import { FOREVER, HOST_NAME, PORT, writeInvite, type Right } from '@lazysec/api'
import { Abuse } from './abuse.ts'
import { Blocker, crawler, undo } from './blocker.ts'
import { Catalog } from './catalog.ts'
import { BUILD, VERSION } from './build.ts'
import { HELPER, listContainers, serveLogs } from './docker.ts'
import { Engine } from './engine.ts'
import { Firewall } from './firewall.ts'
import { address, network, visitor } from './ip.ts'
import { Names } from './names.ts'
import { addKey, Keys, readKeys, removeKey } from './keys.ts'
import { loadAll, toml } from './modules.ts'
import type { Setting } from './release.ts'
import { testModules } from './samples.ts'
import { Api, ownAddresses, tailscaleAddress } from './server.ts'
import { describe, lookup } from './lookup.ts'
import { nginxLog } from './nginx-log.ts'
import { addAddon, addModule, askUpdate, dockerOff, dockerOn, install, modulesFolder, readState, remove, removeAddon, removeModule, REQUEST, setSetting, updateNow } from './setup.ts'
import { findFiles, Sources } from './sources.ts'
import { Store } from './store.ts'
import { listAddons } from './addons.ts'
import { isPort, openNow, Ports, portsTableExists } from './ports.ts'
import { forgetWebsites, Websites } from './websites.ts'

const HELP = `lazysec-worker ${VERSION}

  lazysec-worker run                          start (the service does this)
  lazysec-worker key add NAME --block         make a key for the interface: read, block and unblock
  lazysec-worker key add NAME --read|--write  one that only reads, or may change everything
  lazysec-worker key list
  lazysec-worker key remove NAME              stops working at once
  lazysec-worker blocks                       who is blocked now
  lazysec-worker check IP                     what is known about an address, here and at AbuseIPDB
  lazysec-worker unblock IP|--all             let an address, or everybody, in again
  lazysec-worker allow IP NAME                never block an address or network, and unblock it
  lazysec-worker allow HOST NAME              the same for a host name whose address changes, such as home.example.com
                                              with --private, both may also open private websites and ports
  lazysec-worker abuseipdb key|off            use AbuseIPDB with your own key, or stop that
  lazysec-worker update                       look for a newer version now, and install it
  lazysec-worker update --auto on|off|early   by itself: a day after it came out, never, or at once
  lazysec-worker remove                       remove it, with its settings, keys, history and blocks
  lazysec-worker modules                      what it can read, and what this server could use
  lazysec-worker module on|off NAME           switch one on or off
  lazysec-worker module add FOLDER            one of your own; it only watches until you change its rules
  lazysec-worker module remove NAME           one of your own
  lazysec-worker docker on|off                read the logs of Docker containers, or stop that
  lazysec-worker nginx-log on|off             let Nginx also write which website was asked for, or undo that
  lazysec-worker addon list                   programs that may change one part of this server, such as Nginx
  lazysec-worker addon add|remove NAME        download and start one, or undo what it did
  lazysec-worker refused                      which rules Nginx refuses at once, and what they matched in the last 7 days
  lazysec-worker sites                        which websites are private; needs the add-on nginx
  lazysec-worker sites new private|public     how websites begin that you add later
  lazysec-worker site private|public NAME     who may open a website: see "allow"
  lazysec-worker ports                        which ports the internet can reach, and which are private
  lazysec-worker ports private|public PORT... who may reach them: Tailscale and addresses with "allow --private", or everybody
  lazysec-worker ports confirm                keep them private; otherwise they open again after 10 minutes
  lazysec-worker sources                      which logs would be read
  lazysec-worker install [--yes] [--blocking on|off] [--updates on|off|early] [--nginx-log on|off]   from the unpacked download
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
    if (['--config', '--data', '--modules', '--auto', '--blocking', '--updates', '--nginx-log'].includes(a)) {
      const v = args[++i], allowed = ['--blocking', '--nginx-log'].includes(a) ? ['on', 'off'] : ['--auto', '--updates'].includes(a) ? SETTINGS : undefined
      if (!v) throw new Error(`${a} needs a value`)
      if (allowed && !allowed.includes(v)) throw new Error(`${a} can be ${allowed.join(', ')}`)
      given.set(a, v)
    } else if (['--read', '--block', '--write', '--all', '--yes', '--now', '--private'].includes(a)) flags.add(a)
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

/** A line from the terminal that is not shown while it is typed. */
async function hidden(question: string): Promise<string> {
  const tty = process.stdin.isTTY
  // First hide what is typed: a key can be pasted the moment the question appears.
  if (tty) process.stdin.setRawMode(true)
  process.stdout.write(tty ? question : '')
  let line = ''
  try {
    for await (const part of process.stdin) for (const c of part.toString()) {
      if (c === '\r' || c === '\n') return line
      if (c === '\u0003') throw new Error('Nothing was changed')
      line = c === '\u007f' ? line.slice(0, -1) : line + c
    }
    return line
  } finally { if (tty) { process.stdin.setRawMode(false); process.stdout.write('\n') } }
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
      const abuse = new Abuse(engine, store, blocker, ownAddresses, crawler), names = new Names(store, async (host, nets) => { engine.reload(); await blocker.unblock(nets, `allowed: ${host}`); await blocker.sync() })
      const api = new Api(engine, store, new Keys(keyFile), config.port, config.name, config.tailscale), sources = new Sources(engine, api.publish)
      api.sources = sources; api.blocker = blocker; api.catalog = catalog; api.abuse = abuse; api.names = names
      const websites = api.websites = new Websites(engine, store, folders.data), tell = () => { try { websites.sync(Date.now()) } catch (e) { console.error('Websites:', (e as Error).message) } }
      tell()
      catalog.containers = () => sources.containers
      if (BUILD.signers) api.updates = { setting: config.updates, state: readState, request: REQUEST }
      const ports = api.ports = new Ports(store)
      await blocker.sync(); await ports.sync(Date.now())
      const tidy = () => { engine.tidy(Date.now()); store.prune(Date.now(), config.keep_days) }
      tidy()
      void names.look(Date.now()); void abuse.tick()
      const timer = setInterval(tidy, 600000), often = setInterval(() => { void engine.people.tidy(Date.now(), crawler, ip => !!engine.spared(ip)).catch(e => console.error('Suspects:', (e as Error).message)); void names.look(Date.now()); tell(); void ports.sync(Date.now()) }, 5000)
      console.log(`lazysec-worker ${VERSION} ${config.blocking ? 'watches and blocks' : 'only watches'}, with: ${engine.modules.map(m => m.name).join(', ') || 'no modules'}. API on ${api.listening().join(' and ')}`)
      if (!readKeys(keyFile).length) console.log('There is no key yet: sudo lazysec-worker key add NAME --write')
      await new Promise<void>(stop => { process.on('SIGTERM', stop); process.on('SIGINT', stop) })
      clearInterval(timer); clearInterval(often); sources.close(); engine.people.save(); abuse.close(); blocker.close(); api.close(); store.close()
      return 0
    }
    case 'install': return install({ yes: flags.has('--yes'), blocking: given.get('--blocking'), updates: given.get('--updates'), nginx: given.get('--nginx-log') })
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
      for (const b of list) console.log(`${b.ip.padEnd(24)} ${b.until >= FOREVER ? '   forever ' : `${String(Math.ceil((b.until - now) / 3600000)).padStart(4)} h left `} ${b.reason}${b.rule === 'by-hand' ? ` (${b.why})` : ''}`)
      console.log(list.length ? `${list.length} blocked` : 'Nobody is blocked'); store.close()
      return 0
    }
    case 'check': {
      const ip = second ? address(second.split('/')[0]!) : undefined
      if (!ip) throw new Error('Usage: lazysec-worker check IP')
      // Rules only give their words here, so modules that are off count too.
      const store = openStore(folders.data, true), engine = new Engine(new Catalog(folders.modules, join(folders.config, 'modules'), store, readConfig(folders.config).modules).modules, store, ownAddresses), blocker = new Blocker(engine, store, new Firewall(0, '/none'), undefined, true), abuse = new Abuse(engine, store, blocker, ownAddresses, crawler)
      try {
        for (const l of describe(lookup(engine, abuse, ip, Date.now()), Date.now())) console.log(l)
        const s = await abuse.look(ip)
        if (typeof s === 'string') console.log(`\nAbuseIPDB: ${s}`)
        else console.log(`\nAbuseIPDB: ${s.score}%, ${s.reports} reports in 90 days by ${s.people} people${s.last ? `, last ${s.last.slice(0, 10)}` : ''}\n  ${[s.use, s.provider, s.domain, s.country, s.tor ? 'Tor' : ''].filter(Boolean).join(', ') || 'nothing else is known'}`)
      } finally { abuse.close(); blocker.close(); store.close() }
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
      // Otherwise the list would block the same addresses again in a moment.
      const abuse = store.settings<object>('abuse'), listed = all ? store.listed().length > 0 && abuse.get('list') as unknown !== false : store.listed().includes(ip!)
      if (listed && all) { store.set('abuse', 'list', false); console.log('The AbuseIPDB list is turned off. It can be turned on again in the interface.') }
      else if (listed) { store.set('abuse', 'skip', [...new Set([...(abuse.get('skip') as string[] | undefined ?? []), ip!])]); console.log('It is on the AbuseIPDB list, which will not block it any more.') }
      store.changed('the server', `unblocked ${all ? 'everybody' : ip}`, Date.now()); store.close()
      if (!ended.length && listed) return 0
      console.log(ended.length ? `Unblocked: ${ended.length > 20 ? `${ended.length} addresses` : ended.join(', ')}` : 'Nobody was blocked')
      return 0
    }
    case 'allow': {
      const net = second ? network(second) : undefined
      if (second && !net && new RegExp(HOST_NAME).test(second)) {
        if (!third || third.length > 80 || /\p{C}/u.test(third)) throw new Error('Usage: lazysec-worker allow HOST NAME')
        const store = openStore(folders.data), host = second.toLowerCase(), now = Date.now()
        if (!store.allowName(host, third, 'the server', now)) console.log('It was already on the list')
        else store.changed('the server', `allowed the address of ${host} (${third})`, now)
        if (flags.has('--private')) { store.mayOpen('names', store.names().find(n => n.host === host)!.id, true); store.changed('the server', `${host} may open private websites and ports`, now) }
        await new Names(store, async (_, nets) => undo(store, nets, `allowed: ${host}`, now)).look(now)
        const n = store.names().find(n => n.host === host); store.close()
        console.log(n?.ips.length ? `${host} is now at ${n.ips.join(', ')}. That is never blocked, and it is looked up again every 5 minutes.` : `${n?.problem || 'Its address is not known yet'}. It is tried again every minute.`)
        return 0
      }
      if (!net || !third || third.length > 80 || /\p{C}/u.test(third)) throw new Error('Usage: lazysec-worker allow IP NAME')
      const firewall = new Firewall(readConfig(folders.config).port)
      if (net.from === net.to) await firewall.remove(visitor(address(second!)!)).catch(() => {})
      const store = openStore(folders.data), [ip, size] = second!.split('/')
      if (!store.allow(size ? `${address(ip!)}/${size}` : address(ip!)!, third, 'the server', Date.now())) console.log('It was already on the list')
      if (flags.has('--private')) store.mayOpen('allowed', store.allowed().find(a => a.ip === (size ? `${address(ip!)}/${size}` : address(ip!)))!.id, true)
      undo(store, [net], 'allowed on the server', Date.now()); store.changed('the server', `allowed ${second} (${third})${flags.has('--private') ? ', also to open private websites and ports' : ''}`, Date.now()); store.close()
      console.log(`${second} is never blocked from now on${flags.has('--private') ? ', and may open private websites and ports' : ''}.`)
      return 0
    }
    case 'abuseipdb': {
      if (second === 'off') { const store = openStore(folders.data); store.set('abuse', 'key', undefined); store.changed('the server', 'AbuseIPDB: the key was removed', Date.now()); store.close(); console.log('AbuseIPDB is off, and the key is removed from this server.'); return 0 }
      if (second !== 'key') throw new Error('Usage: lazysec-worker abuseipdb key, or abuseipdb off')
      console.log('Make a key on https://www.abuseipdb.com/account/api and paste it here.\nAttackers are then looked up, and blocked at once if others know them. Clear attacks are reported to AbuseIPDB,\nwhich is public: only the address and a fixed text. You can turn reports off in the interface.')
      const key = (await hidden('API key (not shown): ')).trim()
      if (!/^[A-Za-z0-9]{20,200}$/.test(key)) throw new Error('That does not look like an API key. Nothing was changed')
      const store = openStore(folders.data), engine = new Engine([], store), blocker = new Blocker(engine, store, new Firewall(0, '/none'), undefined, true), abuse = new Abuse(engine, store, blocker, ownAddresses, crawler), wrong = await abuse.change({ key })
      abuse.close(); blocker.close()
      if (!wrong) store.changed('the server', 'AbuseIPDB: a new key', Date.now())
      store.close()
      if (wrong) throw new Error(wrong)
      console.log('The key works and is saved on this server.')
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
    case 'nginx-log': {
      if (second !== 'on' && second !== 'off') throw new Error('Usage: lazysec-worker nginx-log on, or nginx-log off')
      return nginxLog(second === 'on', flags.has('--yes'), loadAll(folders.modules))
    }
    case 'docker': {
      if (second === 'on') return dockerOn(flags.has('--yes'), loadAll(folders.modules))
      if (second === 'off') return dockerOff()
      throw new Error('Usage: lazysec-worker docker on, or docker off')
    }
    case 'addon': {
      if (second === 'list' && !third) { for (const a of listAddons()) console.log(`${a.name.padEnd(10)} ${{ on: `added, ${a.version}`, off: 'could be added', missing: 'does not fit' }[a.state].padEnd(16)} ${a.title}: ${a.text || a.description}`); return 0 }
      if (second === 'add') return addAddon(third, flags.has('--yes'))
      if (second === 'remove') {
        const code = removeAddon(third, flags.has('--yes'))
        if (code === 0 && existsSync(join(folders.data, 'lazysec.db'))) { const store = openStore(folders.data); forgetWebsites(store, folders.data); store.changed('the server', `removed the add-on ${third}`, Date.now()); store.close() }
        return code
      }
      throw new Error('Usage: lazysec-worker addon list, addon add NAME, or addon remove NAME')
    }
    case 'refused': {
      const store = openStore(folders.data), catalog = new Catalog(folders.modules, join(folders.config, 'modules'), store, readConfig(folders.config).modules), engine = new Engine(catalog.active(), store), websites = new Websites(engine, store, folders.data), ids = websites.refused(), past = websites.refusals(Date.now()), plain = (s: string) => s.replace(/\p{C}/gu, '?').slice(0, 120)
      store.close()
      console.log(ids.length ? `Refused at once${websites.here ? '' : ', with the add-on nginx'}, from every address:\n${ids.map(id => `  ${id.padEnd(18)} ${engine.rules.get(id)!.explain}`).join('\n')}` : 'No rule is refused at once.')
      if (ids.length) console.log(`\nIn the last 7 days, ${past.total} requests matched. ${past.passed ? `${past.passed} of them got a normal answer:` : 'None of them got a normal answer.'}`)
      for (const g of past.list.filter(g => g.passed).slice(0, 15)) console.log(`  ${String(g.passed).padStart(5)}x  ${plain(g.site + g.path)}  (${g.rule})`)
      return 0
    }
    case 'sites': case 'site': {
      const store = openStore(folders.data), websites = new Websites(new Engine([], store), store, folders.data), f = websites.facts(Date.now())
      try {
        if (!websites.here) throw new Error('This needs the add-on nginx: sudo lazysec-worker addon add nginx')
        if (command === 'site') {
          const s = f.sites.find(s => (s.name || '(no name)') === third || s.names.includes(third ?? ''))
          if ((second !== 'private' && second !== 'public') || !third) throw new Error('Usage: lazysec-worker site private|public NAME')
          if (!s) throw new Error(`There is no website ${third}. See: sudo lazysec-worker sites`)
          if (second === 'private' && (f.closed || s.problem)) throw new Error(`It cannot be made private: ${f.closed || s.problem}`)
          if (second === 'private' && !f.friends) throw new Error('Nobody could open it. First: sudo lazysec-worker allow IP NAME --private')
          websites.setSite(s.name, second === 'private'); store.changed('the server', `website ${s.name || '(no name)'} is ${second}`, Date.now())
          console.log(`${s.name || '(no name)'} becomes ${second} in a few seconds. Look: sudo lazysec-worker sites`)
          return 0
        }
        if (second === 'new') {
          if (third !== 'private' && third !== 'public') throw new Error('Usage: lazysec-worker sites new private|public')
          if (third === 'private' && f.closed) throw new Error(`Websites cannot be made private here. ${f.closed}`)
          websites.startPrivate(third === 'private'); store.changed('the server', `new websites begin as ${third}`, Date.now())
          console.log(`Websites that you add later begin as ${third}, in a few seconds. Those that are here now stay as they are.`)
          return 0
        }
        if (second) throw new Error('Usage: lazysec-worker sites, or sites new private|public')
        for (const s of f.sites) console.log(`${s.private ? 'private' : 'public '}  ${s.ready || !s.private ? '' : 'NOT DONE  '}${s.name || '(no name)'}${s.names.length > 1 ? `  (${s.names.slice(1, 5).join(', ')})` : ''}${s.problem ? `  ${s.problem}` : ''}`)
        console.log(`\n${f.friends} addresses may open private websites. New ones begin as ${f.fresh ? 'private' : 'public'}. ${websites.result()?.rules.length || 'No'} rules are refused at once: sudo lazysec-worker refused${f.state === 'problem' ? `\nPROBLEM: ${f.text}` : ''}`)
        return f.state === 'problem' ? 1 : 0
      } finally { store.close() }
    }
    case 'ports': {
      const list = words.slice(2).map(w => /^[0-9]{1,5}$/.test(w) ? Number(w) : 0), close = second === 'private', now = Date.now()
      if (second && !(second === 'confirm' && !list.length) && !((close || second === 'public') && list.length && list.every(isPort))) throw new Error('Usage: lazysec-worker ports, ports private PORT, ports public PORT, or ports confirm')
      // While it still has the rights: this also helps if the service does not run.
      if (second === 'public') await openNow(list)
      const stands = await portsTableExists(), store = openStore(folders.data), ports = new Ports(store)
      try {
        const why = second === 'confirm' ? ports.confirm('the server', now) : second ? await ports.change(list, close, 'the server', now) : ''
        if (why) throw new Error(why)
        if (second === 'confirm') { console.log(`Kept private: ${ports.closed.join(', ')}`); return 0 }
        if (close) { console.log(`${list.join(', ')}: private in a few seconds, open only for Tailscale, this server itself and addresses that were allowed with --private.\nCheck that everything works, then keep it: sudo lazysec-worker ports confirm\nOtherwise it opens again in 10 minutes.`); return 0 }
        if (second) { console.log(`${list.join(', ')}: lazysec no longer closes it.`); return 0 }
        const f = await ports.facts(now), lost = f.list.some(p => p.private) && !stands
        console.log(`Interfaces to the internet: ${f.links.join(', ') || 'none found'}\n`)
        for (const p of f.list) console.log(`${String(p.port).padStart(6)}  ${p.protocols.join('+').padEnd(8)} ${(p.private ? p.trial ? 'on trial' : 'private' : 'public').padEnd(9)} ${p.service.padEnd(24)} ${[p.what + (p.what && !p.private && !p.fixed ? ': should be private' : ''), p.fixed, p.protocols.length ? '' : 'nothing listens here now'].filter(Boolean).join('. ')}`.trimEnd())
        console.log(`\nPublic means that lazysec does not close it; another firewall still can.${f.until ? `\nOn trial for ${Math.ceil((f.until - now) / 60000)} more minutes. Keep it: sudo lazysec-worker ports confirm` : ''}${f.text ? `\nPROBLEM: ${f.text}` : lost ? '\nPROBLEM: the private ports are not closed now. See: journalctl -u lazysec-worker' : ''}`)
        return lost || f.text ? 1 : 0
      } finally { store.close() }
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
