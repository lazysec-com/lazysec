/** lazysec: the interface. Runs on your own computer and opens in the browser. */
import { homedir } from 'node:os'
import { join } from 'node:path'
import { parseArgs } from 'node:util'
import { App } from './server.ts'
import { Vault } from './vault.ts'

const HELP = `lazysec                     start, and open http://localhost:9120

  --port NUMBER             another port
  --bind ADDRESS            also on this address, for your other devices: your Tailscale address, or the word tailscale
  --no-open                 do not open the browser
  --data FOLDER             where the encrypted servers are kept (~/.config/lazysec)
  --name NAME --cert FILE --key FILE
                            with HTTPS, to install it on a phone. On the Tailscale address, unless --bind says otherwise`
try {
  const { values: v } = parseArgs({ options: { port: { type: 'string', default: '9120' }, bind: { type: 'string' }, data: { type: 'string', default: join(homedir(), '.config/lazysec') }, web: { type: 'string', default: join(import.meta.dir, '../../../dist/web/browser') }, name: { type: 'string' }, cert: { type: 'string' }, key: { type: 'string' }, 'no-open': { type: 'boolean' }, dev: { type: 'boolean' }, help: { type: 'boolean', short: 'h' } } })
  if (v.help) { console.log(HELP); process.exit(0) }
  const port = Number(v.port)
  if (!Number.isInteger(port) || port < 1024 || port > 65535) throw new Error('--port must be between 1024 and 65535')
  if (v.name !== undefined && !/^(?=.{4,200}$)[a-z0-9-]+(\.[a-z0-9-]+)+$/.test(v.name)) throw new Error('--name must be a name such as lazysec.example.com')
  if (!!v.name !== !!v.cert || !!v.name !== !!v.key) throw new Error('--name, --cert and --key belong together')
  const app = new App(new Vault(join(v.data, 'servers.vault')), { port, web: v.web, dev: v.dev, bind: v.bind, name: v.name, cert: v.cert, key: v.key })
  console.log(`lazysec runs:\n${app.addresses.map(a => `  ${a}`).join('\n')}\n\nStop it with Ctrl+C.`)
  if (!v['no-open'] && process.stdout.isTTY) Bun.spawn([process.platform === 'darwin' ? '/usr/bin/open' : 'xdg-open', app.addresses[0]!], { stdio: ['ignore', 'ignore', 'ignore'] })
  await new Promise<void>(stop => { process.on('SIGINT', stop); process.on('SIGTERM', stop) })
  app.close(); process.exit(0)
} catch (e) {
  const { message, code } = e as Error & { code?: string }
  console.error(`Error: ${code === 'EADDRINUSE' ? 'this port is in use. Does lazysec run already? Otherwise choose another with --port' : code === 'EADDRNOTAVAIL' ? `${process.argv.includes('--bind') ? 'the address after --bind' : 'this address'} does not belong to this computer` : message}`); process.exit(1)
}
