/** The page in a real browser, with two real workers and a stand-in for the firewall: bun tests/page.ts [folder for pictures]
 *  With --stay it keeps running, to look at it yourself. */
import { cpSync, existsSync, mkdtempSync, readdirSync, readFileSync, renameSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { writeInvite, type Right } from '../packages/api/src/index.ts'
import { App } from '../packages/app/src/server.ts'
import { Vault } from '../packages/app/src/vault.ts'
import { Blocker } from '../packages/worker/src/blocker.ts'
import { Catalog } from '../packages/worker/src/catalog.ts'
import { Engine } from '../packages/worker/src/engine.ts'
import { Firewall } from '../packages/worker/src/firewall.ts'
import { addKey, Keys } from '../packages/worker/src/keys.ts'
import { loadAll } from '../packages/worker/src/modules.ts'
import { Api } from '../packages/worker/src/server.ts'
import { Store } from '../packages/worker/src/store.ts'

const pictures = process.argv.slice(2).find(a => !a.startsWith('--')), PORT = 21000 + process.pid % 9000, PASSWORD = 'correct horse battery'
const temp = mkdtempSync(join(tmpdir(), 'lazysec-page-')), MODULES = process.env.LAZYSEC_MODULES ?? join(import.meta.dir, '../../lazysec-modules'), all = loadAll(MODULES), nginx = all.find(m => m.name === 'nginx')!
const chrome = [process.env.CHROME ?? '', '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome', '/usr/bin/google-chrome', '/usr/bin/chromium'].find(existsSync)
if (!chrome) throw new Error('There is no Chrome here. Set CHROME')
class Fake extends Firewall { override add = async () => true; override remove = async () => true; override sync = async () => true; override clear = async () => true }
let looks = false // what the servers have besides Nginx
const server = (name: string, mode: 'block' | 'watch', right: Right, port: number) => {
  const store = new Store(':memory:'), engine = new Engine(all, store, () => [], mode), file = join(temp, name), key = addKey(file, 'page', right), api = new Api(engine, store, new Keys(file), port, name, false)
  const inDocker = name === 'web-2'
  api.sources = { states: () => inDocker ? [{ module: 'nginx', name: 'container shop-nginx-1', state: 'reading', text: '' }] : [], use: () => {}, get containers() { return inDocker ? [1, 2, 3] : [] }, get docker() { return { state: inDocker ? 'on' : 'off', text: '' } } } as any
  api.catalog = new Catalog(MODULES, '/none', store, undefined, m => m.name === 'nginx' || looks ? `${m.name} is running` : '')
  api.blocker = new Blocker(engine, store, new Fake(port, '/none'), async () => undefined)
  return { api, text: writeInvite({ name, address: '127.0.0.1', port, key }), see: (ip: string, ...paths: string[]) => api.publish(engine.take(nginx, paths.map(p => ({ text: `${ip} - - [01/Jan/2027:10:00:00 +0000] "GET ${p} HTTP/1.1" 404 9 "-" "-"` })), Date.now())), close: () => { api.blocker!.close(); api.close(); store.close() } }
}
const one = server('web-1', 'block', 'write', PORT + 1), two = server('web-2', 'watch', 'read', PORT + 2)
const web = join(temp, 'web'); cpSync(join(import.meta.dir, '../dist/web/browser'), web, { recursive: true })
const app = new App(new Vault(join(temp, 'servers.vault')), { port: PORT, web, dev: true })
const browser = Bun.spawn([chrome, '--headless=new', '--remote-debugging-port=0', `--user-data-dir=${join(temp, 'chrome')}`, '--no-first-run', '--disable-background-networking', '--hide-scrollbars', ...(process.env.CI ? ['--no-sandbox'] : []), 'about:blank'], { stdout: 'ignore', stderr: 'ignore' })
let failed = 0, n = 0
try {
  const portFile = join(temp, 'chrome/DevToolsActivePort')
  for (let i = 0; i < 200 && !existsSync(portFile); i++) await Bun.sleep(50)
  await Bun.sleep(100)
  const debug = (await Bun.file(portFile).text()).split('\n')[0], tab = ((await (await fetch(`http://127.0.0.1:${debug}/json`)).json()) as any[]).find(t => t.type === 'page'), ws = new WebSocket(tab.webSocketDebuggerUrl)
  await new Promise(r => { ws.onopen = r })
  const answers = new Map<number, (v: any) => void>(), problems: string[] = []; let next = 0
  ws.onmessage = m => { const v = JSON.parse(String(m.data)); if (v.id) answers.get(v.id)?.(v); else if (v.method === 'Runtime.exceptionThrown') problems.push(v.params.exceptionDetails.exception?.description ?? 'exception'); else if (v.method === 'Log.entryAdded' && v.params.entry.level === 'error') problems.push(`${v.params.entry.text} ${v.params.entry.url ?? ''}`) }
  const cdp = (method: string, params = {}) => new Promise<any>((ok, no) => { const id = ++next; answers.set(id, v => { answers.delete(id); if (v.error) no(new Error(v.error.message)); else ok(v.result) }); ws.send(JSON.stringify({ id, method, params })) })
  const js = async (code: string) => { const r = await cdp('Runtime.evaluate', { expression: code, awaitPromise: true, returnByValue: true }); if (r.exceptionDetails) throw new Error(r.exceptionDetails.exception?.description ?? code); return r.result.value }
  const sees = async (text: string, where = 'document.body') => { for (let i = 0; i < 100; i++) { if (await js(`(${where}?.innerText ?? '').includes(${JSON.stringify(text)})`)) return; await Bun.sleep(50) } throw new Error(`"${text}" does not appear. There is: ${(await js('document.body.innerText')).slice(0, 600)}`) }
  const press = (text: string, where = 'document') => js(`(() => { const b = [...${where}.querySelectorAll('button, a, summary')].find(x => x.innerText.trim() === ${JSON.stringify(text)} && x.offsetParent); if (!b) throw new Error('no button ' + ${JSON.stringify(text)}); b.click() })()`)
  const fill = (css: string, text: string) => js(`(() => { const i = document.querySelector(${JSON.stringify(css)}); i.value = ${JSON.stringify(text)}; i.dispatchEvent(new Event('input', { bubbles: true })) })()`)
  const size = (width: number, height: number, mobile: boolean, dark = true) => Promise.all([cdp('Emulation.setDeviceMetricsOverride', { width, height, deviceScaleFactor: 2, mobile }), cdp('Emulation.setEmulatedMedia', { features: [{ name: 'prefers-color-scheme', value: dark ? 'dark' : 'light' }] })])
  const picture = async (name: string) => { if (!pictures) return; await Bun.sleep(150); writeFileSync(join(pictures, `${++n}-${name}.png`), Buffer.from((await cdp('Page.captureScreenshot')).data, 'base64')) }
  const wide = async (name: string) => { const w = await js('document.documentElement.scrollWidth - innerWidth'); if (w > 0) throw new Error(`${name} is ${w} pixels too wide for the screen`) }
  const open = 'document.querySelector("dialog[open]")'
  const step = async (what: string, work: () => Promise<void>) => { if (failed) return; try { await work(); console.log(`ok ${what}`) } catch (e) { failed++; console.log(`FAILED ${what}: ${(e as Error).message}`); await picture('failed') } }

  await cdp('Runtime.enable'); await cdp('Log.enable'); await cdp('Page.enable'); await size(390, 844, true)
  await cdp('Page.navigate', { url: `http://localhost:${PORT}/` })
  await step('a first password is chosen, and a mistake in it is noticed', async () => {
    await sees('Choose a password'); await fill('#password', PASSWORD); await fill('#again', 'something else'); await press('Start'); await sees('not the same'); await picture('password')
    await fill('#again', PASSWORD); await press('Start'); await sees('There are no servers yet')
  })
  await step('two servers are added with their texts; a wrong one is refused', async () => {
    await press('Add a server'); await sees('Connection text'); await fill('#text', 'lzc_wrong'); await press('Add'); await sees('not a complete connection text'); await picture('add')
    await fill('#text', one.text); await press('Add'); await sees('Full access'); await press('Add a server'); await fill('#text', two.text); await press('Add'); await sees('Read access'); await sees('Only watches')
    if (await js('document.querySelector("#text")')) throw new Error('the form is still open')
  })
  await step('attacks on both servers appear while they happen', async () => {
    await press('Live'); await sees('No attacks yet'); one.see('203.0.113.9', '/.env', '/wp-login.php'); two.see('198.51.100.20', '/.git/config'); await sees('203.0.113.9'); await sees('198.51.100.20'); await sees('web-2'); await sees('Looks for .env files with passwords'); await sees('Tries to download the source code'); await sees('Also: Asks for a page that does not exist'); await wide('Live'); await picture('live')
  })
  await step('texts from an attacker stay text', async () => { one.see('203.0.113.66', '/<img/src=x/onerror=window.hacked=1>/.env'); await sees('onerror='); if (await js('window.hacked || document.querySelector("main img")')) throw new Error('the page ran it') })
  await step('pausing holds the list', async () => { await press('Pause'); one.see('203.0.113.77', '/.env'); await sees('1 new'); if (await js('document.body.innerText.includes("203.0.113.77")')) throw new Error('it did not wait'); await js(`[...document.querySelectorAll('button')].find(b => b.innerText.startsWith('Continue')).click()`); await sees('203.0.113.77') })
  await step('blocking: only where it is possible, and the answer is shown', async () => {
    await js(`[...document.querySelectorAll('li')].find(l => l.innerText.includes('203.0.113.9')).querySelector('button.col-start-2').click()`); await sees('this key only reads', open); await picture('block'); await press('Block', open); await sees('web-1: blocked', open); await press('Close', open)
    await press('Blocked'); await sees('203.0.113.9'); await wide('Blocked'); await picture('blocked'); await press('Unblock'); await sees('Nobody is blocked now'); await press('All decisions'); await sees('unblocked')
  })
  await step('full access changes a rule and the allowed list; read access shows no buttons', async () => {
    await press('Servers'); await js(`[...document.querySelectorAll('a')].find(a => a.innerText.includes('web-1')).click()`); await sees('in 24 hours'); await wide('Rules'); await picture('rules')
    await js(`(() => { const s = document.querySelector('main select'); s.value = 'off'; s.dispatchEvent(new Event('change', { bubbles: true })) })()`); await sees('is changed.')
    looks = true; await press('Modules'); await sees('ssh is running'); await sees('suggested'); await sees('lazysec-worker docker on'); await wide('Modules'); await picture('modules'); await press('Turn on'); await sees('It reads what happens from now on'); await js(`[...document.querySelectorAll('main li')].find(l => l.innerText.includes('ssh')).querySelector('button').click()`); await sees('remembers who logged in', open); await press('Turn off', open); await sees('ssh is off.')
    await press('Limits'); await sees('seconds'); await wide('Limits'); await press('Never blocked'); await sees('Nothing here yet'); await fill('input[aria-label="Address or network"]', '203.0.113.0/24'); await fill('input[aria-label="Name"]', 'office'); await press('Never block'); await sees('by page')
    await press('Changes'); await sees('allowed 203.0.113.0/24'); await js('history.back()'); await sees('Read access'); await js(`[...document.querySelectorAll('a')].find(a => a.innerText.includes('web-2')).click()`); await sees('in 24 hours'); if (await js('document.querySelectorAll("main select").length')) throw new Error('a read key shows choices')
    await press('Modules'); await sees('Reads the logs of shop-nginx-1'); await sees('3 running'); await wide('Docker'); await picture('docker')
  })
  await step('it also fits a large screen, and light colours', async () => { await size(1280, 800, false); await press('Live'); await sees('203.0.113.9'); await wide('Live'); await picture('live-wide'); await size(1280, 800, false, false); await press('Servers'); await sees('web-1'); await picture('servers-light') })
  await step('a reload keeps the session; locking ends it, and the password brings everything back', async () => {
    await cdp('Page.reload'); await sees('web-1'); await press('Lock'); await sees('Lock lazysec?'); await press('Lock', open); await sees('Unlock'); await fill('#password', 'not the password'); await press('Unlock'); await sees('not right'); await fill('#password', PASSWORD); await press('Unlock'); await sees('web-1')
  })
  await step('a new build of the page loads itself, once, and nobody has to log in again', async () => {
    await js('window.old = 1'); const main = readdirSync(web).find(f => /^main-.*js$/.test(f))!, index = join(web, 'index.html'), loads = () => js('performance.timeOrigin')
    renameSync(join(web, main), join(web, 'main-AAAAAAAA.js')); writeFileSync(index, readFileSync(index, 'utf8').replaceAll(main, 'main-AAAAAAAA.js'))
    for (let i = 0; i < 100 && await js('window.old ?? 0').catch(() => 1); i++) await Bun.sleep(50)
    if (await js('window.old ?? 0')) throw new Error('the page is still the old one')
    await sees('web-1'); const first = await loads(); await Bun.sleep(1500); if (await loads() !== first) throw new Error('it keeps loading')
  })
  await step('a forgotten password: cancelling keeps everything, a yes starts again', async () => {
    await press('Lock'); await press('Lock', open); await sees('Forgot the password?'); await press('Forgot the password?'); await sees('also removes all saved servers', open); await picture('forgot'); await press('Cancel', open); await sees('Unlock')
    await press('Forgot the password?'); await press('Clear password and servers', open); await sees('Choose a password'); await fill('#password', PASSWORD); await fill('#again', PASSWORD); await press('Start'); await sees('Connection text'); if (app.workers.states().length) throw new Error('a server is left')
  })
  await step('nothing was refused by the content policy, and nothing crashed', async () => { const bad = problems.filter(p => !/status of (400|401)/.test(p)); if (bad.length) throw new Error(bad.join('\n')) })
  if (process.argv.includes('--stay')) { console.log(`http://localhost:${PORT} with the password "${PASSWORD}". Stop with Ctrl+C`); await new Promise(() => {}) }
} finally { browser.kill(); await browser.exited; app.close(); one.close(); two.close(); rmSync(temp, { recursive: true, force: true, maxRetries: 5, retryDelay: 200 }) }
process.exit(failed ? 1 : 0)
