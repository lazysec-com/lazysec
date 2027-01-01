/** The page in a real browser, with two real workers and a stand-in for the firewall: bun tests/page.ts [folder for pictures]
 *  With --stay it keeps running, to look at it yourself. */
import { cpSync, existsSync, mkdtempSync, readdirSync, readFileSync, renameSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { writeInvite, type Right } from '../packages/api/src/index.ts'
import { App } from '../packages/app/src/server.ts'
import { Vault } from '../packages/app/src/vault.ts'
import { Abuse } from '../packages/worker/src/abuse.ts'
import { Blocker } from '../packages/worker/src/blocker.ts'
import { Catalog } from '../packages/worker/src/catalog.ts'
import { Engine } from '../packages/worker/src/engine.ts'
import { Firewall } from '../packages/worker/src/firewall.ts'
import { addKey, Keys } from '../packages/worker/src/keys.ts'
import { loadAll } from '../packages/worker/src/modules.ts'
import { Api } from '../packages/worker/src/server.ts'
import { Names } from '../packages/worker/src/names.ts'
import { Store } from '../packages/worker/src/store.ts'

const pictures = process.argv.slice(2).find(a => !a.startsWith('--')), PORT = 21000 + process.pid % 9000, PASSWORD = 'correct horse battery'
const temp = mkdtempSync(join(tmpdir(), 'lazysec-page-')), MODULES = process.env.LAZYSEC_MODULES ?? join(import.meta.dir, '../../lazysec-modules'), all = loadAll(MODULES), nginx = all.find(m => m.name === 'nginx')!
const chrome = [process.env.CHROME ?? '', '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome', '/usr/bin/google-chrome', '/usr/bin/chromium'].find(existsSync)
if (!chrome) throw new Error('There is no Chrome here. Set CHROME')
class Fake extends Firewall { override add = async () => true; override remove = async () => true; override sync = async () => true; override clear = async () => true }
const stamp = () => { const [, d, m, y, t] = new Date().toUTCString().split(/[ ,]+/); return `${d}/${m}/${y}:${t} +0000` }
/** A stand-in for AbuseIPDB. */
const KEY = 'a1'.repeat(40), others = Bun.serve({ port: 0, hostname: '127.0.0.1', fetch: r => r.headers.get('key') !== KEY ? Response.json({}, { status: 401 }) : Response.json({ data: r.url.includes('blacklist') ? [{ ipAddress: '192.0.2.200' }] : { abuseConfidenceScore: 7, totalReports: 12, numDistinctUsers: 4, isp: 'Example Hosting', countryCode: 'NL' } }) })
let looks = false // what the servers have besides Nginx
const server = (name: string, mode: 'block' | 'watch', right: Right, port: number) => {
  const store = new Store(':memory:'), engine = new Engine(all, store, () => [], mode), file = join(temp, name), key = addKey(file, 'page', right), api = new Api(engine, store, new Keys(file), port, name, false)
  const inDocker = name === 'web-2'
  api.sources = { states: () => inDocker ? [{ module: 'nginx', name: 'container shop-nginx-1', state: 'reading', text: '' }] : [], use: () => {}, get containers() { return inDocker ? [1, 2, 3] : [] }, get docker() { return { state: inDocker ? 'on' : 'off', text: '' } } } as any
  api.catalog = new Catalog(MODULES, '/none', store, undefined, m => m.name === 'nginx' || looks ? `${m.name} is running` : '')
  api.blocker = new Blocker(engine, store, new Fake(port, '/none'), async () => undefined)
  const abuse = api.abuse = new Abuse(engine, store, api.blocker, () => [], async () => undefined, `http://127.0.0.1:${others.port}`)
  api.names = new Names(store, async () => engine.reload(), async () => ['203.0.113.222'])
  const line = (ip: string, path: string, status = 404, method = 'GET', size = 9) => ({ text: `${ip} - - [${stamp()}] "${method} ${path} HTTP/1.1" ${status} ${size} "-" "-"` })
  return { suspect: async (ip: string) => { api.publish(engine.take(nginx, [line(ip, '/.env'), line(ip, '/login', 200, 'POST'), line(ip, '/account', 200, 'GET', 900)], Date.now())); await engine.people.tidy(Date.now(), async () => undefined, () => false) },
    api, text: writeInvite({ name, address: '127.0.0.1', port, key }), see: (ip: string, ...paths: string[]) => api.publish(engine.take(nginx, paths.map(p => ({ text: `${ip} - - [${stamp()}] "GET ${p} HTTP/1.1" 404 9 "-" "-"` })), Date.now(), 'nginx /var/log/nginx/access.log', 'x')), close: () => { abuse.close(); api.blocker!.close(); api.close(); store.close() } }
}
const one = server('web-1', 'block', 'write', PORT + 1), two = server('web-2', 'watch', 'read', PORT + 2), three = server('web-3', 'watch', 'write', PORT + 3)
three.see('203.0.113.40', '/')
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
  const go = (path: string) => js(`document.querySelector('nav a[href="${path}"]').click()`)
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
  await step('suspects: shown with a number, and gone once they are checked', async () => {
    await one.suspect('198.51.100.60'); await go('/suspects'); await sees('198.51.100.60'); await sees('Check now'); await sees('sent data once'); await wide('Suspects'); await picture('suspects'); await press('Checked'); await sees('Nobody to check')
  })
  await step('a network that attacks together is shown, and can be left alone again', async () => {
    for (const n of [1, 2, 3, 4, 5]) one.see(`198.51.100.${n}`, '/.env'); await go('/blocked'); await press('Networks'); await sees('198.51.100.0/24'); await sees('together'); await wide('Networks'); await picture('networks'); await press('Stop watching'); await sees('No network is watched')
  })
  await step('live: who is blocked, and everything by address', async () => {
    await go('/'); await sees('blocked'); await press('By address'); await sees('1×'); await wide('By address'); await picture('by-address'); await press('One by one')
  })
  await step('one address: what every server knows, and what others say', async () => {
    await press('198.51.100.2'); await sees('Look up an address'); await sees('Looks for .env files with passwords'); await sees('together'); await sees('web-2'); await press('Ask AbuseIPDB'); await sees('no AbuseIPDB key'); await wide('Look up'); await picture('address')
    await press('Unblock'); await sees('Unblocked.'); await fill('input[aria-label="Address"]', '203.0.113.99'); await press('Look up', 'document.querySelector("main")'); await sees('Nothing suspicious in the history')
  })
  await step('full access changes a rule and the allowed list; read access shows no buttons', async () => {
    await press('Servers'); await js(`[...document.querySelectorAll('a')].find(a => a.innerText.includes('web-1')).click()`); await sees('in 24 hours'); await wide('Rules'); await picture('rules')
    await js(`(() => { const s = document.querySelector('main select'); s.value = 'off'; s.dispatchEvent(new Event('change', { bubbles: true })) })()`); await sees('is changed.')
    looks = true; await press('Modules'); await sees('ssh is running'); await sees('suggested'); await sees('lazysec-worker docker on'); await wide('Modules'); await picture('modules'); await press('Turn on'); await sees('It reads what happens from now on'); await js(`[...document.querySelectorAll('main li')].find(l => l.innerText.includes('ssh')).querySelector('button').click()`); await sees('remembers who logged in', open); await press('Turn off', open); await sees('ssh is off.')
    await press('Limits'); await sees('seconds'); await wide('Limits'); await js(`(() => { const l = [...document.querySelectorAll('main li')].find(l => l.innerText.includes('web-attacks\\n') || l.innerText.trim().split('\\n').includes('web-attacks')); l.querySelector('input[aria-label="How many"]').value = 1; [...l.querySelectorAll('button')].find(b => b.innerText.trim() === 'Try').click() })()`); await sees('Compared with now'); await sees('normal answers'); await wide('Preview'); await picture('preview')
    await press('Show the last 7 days'); await sees('With the limits of now'); await picture('limits')
    await press('AbuseIPDB'); await sees('Your API key'); await fill('#abuse-key', 'b2'.repeat(40)); await press('Save'); await sees('does not accept the key'); await fill('#abuse-key', KEY); await press('Save'); await sees('The key works'); await sees('1 addresses, renewed'); if (await js('document.body.innerHTML.includes("a1a1a1")')) throw new Error('the key is on the page'); await wide('AbuseIPDB'); await picture('abuseipdb')
    await press('Never blocked'); await sees('Nothing here yet'); await fill('input[aria-label="Host name"]', 'home.example.com'); await fill('input[aria-label="Name of this host"]', 'home'); await press('Follow this name'); await sees('now 203.0.113.222'); await wide('Never blocked'); await picture('allowed'); await press('Remove', 'document.querySelector("main li")');  await sees('Nothing here yet'); await fill('input[aria-label="Address or network"]', '203.0.113.0/24'); await fill('input[aria-label="Name"]', 'office'); await press('Never block'); await sees('by page')
    await press('Changes'); await sees('allowed 203.0.113.0/24'); await js('history.back()'); await sees('Read access'); await js(`[...document.querySelectorAll('a')].find(a => a.innerText.includes('web-2')).click()`); await sees('in 24 hours'); if (await js('document.querySelectorAll("main select").length')) throw new Error('a read key shows choices')
    await press('Modules'); await sees('Reads the logs of shop-nginx-1'); await sees('3 running'); await wide('Docker'); await picture('docker')
  })
  await step('AbuseIPDB: one key for several servers, and what an older worker needs', async () => {
    await press('Servers'); await press('Add a server'); await fill('#text', three.text); await press('Add'); await sees('web-3'); const to = (name: string) => js(`[...document.querySelectorAll('main a')].find(a => a.innerText.includes('${name}')).click()`)
    await Bun.sleep(300); await press('Servers'); await to('web-3'); await sees('in 24 hours'); await press('Modules'); await sees('lazysec-worker nginx-log on'); await wide('Nginx log'); await picture('nginx-log')
    await press('AbuseIPDB'); await sees('Also save it on'); await js(`[...document.querySelectorAll('fieldset label')].find(l => l.innerText.includes('web-1')).querySelector('input').click()`); await sees('for each of these 2 servers'); if (await js('document.body.innerText.includes("web-2")')) throw new Error('a read key cannot do this')
    await fill('#abuse-key', KEY); await wide('One key'); await picture('one-key'); await press('Save'); await sees('saved on web-3, web-1'); await sees('of 500 requests')
    const link = app.workers.get(app.workers.states().find(s => s.name === 'web-3')!.id) as any; link.set({ worker: '0.6.0', can: link.state.can.filter((c: string) => !/abuse/i.test(c)) }); await sees('needs worker 0.7 or newer. This server runs 0.6.0'); await picture('old-worker')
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
  await step('nothing was refused by the content policy, and nothing crashed', async () => { const bad = problems.filter(p => !/status of (400|401|409)/.test(p)); if (bad.length) throw new Error(bad.join('\n')) })
  if (process.argv.includes('--stay')) { console.log(`http://localhost:${PORT} with the password "${PASSWORD}". Stop with Ctrl+C`); await new Promise(() => {}) }
} finally { browser.kill(); await browser.exited; app.close(); one.close(); two.close(); three.close(); void others.stop(true); rmSync(temp, { recursive: true, force: true, maxRetries: 5, retryDelay: 200 }) }
process.exit(failed ? 1 : 0)
