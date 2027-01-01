import { describe, expect, test } from 'bun:test'
import { join } from 'node:path'
import { Engine } from '../src/engine.ts'
import { loadAll } from '../src/modules.ts'
import { changes, planLog } from '../src/nginx-log.ts'
import { Store } from '../src/store.ts'

const reads = (log: string) => /^\/var\/log\/nginx\/[^/]*access[^/]*\.log$/.test(log)
const go = (files: Record<string, string>, on = true, usual = '') => planLog(new Map(Object.entries(files)), on, reads, usual)
/** What is changed can always be taken back to the letter. */
const both = (files: Record<string, string>, usual = '') => {
  const p = go(files, true, usual), next = { ...files, ...Object.fromEntries(p.files) }, again = go(next, true, usual), off = go(next, false)
  expect(again.files.size).toBe(0); expect({ ...next, ...Object.fromEntries(off.files) }).toEqual(files)
  return { ...p, next }
}
const COMBINED = `'$remote_addr - $remote_user [$time_local] "$request" ' '$status $body_bytes_sent "$http_referer" ' '"$http_user_agent"`

describe('the Nginx log', () => {
  test('logs in the usual format get the new one, in every file, and nothing else changes', () => {
    const main = 'events { }\nhttp {\n\t# access_log /var/log/nginx/access.log;\n\taccess_log /var/log/nginx/access.log;\n\tinclude sites/*;\n}\n'
    const { next, done, other } = both({ '/n/nginx.conf': main, '/n/sites/a': 'server { server_name "a;{b"; access_log /var/log/nginx/a.access.log buffer; }', '/n/sites/b': 'server {\n access_log off;\n location / { access_log  "/var/log/nginx/b-access.log" ; }\n access_log /srv/other.log;\n access_log syslog:server=192.0.2.1; return 200 "\\"access_log /var/log/nginx/x-access.log;"; }' })
    expect(next['/n/nginx.conf']).toStartWith("events { }\nhttp {\n    log_format lazysec '$remote_addr - "); expect(next['/n/nginx.conf']).toContain('\t# access_log /var/log/nginx/access.log;\n\taccess_log /var/log/nginx/access.log lazysec;\n')
    expect(next['/n/sites/b']).toContain('"/var/log/nginx/b-access.log" lazysec ;'); expect(next['/n/sites/b']).toContain('/srv/other.log;'); expect(next['/n/sites/b']).toContain('x-access.log;"')
    expect(other).toEqual(['/var/log/nginx/a.access.log']); expect(done).toBe(0)
    expect(changes(main, next['/n/nginx.conf']!).map(l => l.slice(0, 41))).toEqual(['+ log_format lazysec \'$remote_addr - $rem', '- access_log /var/log/nginx/access.log;', '+ access_log /var/log/nginx/access.log la'])
  })
  test('the format that Nginx itself ships with is made longer, one of your own is not', () => {
    const { next } = both({ '/n/nginx.conf': `http {\n log_format  main  ${COMBINED} "$http_x_forwarded_for"';\n access_log /var/log/nginx/access.log main;\n}` })
    expect(next['/n/nginx.conf']).toContain(`"$http_x_forwarded_for"' ' host="$host" port=`); expect(next['/n/nginx.conf']).not.toContain('log_format lazysec')
    expect(both({ '/n/nginx.conf': "http {\n log_format j escape=json '{\"a\":\"$host\"}'; access_log /var/log/nginx/access.log j if=$x; }" }).other).toEqual(['/var/log/nginx/access.log'])
    expect(both({ '/n/nginx.conf': `http {\n log_format w ${COMBINED} host="$host"'; access_log /var/log/nginx/access.log w; }` }).done).toBe(1)
  })
  test('what stands behind "http {" is never lost in a comment', () => {
    expect(() => go({ '/n': 'http { server_tokens off;\n access_log /var/log/nginx/access.log; }' })).toThrow('line of its own')
    expect(both({ '/n': 'http { # mine\r\n access_log /var/log/nginx/access.log;\r\n}' }).next['/n']).toStartWith('http { # mine')
  })
  test('other settings of a log stay', () => expect(go({ '/n': 'http {\n access_log /var/log/nginx/access.log combined buffer=32k if=$loggable; }' }).files.get('/n')).toContain('access.log lazysec buffer=32k if=$loggable;'))
  test('without any access_log the usual place is written down', () => {
    expect(both({ '/n': 'http {\n server { listen 80; }\n}' }, '/var/log/nginx/access.log').next['/n']).toContain('access_log /var/log/nginx/access.log lazysec; #')
    expect(go({ '/n': 'http {\n access_log off; }' }, true, '/var/log/nginx/access.log').files.size).toBe(0)
  })
  test('scripts, variables and unusual settings are understood; what is not, is refused', () => {
    const lua = 'http {\n access_log /var/log/nginx/access.log;\n server { set $a ${b}c; location ~ "^/x{2}" { content_by_lua_block { if a then b({1}) end } } } }'
    expect(both({ '/n': lua }).files.size).toBe(1)
    for (const bad of ['http {\n access_log /var/log/nginx/access.log;', 'http {\n } }', 'http {\n a "b; }', 'http {\n x }', 'events { }', 'http {\n } http {\n }']) expect(() => go({ '/n': bad }), bad).toThrow()
    expect(() => go({ '/n': "http {\n log_format lazysec 'x'; access_log /var/log/nginx/access.log; }" })).toThrow('already')
  })
  test('the worker reads the longer lines, and sees that the website is in them', () => {
    const modules = loadAll(process.env.LAZYSEC_MODULES ?? join(import.meta.dir, '../../../../lazysec-modules')), nginx = modules.find(m => m.name === 'nginx')!, store = new Store(':memory:'), engine = new Engine(modules, store)
    const line = '198.51.100.9 - - [01/Jan/2027:10:00:00 +0000] "GET /.env HTTP/1.1" 404 9 "-" "-"', file = 'nginx /var/log/nginx/access.log'
    expect(engine.nginxLog).toBe(''); engine.take(nginx, [{ text: line }], Date.now(), 'docker: nginx web', 'x'); expect(engine.nginxLog).toBe('')
    engine.take(nginx, [{ text: line }], Date.now(), file, 'x'); expect(engine.nginxLog).toBe('off')
    const [e] = engine.take(nginx, [{ text: `${line} host="shop.example.com" port=443 time=0.001 upstream="192.0.2.7:80" upstream_status="404" id=0a` }], Date.now(), file, 'x')
    expect(e!.fields.host).toBe('shop.example.com'); expect(engine.nginxLog).toBe('on'); store.close()
  })
})
