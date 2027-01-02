import { describe, expect, test } from 'bun:test'
import { join } from 'node:path'
import { loadAll } from '../../../packages/worker/src/modules.ts'
import { readWish, refusables } from '../../../packages/worker/src/nginx-exchange.ts'
import { apply, edits, find, HTTP, line, SERVER } from '../src/find.ts'
import { write } from '../src/text.ts'

const MAIN = '/etc/nginx/nginx.conf', as = (files: Record<string, string>) => new Map(Object.entries(files).map(([f, text]) => [f, { real: f, text }]))
const change = (files: Record<string, string>, on = true) => { const m = as(files), out = { ...files }; for (const [f, e] of edits(m, find(m, 'Host1'), on)) out[f] = apply(out[f]!, e); return out }
/** Adding it twice changes nothing more, and taking it back gives the same text to the letter. */
const both = (files: Record<string, string>) => {
  const next = change(files)
  expect(change(next)).toEqual(next); expect(change(next, false)).toEqual(files)
  for (const s of find(as(next), 'host1').sites) for (const b of s.blocks) expect(line(b)).toMatchObject({ good: expect.anything(), bad: [] })
  return next
}

describe('the line in each website', () => {
  test('goes first, in every way a website can be written, and can be taken back to the letter', () => {
    const next = both({
      [MAIN]: 'events { }\nhttp {\n  include /etc/nginx/conf.d/*.conf;\n  include sites/*;\n}\nstream { include stream/*.conf; server { listen 1; } }\n',
      '/etc/nginx/conf.d/up.conf': 'upstream a { server 127.0.0.1:1; }\nmap $uri $x { default 0; "~^/server {" 1; }\n',
      '/etc/nginx/sites/a': 'server { listen 80; server_name A.example.com b.example.com; return 301 https://a.example.com; }\nserver {\n\tlisten 443;\n\tserver_name a.example.com;\n}\n',
      '/etc/nginx/sites/b': '  server { # Geschäft\r\n    listen 80 default_server;\r\n  }\r\n',
      '/etc/nginx/sites/c': 'server\n{\n  server_name .c.example.com; allow 192.0.2.1; deny all;\n  location / { if ($uri) { return 200 "}"; } }\n}server{server_name $hostname;}',
      '/etc/nginx/stream/s.conf': 'server { listen 2; }\n',
    })
    expect(next['/etc/nginx/sites/a']).toBe(`server { include ${SERVER}; listen 80; server_name A.example.com b.example.com; return 301 https://a.example.com; }\nserver {\n    include ${SERVER};\n\tlisten 443;\n\tserver_name a.example.com;\n}\n`)
    expect(next['/etc/nginx/sites/b']).toBe(`  server {\r\n      include ${SERVER}; # Geschäft\r\n    listen 80 default_server;\r\n  }\r\n`)
    expect(next['/etc/nginx/stream/s.conf']).toBe('server { listen 2; }\n'); expect(next[MAIN]!.split(HTTP)).toHaveLength(2)
    const sites = find(as(next), 'Host1').sites
    expect(sites.map(s => s.name)).toEqual(['a.example.com', '', 'c.example.com', 'host1'])
    expect(sites[0]).toMatchObject({ names: ['a.example.com', 'b.example.com'], forwards: false, own: false }); expect(sites[2]!.own).toBe(true)
  })

  test('a website whose parts are in other files is one website, also if a file is used twice', () => {
    const next = both({ [MAIN]: 'http { include a; include a; }', '/etc/nginx/a': 'server { include names; include tls; }\n', '/etc/nginx/names': 'server_name x.example.com;', '/etc/nginx/tls': 'listen 443;\nif ($scheme = http) { return 301 https://x.example.com; }' })
    expect(next['/etc/nginx/a']).toBe(`server { include ${SERVER}; include names; include tls; }\n`); expect(find(as(next), 'h').sites).toMatchObject([{ name: 'x.example.com' }])
  })

  test('something that could answer a visitor before the line makes it move to the front; what only refuses may stay before it', () => {
    const http = `http { include ${HTTP}; include s; }`, one = (s: string) => change({ [MAIN]: http, '/etc/nginx/s': s, '/etc/nginx/guard': 'if ($bad) { return 403; }\n', '/etc/nginx/list': 'allow all;\n', '/etc/nginx/logs': 'access_log /x;', '/etc/nginx/mixed': 'if ($bad) { return 403; }\nif ($x) { return 200 "hi"; }\n' })['/etc/nginx/s']
    const l = `include ${SERVER};`
    for (const before of ['return 200 "x";', 'rewrite ^ /x last;', 'if ($host = x) { return 301 /; }', 'if ($a) { proxy_pass http://x; }', 'include mixed;', 'break;']) expect(one(`server { ${before} ${l} }`)).toBe(`server { ${l} ${before} }`)
    for (const before of ['include guard;', 'if ($bad) { return 444; }', 'listen 80; set $a 1;', 'location / { return 200; }']) expect(one(`server { ${before} ${l} }`)).toBe(`server { ${before} ${l} }`)
    expect(one('server {\n  include guard;\n  listen 80;\n}\n')).toBe(`server {\n  include guard;\n    ${l}\n  listen 80;\n}\n`)
    // Another program may have other lines before the one that refuses. That one must stay the first that decides.
    expect(one('server { include list; include guard; include logs; listen 80; }')).toBe(`server { include list; include guard; ${l} include logs; listen 80; }`); expect(one('server { include list; include mixed; include guard; }')).toBe(`server { ${l} include list; include mixed; include guard; }`)
    expect(one('server { include list; listen 80; }')).toBe(`server { ${l} include list; listen 80; }`)
    expect(one(`server { ${l} ${l} }`)).toBe(`server { ${l} }`); expect(one(`server { location / { ${l} } }`)).toBe(`server { ${l} location / { ${l} } }`)
  })

  test('settings that it does not understand are left alone', () => {
    for (const bad of ['http { server { }', 'http { } }', 'events { }', 'http { } http { }', 'http { server { listen "80; } }']) expect(() => change({ [MAIN]: bad })).toThrow()
  })
})

describe('the text for Nginx', () => {
  const rules = refusables(loadAll(process.env.LAZYSEC_MODULES ?? join(import.meta.dir, '../../../../lazysec-modules'))), none = { refuse: [], except: [], sites: new Map<string, boolean>(), fresh: false, friends: [] }

  test('only attacks that nobody else does, seen in the address alone, can be refused', () => {
    const ids = rules.map(r => r.id)
    for (const id of ['web-env', 'web-git', 'web-secrets', 'web-code', 'web-system-files']) expect(ids).toContain(id)
    for (const id of ['web-wordpress', 'web-backups', 'web-missing', 'web-admin-tools', 'web-not-http']) expect(ids).not.toContain(id)
  })
  test('without anything to do, Nginx has nothing to do', () => { const t = write(none); expect(t.http + t.server).not.toMatch(/^[^#\n]/m) })
  test('a name can never leave its quotes', () => {
    const t = write({ ...none, sites: new Map([['a"; } evil { "', true], ['~^x\\.example\\.com$', true], [`${'a'.repeat(60)}.example.com`, true], ['', true], ['ok.example.com', false]]), friends: ['192.0.2.1', '2001:db8::/48'] })
    expect(t.http).toContain('"~*^a\\\\\\"\\\\;\\\\ \\\\}\\\\ evil\\\\ \\\\{\\\\ \\\\\\"$" 1;'); expect(t.http).toContain('    "" 1;'); expect(t.http).toContain('"~*^\\\\~\\\\^x'); expect(t.http).not.toContain('ok.example.com')
    expect(() => write({ ...none, sites: new Map([['a\nb', true]]) })).toThrow()
  })
  test('if new websites begin as private, only the public ones are named', () => {
    const t = write({ ...none, fresh: true, sites: new Map([['a.example.com', true], ['b.example.com', false]]) })
    expect(t.http).toMatch(/\$lazysec_closed \{\n {4}default 1;\n {4}"b\.example\.com" 0;\n\}/); expect(t.http).not.toContain('a.example.com')
  })
})

describe('the wishes of the worker', () => {
  const good = { format: 1, number: 5, rules: ['web-env'], except: [{ rule: 'web-env', site: 'a.example.com' }], sites: { 'a.example.com': 'private' }, fresh: false, friends: ['192.0.2.1', '192.0.2.77/24', '2001:DB8:0::1/48', '192.0.2.1'] }
  test('good ones are read, and addresses are written in one way', () => { expect(readWish(JSON.stringify(good)).friends).toEqual(['192.0.2.1', '192.0.2.0/24', '2001:db8::/48']) })
  test('anything else is refused as a whole, and never repeated', () => {
    const bad: [string, unknown][] = [['format', 2], ['number', -1], ['number', '5'], ['rules', ['a b']], ['rules', ['../x']], ['rules', 'web-env'], ['except', [null]], ['except', [{ rule: 'x', site: 'a\nb' }]], ['sites', { 'a b': 'private' }], ['sites', { a: 'open' }], ['sites', []], ['fresh', 1],
      ['friends', ['0.0.0.0/0']], ['friends', ['::/0']], ['friends', ['10.0.0.0/7']], ['friends', ['192.0.2.1 1; } evil {']], ['friends', ['example.com']], ['friends', [5]], ['friends', Array(2001).fill('192.0.2.1')]]
    for (const [k, v] of bad) { let text = ''; try { readWish(JSON.stringify({ ...good, [k]: v })) } catch (e) { text = (e as Error).message } expect(text).toBe(`The wishes of the worker are not valid (${k})`) }
    for (const t of ['', 'secret', '[]', 'null', '5']) expect(() => readWish(t)).toThrow(/^The wishes of the worker are not valid/)
  })
})
