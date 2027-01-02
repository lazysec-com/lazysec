/** Writes the two files that belong to lazysec. This is the only place where text for Nginx is made. */
import type { RuleKind } from '../../../packages/worker/src/modules.ts'

export type Want = { refuse: RuleKind[]; except: { rule: string; site: string }[]; sites: Map<string, boolean>; fresh: boolean; friends: string[] }

const HEAD = '# Written by lazysec. Do not edit: changes are overwritten. To undo everything: sudo lazysec-worker addon remove nginx\n'
/** Nginx ends a quoted word at a quote, and reads \\ as \. Other characters cannot occur: whoever calls this checked that. */
const quote = (s: string) => { if (!/^[\x20-\x7e]*$/.test(s)) throw new Error('This cannot be written for Nginx'); return `"${s.replace(/[\\"]/g, '\\$&')}"` }
/** Exactly this name. Long ones do not fit the usual table of Nginx, and some characters have a meaning there. */
const name = (s: string) => s.length <= 40 && /^[a-z0-9_.-]*$/.test(s) ? quote(s) : quote(`~*^${s.replace(/[^A-Za-z0-9]/g, '\\$&')}$`)
const map = (from: string, to: string, other: string, rows: (readonly [string, string | number])[]) => `map ${from} $lazysec_${to} {\n    default ${other};\n${rows.map(([k, v]) => `    ${k} ${v};\n`).join('')}}\n`

export function write(w: Want): { http: string; server: string } {
  const closes = w.fresh || [...w.sites.values()].includes(true)
  if (!closes && !w.refuse.length) return { http: HEAD, server: `${HEAD}# Nothing is refused, and no website is private.\n` }
  const parts: string[] = []
  // First whether the visitor may be here at all. Let's Encrypt must always be able to check a private website.
  if (closes) parts.push(
    map('$server_name', 'closed', w.fresh ? '1' : '0', [...w.sites].filter(([, p]) => p !== w.fresh).map(([n, p]) => [name(n), p ? 1 : 0] as const)),
    `geo $lazysec_friend {\n    default 0;\n${w.friends.map(f => `    ${f} 1;\n`).join('')}}\n`,
    map('$uri', 'certificate', '0', [[quote('~^/\\.well-known/acme-challenge/[A-Za-z0-9_-]+$'), 1]]),
    map('"$lazysec_closed$lazysec_friend$lazysec_certificate"', 'stranger', '0', [['100', 1]]))
  // Then what is asked for: $uri is decoded and without /../, $request_uri is as it was sent, with the part after the ?.
  const found = w.refuse.map((r, n) => {
    const t = r.where[0]!, m = t.match as RegExp, key = quote(`${m.flags.includes('i') ? '~*' : '~'}${m.source}`), not = w.except.filter(x => x.rule === r.id), value = not.length ? `$lazysec_on${n}` : 1
    if (not.length) parts.push(map('$host', `on${n}`, '1', not.map(x => [name(x.site), 0] as const)))
    parts.push(`# ${r.id}\n${map('$uri', `a${n}`, '0', [[key, value]])}`)
    if (t.field === 'url') parts.push(map('$request_uri', `b${n}`, '0', [[key, value]]))
    return `$lazysec_a${n}${t.field === 'url' ? `$lazysec_b${n}` : ''}`
  })
  parts.push(map(quote([...(closes ? ['$lazysec_stranger'] : []), ...found].join('')), 'refuse', '1', [[quote('~^0+$'), 0]]), map('""', 'nothing', '""', []))
  // With a text, even an empty one, Nginx answers at once. Without, a page of the website for "403" could show something.
  return { http: HEAD + parts.join(''), server: `${HEAD}if ($lazysec_refuse) { return 403 $lazysec_nothing; }\n` }
}
