/** Turns one log line into an event. */
import type { EventKind, Module, Test } from './modules.ts'
import { address } from './ip.ts'
import { LONGEST } from './pattern.ts'

export type Found = { kind: EventKind; ip: string; at: number | undefined; fields: Record<string, string>; text: string }

/** Attackers choose these texts: no control, invisible or direction-changing characters. */
export const clean = (s: string, size = 300) => s.replace(/[\p{C}\p{Zl}\p{Zp}]/gu, '\ufffd').slice(0, size)

const decode = (s: string) => s.replace(/(%[0-9a-fA-F]{2})+/g, part => Buffer.from(part.replaceAll('%', ''), 'hex').toString('utf8'))
const MONTHS = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec']

/** 01/Jan/2027:10:00:00 +0200 in milliseconds. */
function clf(s: string): number | undefined {
  const m = /^([0-9]{2})\/([A-Za-z]{3})\/([0-9]{4}):([0-9]{2}):([0-9]{2}):([0-9]{2}) ([+-])([0-9]{2})([0-9]{2})$/.exec(s)
  const month = m ? MONTHS.indexOf(m[2]!) : -1
  if (!m || month < 0) return
  return Date.UTC(+m[3]!, month, +m[1]!, +m[4]!, +m[5]!, +m[6]!) - (m[7] === '-' ? -1 : 1) * (+m[8]! * 60 + +m[9]!) * 60000
}

export function readLine(module: Module, line: string): Found | undefined {
  if (line.length > LONGEST) line = shorten(line)
  for (const kind of module.events) {
    const m = kind.pattern.exec(line)
    if (!m) continue
    const fields: Record<string, string> = { ...m.groups }
    const ip = address(fields.ip!)
    if (!ip) return
    let at: number | undefined
    for (const [name, type] of Object.entries(kind.types)) {
      if (type === 'clf') { at = clf(fields[name]!); continue }
      // Decoded twice, because attackers hide addresses that way. The part after ? is only for rules: it may hold secrets.
      const raw = fields[name]!.replace(/^[a-z]+:\/\/[^/?]*/i, ''), cut = raw.indexOf('?')
      const path = decode(decode(cut < 0 ? raw : raw.slice(0, cut))), query = cut < 0 ? '' : decode(decode(raw.slice(cut + 1).replaceAll('+', ' ')))
      fields[name] = path || '/'
      fields.url = cut < 0 ? path : `${path}?${query}`
    }
    for (const k of Object.keys(fields)) fields[k] ??= ''
    const text = kind.text.replace(/\{([a-z_]+)\}/g, (_, f: string) => clean(fields[f]!, 200))
    return { kind, ip, at, fields, text }
  }
}

/** A very long user name, address or browser name must not hide an attack: cut each part, not the end of the line. */
function shorten(line: string): string {
  const quote = line.indexOf('"')
  if (quote < 0) return line.slice(0, LONGEST)
  const end = line.indexOf('"', quote + 1)
  const before = quote > 600 ? line.slice(0, 200) + line.slice(quote - 60, quote) : line.slice(0, quote)
  const request = end < 0 ? line.slice(quote) + '"' : line.slice(quote, end + 1)
  return before + (request.length > 3000 ? request.slice(0, 2000) + request.slice(-1000) : request) + (end < 0 ? '' : line.slice(end + 1, end + 400))
}

const one = (t: Test, fields: Record<string, string>) => {
  const v = fields[t.field]
  return v !== undefined && (t.match instanceof Set ? t.match.has(v) : t.match.test(v))
}
export const matches = (where: Test[], unless: Test[], fields: Record<string, string>) =>
  where.every(t => one(t, fields)) && !(unless.length && unless.every(t => one(t, fields)))
