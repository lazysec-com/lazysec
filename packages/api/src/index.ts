/** What the worker and the interface agree on. Within one major version, only add. */
import type { Schema } from './schema.ts'
export { problem, type Schema } from './schema.ts'
export * from './invite.ts'
export * from './ip.ts'

export const API = { major: 1, minor: 10 } as const
export const PORT = 9119

export type Action = 'block' | 'watch' | 'off'
export type Right = 'read' | 'block' | 'write'
const ORDER: Right[] = ['read', 'block', 'write']
/** Each right includes the ones before it. */
export const may = (has: Right, needs: Right) => ORDER.indexOf(has) >= ORDER.indexOf(needs)

export type Hello = { worker: string; api: string; server: string; mode: 'watch' | 'block'; can: string[]; right: Right }
export type Event = {
  /** Only recorded events have a number; ordinary ones are shown live and then forgotten. */
  id?: number
  at: number
  module: string
  event: string
  ip: string
  rules: string[]
  text: string
  fields: Record<string, string>
}
export type Decision = {
  id: number
  ip: string
  at: number
  until: number
  rule: string
  reason: string
  /** would-block: this server only watches. spared: never blocked automatically, see `why`. noticed: the rule only watches. undone: unblocked, see `why`. */
  state: 'blocked' | 'would-block' | 'spared' | 'noticed' | 'undone'
  why: string
}
export type Rule = { id: string; module: string; explain: string; action: Action; original: Action; limit: string | null; /** All of them; `limit` is the first. */ limits: string[]; alert: boolean; today: number; /** Nginx refuses it at once. Needs the add-on nginx. */ refused?: boolean }
/** hours: how long a first block lasts. suspect: the smaller number for suspects, or 0 if there is none. */
export type Amount = { count: number; within: number; hours: number; suspect: number }
export type Limit = { id: string; module: string; explain: string; original: Amount } & Amount
/** suggested: this server seems to have it, but nobody switched it on. missing: nothing found for it. broken: a module of your own with a mistake. */
export type ModuleInfo = {
  name: string; description: string; state: 'on' | 'off' | 'suggested' | 'missing' | 'broken'; found: string; own: boolean; rules: number; today: number
  /** It also remembers who logged in, so that they are not blocked. */
  protects: boolean
  /** Chosen in config.toml, so it cannot be changed from elsewhere. */
  fixed: boolean
  text: string
}
/** private: may also open what is private: websites and ports. */
export type Allowed = { id: number; ip: string; name: string; at: number; by: string; private?: boolean }
/** A host name whose address is never blocked, also after it changes, such as a home connection. ips: where it leads now. */
export type AllowedName = { id: number; host: string; ips: string[]; looked: number; problem: string; name: string; at: number; by: string; private?: boolean }
/** A network whose addresses attacked together: each that attacks again is blocked at once. */
export type Range = { id: number; net: string; at: number; until: number; reason: string }
/** An attacker that also got normal answers. check: sent data, or an attack was answered. look: saw several different pages. wrong: looks like a normal visitor. */
export type Suspect = { ip: string; level: 'check' | 'look' | 'wrong'; first: number; last: number; text: string; rules: string[]; attacks: number; passed: number; blocked: boolean }
/** What the server knows about one address. state: blocked, listed (by the AbuseIPDB list), allowed, or ''. */
export type Lookup = {
  ip: string; state: 'blocked' | 'listed' | 'allowed' | ''; text: string; until: number; events: number; rules: { id: string; explain: string; count: number }[]
  decisions: Decision[]; suspect: Suspect | null; score: number | null; listed: boolean; reported: number; careful: string; range: string
}
export type Score = { score: number; reports: number; people: number; last: string; use: string; provider: string; domain: string; country: string; tor: boolean }
export type Abuse = {
  /** Whether there is a key. The key itself is never sent back. */
  key: boolean; report: boolean; list: boolean; daily: number; attack: number; other: number
  used: number; problem: string; listed: number; fetched: number; stopped: number; skipped: string[]; reported: { ip: string; at: number; text: string }[]
}
/** Who would have been blocked. change: what the other limits make of it, compared with the ones of now. */
export type Preview = { since: number; events: number; total: number; stopped: number; added: number; gone: number; list: { ip: string; first: number; times: number; stopped: number; passed: number; reason: string; change: 'same' | 'new' | 'gone' }[] }
/** When a block that lasts forever ends: the last day of the year 9999. */
export const FOREVER = Date.UTC(9999, 11, 31)
/** A rule that is turned off for one website, because it blocked real visitors there. */
export type Exception = { id: number; rule: string; site: string; at: number; by: string }
/** attacks: what was recorded, because a rule matched. The others are read from the log files of websites: passed: answered normally, and no attack; without images, scripts and the like.
 *  missing: pages that do not exist, asked for by something that is not a known attack. errors: the website failed. */
export const WHICH = ['attacks', 'passed', 'missing', 'errors', 'all'] as const
export type Which = (typeof WHICH)[number]
export const GROUPS = ['ip', 'site', 'path', 'rule', 'status'] as const
export type GroupBy = (typeof GROUPS)[number] | ''
export const SORTS = ['at', 'ip', 'site', 'path', 'status', 'took', 'key', 'count', 'visitors', 'last'] as const
export type SortBy = (typeof SORTS)[number]
/** site: the website, or its log file if the log does not say; named tells which. took: milliseconds, 0 if not known. id: only if it was recorded. */
export type Request = { id?: number; at: number; module: string; event: string; ip: string; site: string; named: boolean; path: string; status: string; method: string; took: number; rules: string[]; text: string }
/** visitors: counted up to 1000. */
export type Group = { key: string; count: number; visitors: number; first: number; last: number; rules: string[]; sites: string[]; statuses: string[] }
/** from: how far back there is something to read. complete: false if it took too long, then only the time after `from` is complete. unread: log files without permission or damaged.
 *  different: how many groups there are. more: there were too many groups, and the rarest are left out. */
export type History = { since: number; until: number; from: number; complete: boolean; unread: number; total: number; chart: number[]; list: Request[]; groups: Group[]; different: number; more: boolean }
/** A separate program that may change one part of the server. Only a command on the server adds one. off: it would fit here. missing: it would not, `text` says why. */
export type AddonInfo = { name: string; title: string; description: string; state: 'on' | 'off' | 'missing'; version: string; text: string }
/** private: only chosen addresses get in. ready: Nginx really does what was chosen; if not, `problem` says why. own: its settings have allow or deny rules too. forwards: it only sends visitors on. */
export type Site = { name: string; names: string[]; private: boolean; ready: boolean; problem: string; own: boolean; forwards: boolean }
/** What the add-on nginx does. state: off: not added. waiting: a change is not done yet. closed: why websites cannot be private here, or ''.
 *  rules: whose requests get 403 at once: those set to block that are clear from the address alone. fresh: new websites begin as private. friends: how many addresses may open private websites. */
export type Nginx = {
  state: 'off' | 'ok' | 'waiting' | 'problem'; text: string; at: number; closed: string; fresh: boolean; friends: number
  rules: string[]
  sites: Site[]; repairs: { at: number; site: string }[]
}
/** Requests of the last 7 days that match the rules which are refused at once. passed: how many of them got a normal answer, which is worth a look. */
export type Refusals = { since: number; total: number; passed: number; list: { rule: string; site: string; path: string; count: number; passed: number; last: number }[] }
/** A port that can be reached from the internet, or is closed there. service: who listens, if that is known. what: a well-known program that should rarely be open to everybody. fixed: why it must stay open, or ''. trial: it opens again if nobody confirms it. */
export type PortInfo = { port: number; protocols: string[]; service: string; what: string; fixed: string; private: boolean; trial: boolean }
/** missing: nftables is not installed. links: the network interfaces that lead to the internet; only there ports are closed. friends: how many addresses may reach private ports, besides Tailscale. until: when those on trial open again, or 0. */
export type Ports = { state: 'ok' | 'problem' | 'missing'; text: string; links: string[]; friends: number; tailscale: boolean; until: number; list: PortInfo[] }
export type Change = { id: number; at: number; by: string; what: string }

const text: Schema = { type: 'string' }, number: Schema = { type: 'integer' }
const list = (items: Schema): Schema => ({ type: 'array', items })
const object = (properties: Record<string, Schema>): Schema => ({ type: 'object', properties })
const EVENT = object({ id: number, at: number, module: text, event: text, ip: text, rules: list(text), text, fields: { type: 'object', properties: {}, additionalProperties: true } })

const DECISION = object({ id: number, ip: text, at: number, until: number, rule: text, reason: text, state: text, why: text })

export type Parameter = { name: string; in: 'path' | 'query'; schema: Schema; description: string }
export type Route = { method: 'GET' | 'POST' | 'PATCH' | 'DELETE'; path: string; right: Right; summary: string; parameters?: Parameter[]; body?: Schema; answer?: Schema; stream?: true }

const ID: Parameter = { name: 'id', in: 'path', schema: { type: 'string', pattern: '^[a-z0-9-]{1,60}$' }, description: 'Its id' }
const ADDRESS: Parameter = { name: 'ip', in: 'path', schema: { type: 'string', pattern: '^[0-9a-fA-F.:]{2,45}(/64)?$' }, description: 'The address' }
const AMOUNT = {
  count: { type: 'integer', minimum: 1, maximum: 10000 }, within: { type: 'integer', minimum: 10, maximum: 86400, description: 'Seconds' },
  hours: { type: 'integer', minimum: 1, maximum: 720, description: 'How long a first block lasts. Stays as it is if not given' }, suspect: { type: 'integer', minimum: 1, maximum: 10000, description: 'The smaller number for suspects, if the limit has one' },
} as const satisfies Record<string, Schema>
const SINCE: Parameter = { name: 'after', in: 'query', schema: { type: 'integer' }, description: 'Only events with a higher number' }

const NUMBER: Parameter = { ...ID, schema: { type: 'string', pattern: '^[0-9]{1,15}$' } }
export const HOST_NAME = '^(?=.{4,253}$)([a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\\.)+[a-zA-Z][a-zA-Z0-9-]{0,61}[a-zA-Z0-9]$'
const SUSPECT = object({ ip: text, level: text, first: number, last: number, text, rules: list(text), attacks: number, passed: number, blocked: { type: 'boolean' } })

/** Every action there is. Nothing here may run a command, or take a file or an address to fetch from the sender. */
export const ROUTES = {
  hello: { method: 'GET', path: '/v1/hello', right: 'read', summary: 'Versions and what this worker can do', answer: object({ worker: text, api: text, server: text, mode: text, can: list(text), right: text }) },
  status: { method: 'GET', path: '/v1/status', right: 'read', summary: 'How the worker is doing and what it reads', answer: { type: 'object', properties: {}, additionalProperties: true } },
  events: {
    method: 'GET', path: '/v1/events', right: 'read', summary: 'Recorded events, newest first. With "after": oldest first',
    parameters: [SINCE,
      { name: 'before', in: 'query', schema: { type: 'integer' }, description: 'Only events with a lower number' },
      { name: 'limit', in: 'query', schema: { type: 'integer', minimum: 1, maximum: 1000 }, description: 'How many, 100 if not given' },
      { name: 'ip', in: 'query', schema: { type: 'string', pattern: '^[0-9a-fA-F.:]{2,45}$' }, description: 'Only this address' },
      { name: 'module', in: 'query', schema: { type: 'string', pattern: '^[a-z0-9-]{1,60}$' }, description: 'Only this module' },
      { name: 'rule', in: 'query', schema: { type: 'string', pattern: '^[a-z0-9-]{1,60}$' }, description: 'Only this rule' }],
    answer: list(EVENT),
  },
  live: {
    method: 'GET', path: '/v1/events/live', right: 'read', stream: true,
    summary: 'Events as they happen (Server-Sent Events). Send Last-Event-ID after a break to get what was missed',
    parameters: [{ name: 'all', in: 'query', schema: { type: 'string', enum: ['true', 'false'] }, description: 'Also ordinary requests and logins that no rule matches' }],
  },
  decisions: { method: 'GET', path: '/v1/decisions', right: 'read', summary: 'Limits that were reached, and what followed. Newest first', answer: list(DECISION) },
  blocks: { method: 'GET', path: '/v1/blocks', right: 'read', summary: 'Who is blocked now. Newest first', answer: list(DECISION) },
  block: {
    method: 'POST', path: '/v1/blocks', right: 'block', summary: 'Block an address on every port. For IPv6, its whole /64',
    body: { type: 'object', required: ['ip'], properties: {
      ip: { type: 'string', pattern: '^[0-9a-fA-F.:]{2,45}$' }, hours: { type: 'integer', minimum: 1, maximum: 8760, description: '24 if not given' }, reason: { type: 'string', maxLength: 200 },
      forever: { type: 'boolean', description: 'Until somebody unblocks it' },
      force: { type: 'boolean', description: 'Also if it logged in over SSH lately or belongs to Cloudflare' },
    } },
  },
  unblock: { method: 'DELETE', path: '/v1/blocks/{ip}', right: 'block', summary: 'Unblock an address', parameters: [{ name: 'ip', in: 'path', schema: { type: 'string', pattern: '^[0-9a-fA-F.:]{2,45}(/64)?$' }, description: 'The address' }] },
  allowed: { method: 'GET', path: '/v1/allowed', right: 'read', summary: 'Addresses that are never blocked', answer: list(object({ id: number, ip: text, name: text, at: number, by: text })) },
  allow: {
    method: 'POST', path: '/v1/allowed', right: 'write', summary: 'Never block an address or a network. Also unblocks it',
    body: { type: 'object', required: ['ip', 'name'], properties: { ip: { type: 'string', pattern: '^[0-9a-fA-F.:]{2,45}(/[0-9]{1,3})?$', description: 'For example 203.0.113.5 or 203.0.113.0/24' }, name: { type: 'string', maxLength: 80 } } },
  },
  disallow: { method: 'DELETE', path: '/v1/allowed/{id}', right: 'write', summary: 'Remove an allowed address', parameters: [{ ...ID, schema: { type: 'string', pattern: '^[0-9]{1,15}$' } }] },
  rules: { method: 'GET', path: '/v1/rules', right: 'read', summary: 'All rules, with how often each matched in 24 hours', answer: list(object({ id: text, module: text, explain: text, action: text, original: text, limit: text, limits: list(text), alert: { type: 'boolean' }, today: number, refused: { type: 'boolean' } })) },
  rule: {
    method: 'PATCH', path: '/v1/rules/{id}', right: 'write', summary: 'Change what a rule does', parameters: [ID],
    body: { type: 'object', required: ['action'], properties: { action: { type: 'string', enum: ['block', 'watch', 'off', 'original'] } } },
  },
  modules: { method: 'GET', path: '/v1/modules', right: 'read', summary: 'Modules: what is switched on, and what this server could use', answer: list(object({ name: text, description: text, state: text, found: text, own: { type: 'boolean' }, rules: number, today: number, protects: { type: 'boolean' }, fixed: { type: 'boolean' }, text })) },
  module: {
    method: 'PATCH', path: '/v1/modules/{id}', right: 'write', summary: 'Switch a module on or off. New ones can only be added on the server itself', parameters: [ID],
    body: { type: 'object', required: ['on'], properties: { on: { type: 'boolean' } } },
  },
  limits: { method: 'GET', path: '/v1/limits', right: 'read', summary: 'How many events in how many seconds are too many', answer: list(object({ id: text, module: text, explain: text, count: number, within: number, hours: number, suspect: number })) },
  limit: {
    method: 'PATCH', path: '/v1/limits/{id}', right: 'write', summary: 'Change a limit', parameters: [ID],
    body: { type: 'object', required: ['count', 'within'], properties: AMOUNT },
  },
  preview: {
    method: 'POST', path: '/v1/preview', right: 'read', summary: 'Who would have been blocked in the last 7 days, without AbuseIPDB. With other limits: what they would change. Nothing is changed',
    body: { type: 'object', properties: { limits: { type: 'array', items: { type: 'object', required: ['id', 'count', 'within'], properties: { id: ID.schema, ...AMOUNT } } } } },
    answer: object({ since: number, events: number, total: number, stopped: number, added: number, gone: number, list: list(object({ ip: text, first: number, times: number, stopped: number, passed: number, reason: text, change: text })) }),
  },
  names: { method: 'GET', path: '/v1/names', right: 'read', summary: 'Host names whose address is never blocked', answer: list(object({ id: number, host: text, ips: list(text), looked: number, problem: text, name: text, at: number, by: text })) },
  allowName: {
    method: 'POST', path: '/v1/names', right: 'write', summary: 'Never block the address of a host name. It is looked up every 5 minutes, so it may change',
    body: { type: 'object', required: ['host', 'name'], properties: { host: { type: 'string', pattern: HOST_NAME, description: 'For example home.example.com' }, name: { type: 'string', maxLength: 80 } } },
  },
  disallowName: { method: 'DELETE', path: '/v1/names/{id}', right: 'write', summary: 'Remove an allowed host name', parameters: [NUMBER] },
  ranges: { method: 'GET', path: '/v1/ranges', right: 'read', summary: 'Networks whose addresses attacked together. Each that attacks again is blocked at once', answer: list(object({ id: number, net: text, at: number, until: number, reason: text })) },
  endRange: { method: 'DELETE', path: '/v1/ranges/{id}', right: 'block', summary: 'Stop watching a network', parameters: [NUMBER] },
  suspects: { method: 'GET', path: '/v1/suspects', right: 'read', summary: 'Attackers that also got normal answers, most serious first', answer: list(SUSPECT) },
  checked: { method: 'POST', path: '/v1/suspects/{ip}/checked', right: 'block', summary: 'This suspect was looked at. It comes back only if it does something new', parameters: [ADDRESS] },
  lookup: { method: 'GET', path: '/v1/lookup/{ip}', right: 'read', summary: 'What this server knows about an address. Asks nobody else', parameters: [ADDRESS], answer: { type: 'object', properties: {}, additionalProperties: true } },
  score: { method: 'POST', path: '/v1/lookup/{ip}/score', right: 'block', summary: 'Ask AbuseIPDB about an address now. Counts towards the daily number', parameters: [ADDRESS], answer: object({ score: number, reports: number, people: number, last: text, use: text, provider: text, domain: text, country: text, tor: { type: 'boolean' } }) },
  abuse: { method: 'GET', path: '/v1/abuse', right: 'read', summary: 'AbuseIPDB: settings, and what was asked and reported. Never the key', answer: { type: 'object', properties: {}, additionalProperties: true } },
  setAbuse: {
    method: 'PATCH', path: '/v1/abuse', right: 'write', summary: 'Change what is given. An empty key turns it off',
    body: { type: 'object', properties: {
      key: { type: 'string', pattern: '^([A-Za-z0-9]{20,200})?$' }, report: { type: 'boolean' }, list: { type: 'boolean' }, daily: { type: 'integer', minimum: 1, maximum: 100000, description: 'Questions and reports a day' },
      attack: { type: 'integer', minimum: 1, maximum: 100, description: 'The score that blocks after one attack' }, other: { type: 'integer', minimum: 1, maximum: 100, description: 'The score that blocks after 5 missing pages' },
    } },
  },
  retract: { method: 'DELETE', path: '/v1/reports/{ip}', right: 'write', summary: 'Delete your reports about an address at AbuseIPDB', parameters: [ADDRESS] },
  update: { method: 'POST', path: '/v1/update', right: 'write', summary: 'Look for a newer signed version now, and install it. See "updates" in /v1/status for the result' },
  history: {
    method: 'GET', path: '/v1/history', right: 'read', summary: 'Searches what happened: recorded events, or all requests in the log files. Reads at most 20 seconds',
    parameters: ([
      ['since', { type: 'integer' }, 'From when, in milliseconds. 24 hours ago if not given'], ['until', { type: 'integer' }, 'Now if not given'],
      ['which', { type: 'string', enum: WHICH }, 'attacks if not given: what was recorded. passed, missing, errors and all are read from the log files'],
      ['group', { type: 'string', enum: GROUPS }, 'Count by this instead of a list'], ['sort', { type: 'string', enum: SORTS }, 'at, or count for groups, if not given'], ['order', { type: 'string', enum: ['up', 'down'] }, 'down if not given'],
      ['bars', { type: 'integer', minimum: 1, maximum: 100 }, 'Into how many parts the chart divides the time, 60 if not given'], ['limit', { type: 'integer', minimum: 1, maximum: 1000 }, 'How many, 200 if not given'],
      ['ip', { type: 'string', pattern: '^[0-9a-fA-F.:]{2,45}(/64)?$' }, 'Only this address'], ['site', { type: 'string', maxLength: 300 }, 'Only this website'], ['path', { type: 'string', maxLength: 300 }, 'Only this page'],
      ['rule', { type: 'string', pattern: '^[a-z0-9-]{1,60}$' }, 'Only this rule'], ['status', { type: 'string', pattern: '^[0-9]{3}$' }, 'Only this answer'], ['find', { type: 'string', maxLength: 200 }, 'Words that must all appear'],
    ] as [string, Schema, string][]).map(([name, schema, description]) => ({ name, in: 'query', schema, description })),
    answer: { type: 'object', properties: {}, additionalProperties: true },
  },
  exceptions: { method: 'GET', path: '/v1/exceptions', right: 'read', summary: 'Rules that are turned off for one website', answer: list(object({ id: number, rule: text, site: text, at: number, by: text })) },
  except: {
    method: 'POST', path: '/v1/exceptions', right: 'write', summary: 'Turn a rule off for one website. Needs the website in the log',
    body: { type: 'object', required: ['rule', 'site'], properties: { rule: { type: 'string', pattern: '^[a-z0-9-]{1,60}$' }, site: { type: 'string', pattern: '^[A-Za-z0-9._:-]{1,253}$', description: 'For example www.example.com' } } },
  },
  endException: { method: 'DELETE', path: '/v1/exceptions/{id}', right: 'write', summary: 'The rule counts there again', parameters: [NUMBER] },
  addons: { method: 'GET', path: '/v1/addons', right: 'read', summary: 'Add-ons: programs that may change one part of the server. They are added only by a command on the server', answer: list(object({ name: text, title: text, description: text, state: text, version: text, text })) },
  nginx: { method: 'GET', path: '/v1/nginx', right: 'read', summary: 'What the add-on nginx does: refused attacks and private websites', answer: { type: 'object', properties: {}, additionalProperties: true } },
  setNginx: {
    method: 'PATCH', path: '/v1/nginx', right: 'write', summary: 'Let new websites begin as private, or as public',
    body: { type: 'object', required: ['fresh'], properties: { fresh: { type: 'boolean' } } },
  },
  refusals: { method: 'GET', path: '/v1/nginx/refusals', right: 'read', summary: 'Requests of the last 7 days that match the rules which are refused at once', answer: object({ since: number, total: number, passed: number, list: list(object({ rule: text, site: text, path: text, count: number, passed: number, last: number })) }) },
  site: {
    method: 'PATCH', path: '/v1/nginx/sites', right: 'write', summary: 'Make a website private or public. The name is the one from /v1/nginx',
    body: { type: 'object', required: ['name', 'private'], properties: { name: { type: 'string', pattern: '^[!-~]{0,253}$', maxLength: 253 }, private: { type: 'boolean' }, force: { type: 'boolean', description: 'Also if its visitors seem to come through a proxy' } } },
  },
  mayOpen: {
    method: 'PATCH', path: '/v1/allowed/{id}', right: 'write', summary: 'Let an allowed address open private websites and ports, or not', parameters: [NUMBER],
    body: { type: 'object', required: ['private'], properties: { private: { type: 'boolean' } } },
  },
  nameMayOpen: {
    method: 'PATCH', path: '/v1/names/{id}', right: 'write', summary: 'Let the address of a host name open private websites and ports, or not', parameters: [NUMBER],
    body: { type: 'object', required: ['private'], properties: { private: { type: 'boolean' } } },
  },
  ports: {
    method: 'GET', path: '/v1/ports', right: 'read', summary: 'Ports that can be reached from the internet, and which of them are private',
    answer: object({ state: text, text, links: list(text), friends: number, tailscale: { type: 'boolean' }, until: number, list: list(object({ port: number, protocols: list(text), service: text, what: text, fixed: text, private: { type: 'boolean' }, trial: { type: 'boolean' } })) }),
  },
  setPort: {
    method: 'PATCH', path: '/v1/ports', right: 'write', summary: 'Make a port private or public. Private: only through Tailscale and from chosen addresses. It opens again after 10 minutes without a confirmation',
    body: { type: 'object', required: ['port', 'private'], properties: { port: { type: 'integer', minimum: 1, maximum: 65535 }, private: { type: 'boolean' } } },
  },
  confirmPorts: { method: 'POST', path: '/v1/ports/confirm', right: 'write', summary: 'Keep the ports private that wait for a confirmation' },
  changes: { method: 'GET', path: '/v1/changes', right: 'read', summary: 'What was changed, and with which key', answer: list(object({ id: number, at: number, by: text, what: text })) },
  openapi: { method: 'GET', path: '/v1/openapi.json', right: 'read', summary: 'This description', answer: { type: 'object', properties: {}, additionalProperties: true } },
} as const satisfies Record<string, Route>
export type RouteName = keyof typeof ROUTES

export function openapi(version: string) {
  const paths: Record<string, Record<string, unknown>> = {}
  const problemText = { description: 'Refused', content: { 'application/json': { schema: object({ error: text }) } } }
  for (const [name, route] of Object.entries(ROUTES) as [string, Route][]) {
    const ok = route.stream ? { 'text/event-stream': { schema: { type: 'string' } } } : { 'application/json': { schema: route.answer ?? object({ ok: { type: 'boolean' } }) } };
    (paths[route.path] ??= {})[route.method.toLowerCase()] = {
      operationId: name, summary: route.summary, description: `Needs a key with the right to ${route.right}.`, tags: [route.right],
      parameters: route.parameters?.map(p => ({ ...p, required: p.in === 'path' })),
      requestBody: route.body && { required: true, content: { 'application/json': { schema: route.body } } },
      responses: { 200: { description: 'OK', content: ok }, 400: problemText, 401: problemText, 403: problemText, 404: problemText, 429: problemText },
    }
  }
  return {
    openapi: '3.1.0',
    info: { title: 'lazysec worker', version, description: 'Reachable only on the server itself and through Tailscale.', license: { name: 'Apache-2.0', identifier: 'Apache-2.0' } },
    servers: [{ url: '/' }], security: [{ key: [] }], components: { securitySchemes: { key: { type: 'http', scheme: 'bearer' } } }, paths,
  }
}
