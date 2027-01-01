/** What the worker and the interface agree on. Within one major version, only add. */
import type { Schema } from './schema.ts'
export { problem, type Schema } from './schema.ts'
export * from './invite.ts'

export const API = { major: 1, minor: 4 } as const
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
export type Rule = { id: string; module: string; explain: string; action: Action; original: Action; limit: string | null; alert: boolean; today: number }
export type Limit = { id: string; module: string; explain: string; count: number; within: number; original: { count: number; within: number } }
/** suggested: this server seems to have it, but nobody switched it on. missing: nothing found for it. broken: a module of your own with a mistake. */
export type ModuleInfo = {
  name: string; description: string; state: 'on' | 'off' | 'suggested' | 'missing' | 'broken'; found: string; own: boolean; rules: number; today: number
  /** It also remembers who logged in, so that they are not blocked. */
  protects: boolean
  /** Chosen in config.toml, so it cannot be changed from elsewhere. */
  fixed: boolean
  text: string
}
export type Allowed = { id: number; ip: string; name: string; at: number; by: string }
export type Change = { id: number; at: number; by: string; what: string }

const text: Schema = { type: 'string' }, number: Schema = { type: 'integer' }
const list = (items: Schema): Schema => ({ type: 'array', items })
const object = (properties: Record<string, Schema>): Schema => ({ type: 'object', properties })
const EVENT = object({ id: number, at: number, module: text, event: text, ip: text, rules: list(text), text, fields: { type: 'object', properties: {}, additionalProperties: true } })

const DECISION = object({ id: number, ip: text, at: number, until: number, rule: text, reason: text, state: text, why: text })

export type Parameter = { name: string; in: 'path' | 'query'; schema: Schema; description: string }
export type Route = { method: 'GET' | 'POST' | 'PATCH' | 'DELETE'; path: string; right: Right; summary: string; parameters?: Parameter[]; body?: Schema; answer?: Schema; stream?: true }

const ID: Parameter = { name: 'id', in: 'path', schema: { type: 'string', pattern: '^[a-z0-9-]{1,60}$' }, description: 'Its id' }
const SINCE: Parameter = { name: 'after', in: 'query', schema: { type: 'integer' }, description: 'Only events with a higher number' }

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
  rules: { method: 'GET', path: '/v1/rules', right: 'read', summary: 'All rules, with how often each matched in 24 hours', answer: list(object({ id: text, module: text, explain: text, action: text, original: text, limit: text, alert: { type: 'boolean' }, today: number })) },
  rule: {
    method: 'PATCH', path: '/v1/rules/{id}', right: 'write', summary: 'Change what a rule does', parameters: [ID],
    body: { type: 'object', required: ['action'], properties: { action: { type: 'string', enum: ['block', 'watch', 'off', 'original'] } } },
  },
  modules: { method: 'GET', path: '/v1/modules', right: 'read', summary: 'Modules: what is switched on, and what this server could use', answer: list(object({ name: text, description: text, state: text, found: text, own: { type: 'boolean' }, rules: number, today: number, protects: { type: 'boolean' }, fixed: { type: 'boolean' }, text })) },
  module: {
    method: 'PATCH', path: '/v1/modules/{id}', right: 'write', summary: 'Switch a module on or off. New ones can only be added on the server itself', parameters: [ID],
    body: { type: 'object', required: ['on'], properties: { on: { type: 'boolean' } } },
  },
  limits: { method: 'GET', path: '/v1/limits', right: 'read', summary: 'How many events in how many seconds are too many', answer: list(object({ id: text, module: text, explain: text, count: number, within: number })) },
  limit: {
    method: 'PATCH', path: '/v1/limits/{id}', right: 'write', summary: 'Change a limit', parameters: [ID],
    body: { type: 'object', required: ['count', 'within'], properties: { count: { type: 'integer', minimum: 1, maximum: 10000 }, within: { type: 'integer', minimum: 10, maximum: 86400, description: 'Seconds' } } },
  },
  update: { method: 'POST', path: '/v1/update', right: 'write', summary: 'Look for a newer signed version now, and install it. See "updates" in /v1/status for the result' },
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
