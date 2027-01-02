/** The worker's memory: one SQLite file. */
import { Database } from 'bun:sqlite'
import type { Action, Allowed, AllowedName, Amount, Change, Decision, Event, Exception, Range } from '@lazysec/api'

export const MOST_EVENTS = 1_000_000
type Kind = 'rule' | 'limit' | 'module' | 'abuse' | 'site' | 'nginx' | 'port'
type Row = { id: number; at: number; module: string; event: string; ip: string; rules: string; text: string; fields: string }
const event = (r: Row): Event & { id: number } => ({ ...r, rules: JSON.parse(r.rules), fields: JSON.parse(r.fields) })

export class Store {
  db: Database
  constructor(file: string) {
    this.db = new Database(file, { create: true, strict: true })
    this.db.exec(`PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL; PRAGMA cache_size=-4000; PRAGMA busy_timeout=5000;
      CREATE TABLE IF NOT EXISTS events(id INTEGER PRIMARY KEY AUTOINCREMENT, at INTEGER NOT NULL, module TEXT NOT NULL, event TEXT NOT NULL, ip TEXT NOT NULL, rules TEXT NOT NULL, text TEXT NOT NULL, fields TEXT NOT NULL);
      CREATE INDEX IF NOT EXISTS events_ip ON events(ip, id);
      CREATE INDEX IF NOT EXISTS events_at ON events(at);
      CREATE TABLE IF NOT EXISTS decisions(id INTEGER PRIMARY KEY AUTOINCREMENT, ip TEXT NOT NULL, at INTEGER NOT NULL, until INTEGER NOT NULL, rule TEXT NOT NULL, reason TEXT NOT NULL, state TEXT NOT NULL, why TEXT NOT NULL);
      CREATE INDEX IF NOT EXISTS decisions_ip ON decisions(ip, at);
      CREATE TABLE IF NOT EXISTS trusted(ip TEXT PRIMARY KEY, at INTEGER NOT NULL) WITHOUT ROWID;
      CREATE TABLE IF NOT EXISTS positions(source TEXT PRIMARY KEY, value TEXT NOT NULL);
      CREATE TABLE IF NOT EXISTS seen(rule TEXT, value TEXT, at INTEGER NOT NULL, PRIMARY KEY(rule, value)) WITHOUT ROWID;
      CREATE TABLE IF NOT EXISTS hours(rule TEXT, hour INTEGER, count INTEGER NOT NULL, PRIMARY KEY(rule, hour)) WITHOUT ROWID;
      CREATE TABLE IF NOT EXISTS allowed(id INTEGER PRIMARY KEY AUTOINCREMENT, ip TEXT NOT NULL UNIQUE, name TEXT NOT NULL, at INTEGER NOT NULL, by TEXT NOT NULL);
      CREATE TABLE IF NOT EXISTS settings(name TEXT PRIMARY KEY, value TEXT NOT NULL);
      CREATE TABLE IF NOT EXISTS changes(id INTEGER PRIMARY KEY AUTOINCREMENT, at INTEGER NOT NULL, by TEXT NOT NULL, what TEXT NOT NULL);
      CREATE TABLE IF NOT EXISTS names(id INTEGER PRIMARY KEY AUTOINCREMENT, host TEXT NOT NULL UNIQUE, ips TEXT NOT NULL DEFAULT '[]', looked INTEGER NOT NULL DEFAULT 0, found INTEGER NOT NULL DEFAULT 0, problem TEXT NOT NULL DEFAULT '', name TEXT NOT NULL, at INTEGER NOT NULL, by TEXT NOT NULL);
      CREATE TABLE IF NOT EXISTS ranges(id INTEGER PRIMARY KEY AUTOINCREMENT, net TEXT NOT NULL, at INTEGER NOT NULL, until INTEGER NOT NULL, reason TEXT NOT NULL);
      CREATE TABLE IF NOT EXISTS people(ip TEXT PRIMARY KEY, last INTEGER NOT NULL, data TEXT NOT NULL) WITHOUT ROWID;
      CREATE TABLE IF NOT EXISTS scores(ip TEXT PRIMARY KEY, score INTEGER NOT NULL, at INTEGER NOT NULL) WITHOUT ROWID;
      CREATE TABLE IF NOT EXISTS reported(ip TEXT PRIMARY KEY, at INTEGER NOT NULL, text TEXT NOT NULL) WITHOUT ROWID;
      CREATE TABLE IF NOT EXISTS exceptions(id INTEGER PRIMARY KEY AUTOINCREMENT, rule TEXT NOT NULL, site TEXT NOT NULL, at INTEGER NOT NULL, by TEXT NOT NULL, UNIQUE(rule, site));
      CREATE TABLE IF NOT EXISTS listed(ip TEXT PRIMARY KEY) WITHOUT ROWID;`)
    // Who may open private websites. An older worker does not look at this column.
    for (const t of ['allowed', 'names']) if (!(this.db.query(`PRAGMA table_info(${t})`).all() as { name: string }[]).some(c => c.name === 'private')) this.db.exec(`ALTER TABLE ${t} ADD COLUMN private INTEGER NOT NULL DEFAULT 0`)
  }
  together<T>(work: () => T): T { return this.db.transaction(work).immediate() }

  addEvent(e: Event): number {
    for (const r of e.rules) this.db.query('INSERT INTO hours VALUES (?, ?, 1) ON CONFLICT DO UPDATE SET count = count + 1').run(r, Math.floor(e.at / 3600000))
    return Number(this.db.query('INSERT INTO events(at, module, event, ip, rules, text, fields) VALUES (?, ?, ?, ?, ?, ?, ?)')
      .run(e.at, e.module, e.event, e.ip, JSON.stringify(e.rules), e.text, JSON.stringify(e.fields)).lastInsertRowid)
  }
  events(q: { after?: number; before?: number; ip?: string; module?: string; rule?: string; since?: number; limit: number }): (Event & { id: number })[] {
    const where: string[] = ['1'], values: (string | number)[] = []
    const add = (sql: string, v: string | number | undefined) => { if (v !== undefined) { where.push(sql); values.push(v) } }
    add('id > ?', q.after); add('id < ?', q.before); add('ip = ?', q.ip); add('module = ?', q.module); add('at >= ?', q.since)
    add("EXISTS (SELECT 1 FROM json_each(rules) WHERE value = ?)", q.rule)
    const order = q.after === undefined && q.since === undefined ? 'DESC' : 'ASC'
    return (this.db.query(`SELECT * FROM events WHERE ${where.join(' AND ')} ORDER BY id ${order} LIMIT ?`).all(...values, q.limit) as Row[]).map(event)
  }
  /** Newest first, in the order in which they were read. `from` is the number given by `idAt`, so that each part is found at once. */
  between(from: number, before: number, ip: string | undefined, limit: number) {
    return (this.db.query(`SELECT * FROM events WHERE id >= ? AND id < ?${ip ? ' AND ip = ?' : ''} ORDER BY id DESC LIMIT ?`).all(from, before, ...(ip ? [ip] : []), limit) as Row[]).map(event)
  }
  idAt(since: number) { return (this.db.query('SELECT min(id) AS id FROM events WHERE at >= ?').get(since) as { id: number | null }).id ?? undefined }
  firstEvent() { return (this.db.query('SELECT min(at) AS at FROM events').get() as { at: number | null }).at ?? undefined }

  /** Rules that are turned off for one website. */
  exceptions() { return this.db.query('SELECT * FROM exceptions ORDER BY id').all() as Exception[] }
  except(rule: string, site: string, by: string, at: number) { return this.db.query('INSERT INTO exceptions(rule, site, at, by) VALUES (?, ?, ?, ?) ON CONFLICT DO NOTHING').run(rule, site, at, by).changes > 0 }
  endException(id: number) { return (this.db.query('DELETE FROM exceptions WHERE id = ? RETURNING *').get(id) as Exception | null) ?? undefined }

  /** How often an address matched each rule. */
  countsOf(ip: string) {
    return {
      total: (this.db.query('SELECT count(*) AS n FROM events WHERE ip = ?').get(ip) as { n: number }).n,
      rules: this.db.query('SELECT value AS rule, count(*) AS n FROM (SELECT rules FROM events WHERE ip = ? ORDER BY id DESC LIMIT 20000), json_each(rules) GROUP BY value ORDER BY n DESC LIMIT 50').all(ip) as { rule: string; n: number }[],
    }
  }
  lastEvent(): number { return (this.db.query('SELECT max(id) AS id FROM events').get() as { id: number | null }).id ?? 0 }

  addDecision(d: Omit<Decision, 'id'>): number {
    return Number(this.db.query('INSERT INTO decisions(ip, at, until, rule, reason, state, why) VALUES (?, ?, ?, ?, ?, ?, ?)').run(d.ip, d.at, d.until, d.rule, d.reason, d.state, d.why).lastInsertRowid)
  }
  endDecision(id: number, state: Decision['state'], why: string, until: number) { this.db.query('UPDATE decisions SET state = ?, why = ?, until = min(until, ?) WHERE id = ?').run(state, why, until, id) }
  /** Who is blocked now. */
  blocks(now: number) { return this.db.query("SELECT * FROM decisions WHERE state = 'blocked' AND until > ? ORDER BY id DESC LIMIT 50000").all(now) as Decision[] }
  trust(ip: string, at: number) { this.db.query('INSERT INTO trusted VALUES (?, ?) ON CONFLICT DO UPDATE SET at = max(at, excluded.at)').run(ip, at) }
  trusted(ip: string, since: number) { return !!this.db.query('SELECT 1 FROM trusted WHERE ip = ? AND at >= ?').get(ip, since) }
  trustedSince(since: number) { return (this.db.query('SELECT ip FROM trusted WHERE at >= ?').all(since) as { ip: string }[]).map(r => r.ip) }
  /** Changes when another program, such as a command of the owner, changed something. */
  version() { return (this.db.query('PRAGMA data_version').get() as { data_version: number }).data_version }
  decisions(limit = 500) { return this.db.query('SELECT * FROM decisions ORDER BY id DESC LIMIT ?').all(limit) as Decision[] }
  /** The block that runs now, however long ago it began. */
  blockOf(ip: string, now: number) { return (this.db.query("SELECT * FROM decisions WHERE ip = ? AND state = 'blocked' AND until > ? ORDER BY id DESC LIMIT 1").get(ip, now) as Decision | null) ?? undefined }
  decisionsOf(ip: string, since: number) { return this.db.query('SELECT * FROM decisions WHERE ip = ? AND at >= ? ORDER BY id DESC').all(ip, since) as Decision[] }

  position(source: string) { return (this.db.query('SELECT value FROM positions WHERE source = ?').get(source) as { value: string } | null)?.value }
  setPosition(source: string, value: string) { this.db.query('INSERT OR REPLACE INTO positions VALUES (?, ?)').run(source, value) }

  /** Before 0.5, the place in a journal was saved without the name of its module. */
  oldPositions(module: string, journal: string) {
    for (const before of ['', 'before ']) this.db.query('INSERT OR IGNORE INTO positions SELECT ?, value FROM positions WHERE source = ?').run(`${before}${module} ${journal}`, `${before}${journal}`)
  }
  dropPosition(source: string) { this.db.query('DELETE FROM positions WHERE source = ?').run(source) }

  /** True the first time this rule sees this value. */
  isNew(rule: string, value: string, at: number) { return this.db.query('INSERT INTO seen VALUES (?, ?, ?) ON CONFLICT DO NOTHING').run(rule, value, at).changes > 0 }
  today(now: number) {
    const rows = this.db.query('SELECT rule, sum(count) AS n FROM hours WHERE hour > ? GROUP BY rule').all(Math.floor(now / 3600000) - 24) as { rule: string; n: number }[]
    return new Map(rows.map(r => [r.rule, r.n]))
  }

  allowed() { return (this.db.query('SELECT * FROM allowed ORDER BY id').all() as Allowed[]).map(a => ({ ...a, private: !!a.private })) }
  mayOpen(what: 'allowed' | 'names', id: number, on: boolean) { return this.db.query(`UPDATE ${what} SET private = ? WHERE id = ?`).run(on ? 1 : 0, id).changes > 0 }
  allow(ip: string, name: string, by: string, at: number) { return this.db.query('INSERT INTO allowed(ip, name, at, by) VALUES (?, ?, ?, ?) ON CONFLICT DO NOTHING').run(ip, name, at, by).changes > 0 }
  disallow(id: number) { return (this.db.query('DELETE FROM allowed WHERE id = ? RETURNING *').get(id) as Allowed | null) ?? undefined }

  names() { return (this.db.query('SELECT * FROM names ORDER BY id').all() as (Omit<AllowedName, 'ips'> & { ips: string; found: number })[]).map(n => ({ ...n, private: !!n.private, ips: JSON.parse(n.ips) as string[] })) }
  allowName(host: string, name: string, by: string, at: number) { return this.db.query('INSERT INTO names(host, name, at, by) VALUES (?, ?, ?, ?) ON CONFLICT DO NOTHING').run(host, name, at, by).changes > 0 }
  foundName(id: number, ips: string[], looked: number, found: number, problem: string) { this.db.query('UPDATE names SET ips = ?, looked = ?, found = ?, problem = ? WHERE id = ?').run(JSON.stringify(ips), looked, found, problem, id) }
  disallowName(id: number) { return (this.db.query('DELETE FROM names WHERE id = ? RETURNING host').get(id) as { host: string } | null)?.host }

  ranges(now: number) { return this.db.query('SELECT * FROM ranges WHERE until > ? ORDER BY id DESC').all(now) as Range[] }
  addRange(net: string, at: number, until: number, reason: string) { this.db.query('INSERT INTO ranges(net, at, until, reason) VALUES (?, ?, ?, ?)').run(net, at, until, reason) }
  endRange(net: string, now: number) { return this.db.query('UPDATE ranges SET until = ? WHERE net = ? AND until > ?').run(now, net, now).changes > 0 }

  people() { return this.db.query('SELECT ip, data FROM people ORDER BY last').all() as { ip: string; data: string }[] }
  person(ip: string, last: number, data: string | undefined) {
    if (data === undefined) this.db.query('DELETE FROM people WHERE ip = ?').run(ip)
    else this.db.query('INSERT OR REPLACE INTO people VALUES (?, ?, ?)').run(ip, last, data)
  }

  score(ip: string, since: number) { return (this.db.query('SELECT score FROM scores WHERE ip = ? AND at > ?').get(ip, since) as { score: number } | null)?.score }
  setScore(ip: string, score: number, at: number) { this.db.query('INSERT OR REPLACE INTO scores VALUES (?, ?, ?)').run(ip, score, at) }
  reported(limit = 100) { return this.db.query('SELECT * FROM reported ORDER BY at DESC LIMIT ?').all(limit) as { ip: string; at: number; text: string }[] }
  reportedAt(ip: string) { return (this.db.query('SELECT at FROM reported WHERE ip = ?').get(ip) as { at: number } | null)?.at ?? 0 }
  setReported(ip: string, at: number, text: string) { this.db.query('INSERT OR REPLACE INTO reported VALUES (?, ?, ?)').run(ip, at, text) }
  retracted(ip: string) { this.db.query('DELETE FROM reported WHERE ip = ?').run(ip) }
  listed() { return (this.db.query('SELECT ip FROM listed').all() as { ip: string }[]).map(r => r.ip) }
  setListed(ips: string[]) { this.together(() => { this.db.query('DELETE FROM listed').run(); const add = this.db.query('INSERT OR IGNORE INTO listed VALUES (?)'); for (const ip of ips) add.run(ip) }) }

  /** Since when the events of a visitor count: a block, or an unblock, starts from zero. */
  starts(since: number) {
    const rows = this.db.query("SELECT ip, max(CASE state WHEN 'undone' THEN until ELSE at END) AS at FROM decisions WHERE at >= ? AND state IN ('blocked', 'would-block', 'undone') GROUP BY ip").all(since) as { ip: string; at: number }[]
    return new Map(rows.map(r => [r.ip, r.at]))
  }
  /** Settings and what protects visitors, for a trial that must not change anything here. */
  copyTo(other: Store) {
    for (const [kind, map] of [['rule', this.settings<Action>('rule')], ['limit', this.settings<Amount>('limit')]] as const) for (const [id, v] of map) other.set(kind, id, v)
    for (const a of this.allowed()) other.allow(a.ip, a.name, a.by, a.at)
    for (const x of this.exceptions()) other.except(x.rule, x.site, x.by, x.at)
    for (const n of this.names()) for (const ip of n.ips) other.allow(ip, n.name, n.by, n.at)
    for (const t of this.db.query('SELECT * FROM trusted').all() as { ip: string; at: number }[]) other.trust(t.ip, t.at)
  }

  settings<T extends Action | boolean | Partial<Amount> | object>(kind: Kind) {
    const rows = this.db.query('SELECT name, value FROM settings WHERE name LIKE ?').all(kind + ':%') as { name: string; value: string }[]
    return new Map(rows.map(r => [r.name.slice(kind.length + 1), JSON.parse(r.value) as T]))
  }
  set(kind: Kind, id: string, value: unknown) {
    if (value === undefined) this.db.query('DELETE FROM settings WHERE name = ?').run(`${kind}:${id}`)
    else this.db.query('INSERT OR REPLACE INTO settings VALUES (?, ?)').run(`${kind}:${id}`, JSON.stringify(value))
  }
  clear(kind: Kind) { this.db.query('DELETE FROM settings WHERE name LIKE ?').run(kind + ':%') }
  changed(by: string, what: string, at: number) { this.db.query('INSERT INTO changes(at, by, what) VALUES (?, ?, ?)').run(at, by, what) }
  changes() { return this.db.query('SELECT * FROM changes ORDER BY id DESC LIMIT 500').all() as Change[] }

  /** Attackers decide how much is recorded, so there is a limit on age and on number. */
  prune(now: number, days: number, most = MOST_EVENTS) {
    this.db.query('DELETE FROM events WHERE at < ? OR id <= ?').run(now - days * 86400000, this.lastEvent() - most)
    this.db.query('DELETE FROM decisions WHERE at < ? AND until < ?').run(now - Math.max(days, 31) * 86400000, now)
    this.db.query('DELETE FROM trusted WHERE at < ?').run(now - 31 * 86400000)
    this.db.query("DELETE FROM positions WHERE source LIKE 'docker: %' AND substr(value, 66) < ?").run(new Date(now - 30 * 86400000).toISOString()) // containers that are long gone
    this.db.query('DELETE FROM hours WHERE hour < ?').run(Math.floor(now / 3600000) - 24 * 8)
    this.db.query('DELETE FROM ranges WHERE until < ?').run(now - 7 * 86400000)
    this.db.query('DELETE FROM scores WHERE at < ?').run(now - 86400000)
    this.db.query('DELETE FROM reported WHERE at < ?').run(now - 31 * 86400000)
    this.db.query('DELETE FROM changes WHERE id <= (SELECT max(id) FROM changes) - 10000').run()
  }
  close() { this.db.close() }
}
