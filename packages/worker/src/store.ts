/** The worker's memory: one SQLite file. */
import { Database } from 'bun:sqlite'
import type { Action, Allowed, Change, Decision, Event } from '@lazysec/api'

export const MOST_EVENTS = 1_000_000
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
      CREATE TABLE IF NOT EXISTS changes(id INTEGER PRIMARY KEY AUTOINCREMENT, at INTEGER NOT NULL, by TEXT NOT NULL, what TEXT NOT NULL);`)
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
  lastEvent(): number { return (this.db.query('SELECT max(id) AS id FROM events').get() as { id: number | null }).id ?? 0 }

  addDecision(d: Omit<Decision, 'id'>): number {
    return Number(this.db.query('INSERT INTO decisions(ip, at, until, rule, reason, state, why) VALUES (?, ?, ?, ?, ?, ?, ?)').run(d.ip, d.at, d.until, d.rule, d.reason, d.state, d.why).lastInsertRowid)
  }
  endDecision(id: number, state: Decision['state'], why: string, until: number) { this.db.query('UPDATE decisions SET state = ?, why = ?, until = min(until, ?) WHERE id = ?').run(state, why, until, id) }
  /** Who is blocked now. */
  blocks(now: number) { return this.db.query("SELECT * FROM decisions WHERE state = 'blocked' AND until > ? ORDER BY id DESC LIMIT 50000").all(now) as Decision[] }
  trust(ip: string, at: number) { this.db.query('INSERT INTO trusted VALUES (?, ?) ON CONFLICT DO UPDATE SET at = max(at, excluded.at)').run(ip, at) }
  trusted(ip: string, since: number) { return !!this.db.query('SELECT 1 FROM trusted WHERE ip = ? AND at >= ?').get(ip, since) }
  /** Changes when another program, such as a command of the owner, changed something. */
  version() { return (this.db.query('PRAGMA data_version').get() as { data_version: number }).data_version }
  decisions(limit = 500) { return this.db.query('SELECT * FROM decisions ORDER BY id DESC LIMIT ?').all(limit) as Decision[] }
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

  allowed() { return this.db.query('SELECT * FROM allowed ORDER BY id').all() as Allowed[] }
  allow(ip: string, name: string, by: string, at: number) { return this.db.query('INSERT INTO allowed(ip, name, at, by) VALUES (?, ?, ?, ?) ON CONFLICT DO NOTHING').run(ip, name, at, by).changes > 0 }
  disallow(id: number) { return (this.db.query('DELETE FROM allowed WHERE id = ? RETURNING *').get(id) as Allowed | null) ?? undefined }

  settings<T extends Action | boolean | { count: number; within: number }>(kind: 'rule' | 'limit' | 'module') {
    const rows = this.db.query('SELECT name, value FROM settings WHERE name LIKE ?').all(kind + ':%') as { name: string; value: string }[]
    return new Map(rows.map(r => [r.name.slice(kind.length + 1), JSON.parse(r.value) as T]))
  }
  set(kind: 'rule' | 'limit' | 'module', id: string, value: unknown) {
    if (value === undefined) this.db.query('DELETE FROM settings WHERE name = ?').run(`${kind}:${id}`)
    else this.db.query('INSERT OR REPLACE INTO settings VALUES (?, ?)').run(`${kind}:${id}`, JSON.stringify(value))
  }
  changed(by: string, what: string, at: number) { this.db.query('INSERT INTO changes(at, by, what) VALUES (?, ?, ?)').run(at, by, what) }
  changes() { return this.db.query('SELECT * FROM changes ORDER BY id DESC LIMIT 500').all() as Change[] }

  /** Attackers decide how much is recorded, so there is a limit on age and on number. */
  prune(now: number, days: number, most = MOST_EVENTS) {
    this.db.query('DELETE FROM events WHERE at < ? OR id <= ?').run(now - days * 86400000, this.lastEvent() - most)
    this.db.query('DELETE FROM decisions WHERE at < ? AND until < ?').run(now - Math.max(days, 31) * 86400000, now)
    this.db.query('DELETE FROM trusted WHERE at < ?').run(now - 31 * 86400000)
    this.db.query("DELETE FROM positions WHERE source LIKE 'docker: %' AND substr(value, 66) < ?").run(new Date(now - 30 * 86400000).toISOString()) // containers that are long gone
    this.db.query('DELETE FROM hours WHERE hour < ?').run(Math.floor(now / 3600000) - 24 * 8)
    this.db.query('DELETE FROM changes WHERE id <= (SELECT max(id) FROM changes) - 10000').run()
  }
  close() { this.db.close() }
}
