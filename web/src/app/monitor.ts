/** What happens now and what happened: attacks, and all other requests, one by one or counted. */
import { DatePipe, DecimalPipe } from '@angular/common'
import { Component, computed, DestroyRef, effect, inject, Injectable, signal, untracked, viewChild } from '@angular/core'
import { RouterLink } from '@angular/router'
import { HlmBadge } from '@spartan-ng/helm/badge'
import { HlmButton } from '@spartan-ng/helm/button'
import { HlmInput } from '@spartan-ng/helm/input'
import { send, type Group, type Part } from './api.ts'
import { Block } from './block.ts'
import { Chart, Sort, sorted, Wrong, type Columns, type Order } from './parts.ts'
import { Events, Meanings, say, Servers, Standing } from './stores.ts'

const MINUTE = 60000, HOUR = 60 * MINUTE, DAY = 24 * HOUR
const PERIODS = [['live', 'Live', 15 * MINUTE, 30], ['hour', '1 hour', HOUR, 60], ['day', '24 hours', DAY, 48], ['week', '7 days', 7 * DAY, 56], ['month', '30 days', 30 * DAY, 60]] as const
const WHICH = [['attacks', 'Suspicious'], ['passed', 'Passed'], ['missing', 'Missing pages'], ['errors', 'Errors'], ['all', 'All requests']] as const
const GROUPS = [['', 'One by one'], ['ip', 'By address'], ['site', 'By website'], ['path', 'By page'], ['rule', 'By rule'], ['status', 'By answer']] as const
type Filter = 'ip' | 'site' | 'path' | 'rule' | 'status'
type Row = { key: string; server: string; id?: number; at: number; ip: string; site: string; named: boolean; path: string; status: string; took: number; rules: string[]; means: string[]; text: string; standing: string }
type Counted = Group & { server: string; names: string[]; means: string[]; standing: string }

/** What was chosen stays while other pages are open. */
@Injectable({ providedIn: 'root' })
export class Chosen {
  period = signal<(typeof PERIODS)[number][0]>('live'); which = signal<(typeof WHICH)[number][0]>('attacks'); group = signal<(typeof GROUPS)[number][0]>(''); server = signal(''); find = signal(''); only = signal<Partial<Record<Filter, string>>>({}); limit = signal(200)
  rows = signal<Order>({ by: 'at', down: true }); groups = signal<Order>({ by: 'count', down: true })
  /** Everything of one address. */
  of(ip: string) { this.only.set({ ip }); this.group.set(''); this.find.set(''); this.which.set('all'); this.period.set('day') }
}

@Component({
  imports: [DatePipe, DecimalPipe, HlmBadge, HlmButton, HlmInput, RouterLink, Block, Chart, Sort, Wrong],
  template: `
    <header class="mb-3 flex flex-wrap items-center gap-2">
      <h1 class="mr-auto text-lg font-semibold">Monitor</h1>
      @if (q.period() === 'live') { <button hlmBtn variant="outline" (click)="pause()">{{ paused() ? 'Continue' : 'Pause' }}@if (stream() && events.waiting()) { ({{ events.waiting() }} new) }</button> }
      @else { <button hlmBtn variant="outline" [disabled]="busy()" (click)="load()">{{ busy() ? 'Reading…' : 'Refresh' }}</button> }
    </header>
    <div class="mb-3 flex gap-1 overflow-x-auto" role="group" aria-label="Period">@for (p of PERIODS; track p[0]) { <button hlmBtn [variant]="q.period() === p[0] ? 'secondary' : 'ghost'" [attr.aria-pressed]="q.period() === p[0]" (click)="q.period.set(p[0])">{{ p[1] }}</button> }</div>
    <div class="mb-3 grid grid-cols-2 gap-2 sm:flex sm:flex-wrap">
      <select aria-label="Which requests" (change)="q.which.set($any(val($event)))">@for (w of WHICH; track w[0]) { <option [value]="w[0]" [selected]="w[0] === q.which()">{{ w[1] }}</option> }</select>
      <select aria-label="Group" (change)="q.group.set($any(val($event)))">@for (g of GROUPS; track g[0]) { <option [value]="g[0]" [selected]="g[0] === q.group()">{{ g[1] }}</option> }</select>
      @if (servers.list().length > 1) { <select aria-label="Server" (change)="q.server.set(val($event))"><option value="">All servers</option>@for (s of servers.sorted(); track s.id) { <option [value]="s.id" [selected]="s.id === q.server()">{{ s.name }}</option> }</select> }
      <input hlmInput class="sm:!w-56" [class.col-span-2]="servers.list().length < 2" type="search" placeholder="Find an IP or words" aria-label="Find" [value]="q.find()" (input)="q.find.set(val($event))">
    </div>
    @if (filters().length) { <p class="mb-3 flex flex-wrap items-center gap-2 text-sm">Only @for (f of filters(); track f[0]) { <button hlmBtn variant="secondary" size="sm" class="max-w-full" [attr.aria-label]="'Remove ' + f[1]" (click)="only(f[0])"><span class="truncate">{{ f[1] }}</span> ×</button> }</p> }
    @for (t of problems(); track t) { <p role="alert" class="mb-3 text-sm text-destructive">{{ t }}</p> }
    @for (t of notes(); track t) { <p class="mb-3 text-sm text-muted-foreground">{{ t }}</p> }
    @if (!stream() && found().length) { <app-chart [bars]="chart()" [since]="span().since" [until]="span().until" [label]="(total() | number) + (q.which() === 'attacks' ? ' suspicious event' : ' request') + (total() === 1 ? '' : 's')" /> }
    @if (!servers.list().length) {
      <div class="rounded-xl border border-dashed p-8 text-center"><p>There are no servers yet.</p><a hlmBtn class="mt-4" routerLink="/servers">Add a server</a></div>
    } @else if (!(q.group() ? groups() : rows()).length) {
      <p class="rounded-xl border border-dashed p-8 text-center text-muted-foreground">{{ busy() ? 'Reading…' : q.find() || q.server() || filters().length ? 'Nothing matches.' : stream() ? 'No attacks yet. They appear here the moment they happen.' : 'Nothing in this time.' }}</p>
    } @else if (q.group()) {
      <app-sort [columns]="GROUPED" [(order)]="q.groups" grid="sm:grid sm:gap-3 sm:px-3 sm:grid-cols-[4.5rem_1fr_5rem_8rem_8.5rem]" />
      <ol class="divide-y rounded-xl border bg-card transition-opacity" [class.opacity-60]="busy() && !quiet()">
        @for (g of groups(); track g.key) {
          <li class="grid grid-cols-[3.5rem_1fr_auto] items-start gap-x-3 gap-y-1 px-3 py-2.5 text-sm sm:grid-cols-[4.5rem_1fr_5rem_8rem_8.5rem]">
            <span class="text-right font-medium sm:text-left">{{ g.count | number }}×</span>
            <div class="min-w-0"><p class="flex flex-wrap items-center gap-x-2">@if (q.group() === 'ip' && g.key) { <a class="font-mono break-all hover:underline" title="What is known about it" [routerLink]="['/address', g.key]">{{ g.key }}</a> } @else { <span class="break-all" [class.font-mono]="q.group() === 'path'">{{ name(g.key) }}</span> }@if (g.standing) { <span hlmBadge [variant]="g.standing === 'blocked' ? 'destructive' : 'secondary'">{{ g.standing }}</span> }</p>
              @if (g.means.length && q.group() !== 'rule') { <p class="mt-0.5 break-words">{{ g.means.join('. ') }}</p> }
              <p class="mt-0.5 text-xs break-words text-muted-foreground">{{ about(g) }}<span class="sm:hidden">{{ seen(g) ? ' · ' + seen(g) : '' }} · last {{ g.last | date: 'MMM d, HH:mm' }}</span></p></div>
            <span class="hidden text-muted-foreground sm:block">{{ seen(g) }}</span><time class="hidden text-muted-foreground sm:block">{{ g.last | date: 'MMM d, HH:mm:ss' }}</time>
            <span class="flex flex-col items-end gap-1 sm:flex-row sm:justify-end">@if (g.key || q.group() === 'site' || q.group() === 'path') { <button hlmBtn variant="outline" size="sm" (click)="enter(g)">Show</button> }@if (q.group() === 'ip' && g.key && !g.standing) { <button hlmBtn variant="destructive" size="sm" (click)="block().ask(g.key)">Block</button> }</span>
          </li> }
      </ol>
    } @else {
      <app-sort [columns]="LISTED" [(order)]="q.rows" grid="sm:grid sm:gap-3 sm:px-3 sm:grid-cols-[8rem_9.5rem_1fr_7.5rem_3.5rem]" />
      <ol class="divide-y rounded-xl border bg-card transition-opacity" [class.opacity-60]="busy() && !quiet()">
        @for (e of rows(); track e.key) {
          <li class="grid grid-cols-[1fr_auto] items-start gap-x-3 gap-y-1 px-3 py-2.5 text-sm sm:grid-cols-[8rem_9.5rem_1fr_7.5rem_3.5rem]">
            <span class="text-xs text-muted-foreground sm:text-sm"><time>{{ e.at | date: 'MMM d, HH:mm:ss' }}</time><span class="sm:block"><span class="sm:hidden"> · </span>{{ servers.names().get(e.server) }}</span></span>
            <span class="row-start-2 flex min-w-0 flex-wrap items-center gap-x-2 sm:row-start-auto"><a class="font-mono break-all hover:underline" title="What is known about it" [routerLink]="['/address', e.ip]">{{ e.ip }}</a>@if (e.standing) { <span hlmBadge [variant]="e.standing === 'blocked' ? 'destructive' : 'secondary'">{{ e.standing }}</span> }</span>
            <div class="col-span-2 row-start-3 min-w-0 sm:col-span-1 sm:row-start-auto">
              @if (e.means.length) { <p class="break-words font-medium" [title]="e.rules.join(', ')">{{ e.means[0] }}</p> }
              <p class="font-mono text-xs break-all" [class]="e.means.length ? 'mt-0.5 text-muted-foreground' : 'sm:pt-0.5'">{{ e.text }}</p>
              @if (e.means.length > 1) { <p class="mt-0.5 text-xs text-muted-foreground">Also: {{ e.means.slice(1).join('. ') }}</p> }
              @if (e.site || may(e)) { <p class="mt-1 flex flex-wrap gap-x-4 text-xs text-muted-foreground">@if (e.site) { <button class="!min-h-0 py-0.5 text-left break-all underline decoration-dotted underline-offset-2 hover:text-foreground" [title]="e.site" (click)="only('site', e.site)">{{ e.named ? 'Only this website' : 'Only ' + e.site }}</button> }@if (may(e)) { <button class="!min-h-0 py-0.5 underline decoration-dotted underline-offset-2 hover:text-foreground" (click)="wrong().ask({ server: e.server, ip: e.ip, site: e.site, named: e.named, rules: e.rules, blocked: e.standing === 'blocked' })">Not an attack?</button> }</p> }
            </div>
            <span class="hidden text-muted-foreground sm:block">{{ e.status }}@if (e.took) { <span class="block text-xs">{{ time(e.took) }}</span> }</span>
            <span class="col-start-2 row-span-2 row-start-1 flex flex-col items-end gap-1 sm:col-start-auto sm:row-span-1 sm:row-start-auto">@if (e.took) { <span class="text-xs text-muted-foreground sm:hidden">{{ time(e.took) }}</span> }@if (e.ip && !e.standing && e.rules.length) { <button hlmBtn variant="destructive" size="sm" data-block (click)="block().ask(e.ip)">Block</button> }</span>
          </li> }
      </ol> }
    @if (left(); as n) { <p class="mt-3 flex flex-wrap items-center gap-3 text-sm text-muted-foreground">{{ n }}@if (q.limit() < 1000) { <button hlmBtn variant="outline" size="sm" [disabled]="busy()" (click)="q.limit.set(1000)">Show more</button> }</p> }
    <app-block (done)="ask()" /><app-wrong (changed)="ask()" />`,
})
export class Monitor {
  protected q = inject(Chosen); protected events = inject(Events); protected servers = inject(Servers); private meanings = inject(Meanings); private standing = inject(Standing); protected block = viewChild.required(Block); protected wrong = viewChild.required(Wrong)
  protected PERIODS = PERIODS; protected WHICH = WHICH; protected GROUPS = GROUPS; protected val = (e: globalThis.Event) => (e.target as HTMLInputElement).value
  protected GROUPED: Columns = [[['count', 'How many']], [['key', 'Name']], [['visitors', 'Visitors']], [['last', 'Last']]]
  protected LISTED: Columns = [[['at', 'Time']], [['ip', 'Address']], [['site', 'Website'], ['path', 'Page']], [['status', 'Answer'], ['took', 'Took']]]
  protected found = signal<(Part & { found: NonNullable<Part['found']> })[]>([]); private refused = signal<string[]>([]); protected busy = signal(false); protected quiet = signal(false); private held = signal(false); protected span = signal({ since: 0, until: 0 })
  /** New attacks arrive by themselves; the rest is asked for. */
  protected stream = computed(() => this.q.period() === 'live' && this.q.which() === 'attacks')
  protected paused = computed(() => this.stream() ? !!this.events.held() : this.held())
  private online = computed(() => this.servers.list().filter(s => s.state === 'online').map(s => `${s.id} ${s.worker}`).sort().join())
  private words = signal(''); private asked = ''; private soon: ReturnType<typeof setTimeout> | undefined; private again: ReturnType<typeof setTimeout> | undefined; private stop: AbortController | undefined
  constructor() {
    // The first answer can be a moment old: look once more.
    const often = setInterval(() => void this.ask(), 15000), once = setTimeout(() => void this.ask(), 2000)
    inject(DestroyRef).onDestroy(() => { clearInterval(often); for (const t of [once, this.soon, this.again]) clearTimeout(t); this.stop?.abort(); this.events.hold(false) })
    effect(() => { const ips = this.ips(); if (ips !== this.asked) this.soon ??= setTimeout(() => { this.soon = undefined; void this.ask() }, this.asked ? 2000 : 0) })
    this.words.set(this.q.find())
    effect(clean => { const f = this.q.find(), t = setTimeout(() => this.words.set(f), 400); clean(() => clearTimeout(t)) })
    effect(() => { const o = this.q; o.period(); o.which(); o.group(); o.server(); o.only(); o.limit(); this.words(); this.online(); (o.group() ? o.groups : o.rows)(); untracked(() => void this.load()) })
  }
  protected async load(quiet = false) {
    clearTimeout(this.again); this.stop?.abort()
    if (this.stream() || !this.online()) { this.busy.set(false); this.found.set([]); this.refused.set([]); return }
    const mine = this.stop = new AbortController(), o = this.q, [, , length, bars] = PERIODS.find(p => p[0] === o.period())!, until = Date.now(), since = until - length, order = (o.group() ? o.groups : o.rows)()
    this.busy.set(true); this.quiet.set(quiet)
    try {
      const all = await send<Part[]>('/api/history', { since, until, bars, which: o.which(), sort: order.by, order: order.down ? 'down' : 'up', limit: o.limit(), ...(o.group() ? { group: o.group() } : {}), ...(o.server() ? { server: o.server() } : {}), ...(this.words().trim() ? { find: this.words().trim() } : {}), ...o.only() }, 'POST', mine.signal)
      if (mine.signal.aborted) return
      this.span.set({ since, until }); this.found.set(all.filter(p => p.found) as never); this.refused.set(all.filter(p => p.text).map(p => `${this.servers.names().get(p.server)}: ${p.text}`))
    } catch (e) { if (!mine.signal.aborted) this.refused.set([say(e)]) } finally {
      if (!mine.signal.aborted) { this.busy.set(false); if (o.period() === 'live') this.repeat() }
    }
  }
  private repeat() { this.again = setTimeout(() => { if (this.held() || document.hidden) this.repeat(); else void this.load(true) }, 5000) }
  protected pause() { if (this.stream()) this.events.hold(!this.events.held()); else this.held.update(h => !h) }
  protected only(what: Filter, value?: string) { this.q.only.update(o => { const n = { ...o }; if (value === undefined) delete n[what]; else n[what] = value; return n }) }
  protected filters = computed(() => (Object.entries(this.q.only()) as [Filter, string][]).map(([k, v]) => [k, k === 'rule' ? this.explain(v) : v || 'unknown'] as const))
  protected enter(g: Counted) { const by = this.q.group() as Filter; this.q.group.set(''); this.only(by, g.key) }
  private explain(id: string) { for (const r of Object.values(this.meanings.rules())) if (r[id]) return r[id].explain; return id }
  protected name(key: string) { const by = this.q.group(); return !key ? by === 'site' ? 'Website not known' : by === 'rule' ? 'No rule' : 'Not a web request' : by === 'rule' ? this.explain(key) : key }
  protected seen(g: Counted) { return this.q.group() === 'ip' ? '' : `${g.visitors >= 1000 ? '1000+' : g.visitors} visitor${g.visitors === 1 ? '' : 's'}` }
  protected about(g: Counted) { return [g.names.join(', '), this.q.group() === 'site' ? '' : g.sites.join(', '), this.q.group() === 'status' ? '' : g.statuses.join(', ')].filter(Boolean).join(' · ') }
  protected time(ms: number) { return ms < 1000 ? `${ms} ms` : `${(ms / 1000).toFixed(1)} s` }
  protected may(e: Row) { return e.rules.length > 0 && e.status !== '' && this.servers.can(e.server, 'except') }

  private stand(server: string, ip: string) { return this.standing.known()[server]?.[ip] ?? '' }
  private live = computed<Row[]>(() => {
    const o = this.q.only(), server = this.q.server(), words = this.q.find().trim().toLowerCase().split(/\s+/)
    return this.events.shown().map(e => ({ key: e.server + e.id, server: e.server, id: e.id, at: e.at, ip: e.ip, site: e.fields['host'] ?? '', named: !!e.fields['host'], path: e.fields['path'] ?? '', status: e.fields['status'] ?? '', took: 0, rules: e.rules, means: this.meanings.of(e), text: e.text, standing: this.stand(e.server, e.ip) }))
      .filter(r => (!server || r.server === server) && (Object.entries(o) as [Filter, string][]).every(([k, v]) => k === 'rule' ? r.rules.includes(v) : k === 'ip' && v.includes('/') ? r.ip.startsWith(v.split('::')[0]!) : r[k] === v)).filter(r => { const all = `${r.ip} ${r.site} ${r.text} ${r.rules.join(' ')} ${r.means.join(' ')}`.toLowerCase(); return words.every(w => all.includes(w)) })
  })
  private every = computed<Row[]>(() => this.stream() ? this.live() : this.found().flatMap(p => p.found.list.map((r, i) => ({ ...r, key: `${p.server} ${r.id ?? `${r.at} ${r.ip} ${i}`}`, server: p.server, means: this.meanings.of({ server: p.server, rules: r.rules } as never), standing: this.stand(p.server, r.ip) }))))
  protected rows = computed(() => sorted(this.every(), (r, by) => r[by as 'at'], this.q.rows()).slice(0, this.q.limit()))
  private counted = computed<Counted[]>(() => {
    const by = this.q.group(), all = new Map<string, Counted>(), add = (list: string[], more: string[], most: number) => { for (const m of more) if (m && !list.includes(m) && list.length < most) list.push(m) }
    if (!by) return []
    const put = (server: string, g: Group) => {
      const c = all.get(g.key) ?? { ...g, count: 0, visitors: 0, rules: [], sites: [], statuses: [], server, names: [], means: [], standing: '' }, s = by === 'ip' ? this.stand(server, g.key) : ''
      c.count += g.count; c.visitors += g.visitors; c.first = Math.min(c.first, g.first); c.last = Math.max(c.last, g.last); if (s === 'blocked' || !c.standing) c.standing = s
      add(c.names, [this.servers.names().get(server) ?? ''], 20); add(c.rules, g.rules, 8); add(c.sites, g.sites, 5); add(c.statuses, g.statuses, 6); add(c.means, this.meanings.of({ server, rules: g.rules } as never), 6); all.set(g.key, c)
    }
    if (!this.stream()) for (const p of this.found()) for (const g of p.found.groups) put(p.server, g)
    else {
      const who = new Map<string, Set<string>>()
      for (const r of this.live()) for (const key of by === 'rule' ? r.rules : [r[by]]) { const ips = who.get(key) ?? new Set(); who.set(key, ips); const visitors = ips.has(r.ip) ? 0 : 1; ips.add(r.ip); put(r.server, { key, count: 1, visitors, first: r.at, last: r.at, rules: r.rules, sites: [r.site], statuses: [r.status] }) }
    }
    return [...all.values()]
  })
  protected groups = computed(() => sorted(this.counted(), (g, by) => by === 'key' ? this.name(g.key) : g[by as 'count'], this.q.groups()).slice(0, this.q.limit()))
  protected total = computed(() => this.found().reduce((n, p) => n + p.found.total, 0))
  protected chart = computed(() => this.found().reduce<number[]>((all, p) => p.found.chart.map((n, i) => n + (all[i] ?? 0)), []))
  protected left = computed(() => {
    const some = (n: number) => n.toLocaleString('en')
    if (this.stream()) { const n = this.q.group() ? 0 : this.live().length - this.rows().length; return n > 0 ? `${some(n)} more are not shown.` : '' }
    if (this.q.group()) { const n = Math.max(0, ...this.found().map(p => p.found.different)), here = this.groups().length; return n > here ? `The first ${some(here)} are shown.` : '' }
    return this.total() > this.rows().length ? `The first ${some(this.rows().length)} of ${some(this.total())} are shown.` : ''
  })
  protected problems = this.refused.asReadonly()
  protected notes = computed(() => {
    const out: string[] = [], starts: string[] = [], date = new DatePipe('en-US')
    if (this.stream()) return out
    for (const p of this.found()) {
      const name = this.servers.names().get(p.server), { from, since, complete, unread, more } = p.found
      if (!complete) out.push(`${name}: this takes too long, so only what came after ${date.transform(from, 'MMM d, HH:mm')} is complete. Choose a shorter time.`)
      else if (from > since + (p.found.until - since) / 4 && p.found.total) starts.push(`${date.transform(from, 'MMM d, HH:mm')} on ${name}`)
      if (unread) out.push(`${name}: ${unread} log file${unread === 1 ? '' : 's'} could not be read.`)
      if (more) out.push(`${name}: there are very many different ones, so the rarest are left out.`)
    }
    if (starts.length) out.push(`There is nothing older than ${starts.join(', ')}.`)
    const inside = this.q.which() === 'attacks' ? [] : this.servers.list().filter(s => this.found().some(p => p.server === s.id) && s.read.length).map(s => s.name)
    if (inside.length) out.push(`${inside.join(', ')}: only suspicious requests to its containers are kept, so the others are missing here.`)
    return out
  })
  private ips = computed(() => [...new Set((this.q.group() === 'ip' ? this.groups().map(g => g.key) : this.q.group() ? [] : this.rows().map(r => r.ip)).filter(Boolean))].slice(0, 500).sort().join())
  /** Soon after something new, but not for every event of an attack. */
  protected ask() { this.asked = this.ips(); return this.standing.ask(this.asked.split(',').filter(Boolean)) }
}
