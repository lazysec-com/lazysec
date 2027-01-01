/** Suspects, one address, what other limits would do, and AbuseIPDB. */
import { DatePipe } from '@angular/common'
import { Component, computed, effect, ElementRef, inject, input, output, signal, viewChild } from '@angular/core'
import { Router, RouterLink } from '@angular/router'
import { HlmBadge } from '@spartan-ng/helm/badge'
import { HlmButton } from '@spartan-ng/helm/button'
import { HlmInput } from '@spartan-ng/helm/input'
import { HlmLabel } from '@spartan-ng/helm/label'
import { get, send, type Abuse, type Answer, type Found, type Preview, type Score } from './api.ts'
import { Block } from './block.ts'
import { Chosen } from './monitor.ts'
import { FOREVER, Sort, sorted, type Columns, type Order } from './parts.ts'
import { say, Servers, Suspected } from './stores.ts'

export const LEVELS = { check: 'Check now', look: 'Look', wrong: 'Wrong block?' } as const

@Component({
  imports: [DatePipe, HlmButton, HlmBadge, RouterLink, Block, Sort],
  template: `
    <header class="mb-1 flex items-center gap-2"><h1 class="mr-auto text-lg font-semibold">Suspects</h1><button hlmBtn variant="outline" [disabled]="store.loading()" (click)="store.load()">Refresh</button></header>
    <p class="mb-4 text-sm text-muted-foreground">They attacked a website, and then got normal answers from it. Nobody is blocked for this alone.</p>
    @for (t of problems(); track t) { <p role="alert" class="mb-3 text-sm text-destructive">{{ t }}</p> }
    @if (!list().length) { <p class="rounded-xl border border-dashed p-8 text-center text-muted-foreground">{{ store.loading() ? 'Loading…' : 'Nobody to check. The home page, images and scripts do not count, because everybody gets those.' }}</p> }
    @if (list().length) { <app-sort [columns]="COLUMNS" [(order)]="order" /> }
    <ol class="divide-y rounded-xl border bg-card empty:hidden">
      @for (s of list(); track s.server + s.ip) {
        <li class="grid gap-x-3 gap-y-2 px-3 py-3 text-sm sm:grid-cols-[1fr_auto] sm:items-center">
          <div class="min-w-0">
            <p class="flex flex-wrap items-center gap-2"><span hlmBadge [variant]="s.level === 'check' ? 'destructive' : 'secondary'">{{ LEVELS[s.level] }}</span><a class="font-mono break-all hover:underline" [routerLink]="['/address', s.ip]">{{ s.ip }}</a>@if (s.blocked) { <span hlmBadge variant="outline">blocked</span> }</p>
            <p class="mt-1 break-words">{{ s.text }}</p>
            <p class="mt-0.5 text-xs break-words text-muted-foreground">{{ servers.names().get(s.server) }} · last {{ s.last | date: 'MMM d, HH:mm' }} · {{ s.passed }} normal answer{{ s.passed === 1 ? '' : 's' }} · {{ s.attacks }} attack{{ s.attacks === 1 ? '' : 's' }}: {{ s.rules.join(', ') }}</p>
          </div>
          <div class="flex gap-2">
            @if (servers.can(s.server, 'checked')) { <button hlmBtn variant="outline" size="sm" title="It comes back only if it does something new" (click)="store.checked(s.server, s.ip)">Checked</button> }
            @if (!s.blocked) { <button hlmBtn variant="destructive" size="sm" (click)="block().ask(s.ip)">Block</button> }
          </div>
        </li>
      }
    </ol>
    <app-block />`,
})
export class Suspects {
  protected store = inject(Suspected); protected servers = inject(Servers); protected LEVELS = LEVELS; protected block = viewChild.required(Block)
  private ORDER = ['wrong', 'look', 'check']; protected order = signal<Order>({ by: 'level', down: true })
  protected COLUMNS: Columns = [[['level', 'How serious'], ['ip', 'Address'], ['attacks', 'Attacks'], ['passed', 'Normal answers'], ['server', 'Server'], ['last', 'Last']]]
  protected list = computed(() => sorted(this.store.lists().flatMap(l => l.list.map(s => ({ ...s, server: l.server }))).sort((a, b) => b.last - a.last), (s, by) => by === 'level' ? this.ORDER.indexOf(s.level) + (s.blocked ? 0 : 10) : by === 'server' ? this.servers.names().get(s.server) : s[by as 'last'], this.order()))
  protected problems = computed(() => [this.store.text(), ...this.store.lists().filter(l => l.text).map(l => `${this.servers.names().get(l.server)}: ${l.text}`)].filter(Boolean))
  constructor() { void this.store.load() }
}

@Component({
  imports: [DatePipe, HlmButton, HlmBadge, HlmInput, RouterLink, Block],
  template: `
    <h1 class="mb-3 text-lg font-semibold">Look up an address</h1>
    <form class="mb-4 flex gap-2" (submit)="$event.preventDefault(); go(wanted.value)"><input hlmInput #wanted class="!w-full font-mono sm:!w-72" aria-label="Address" placeholder="203.0.113.9" autocomplete="off" autocapitalize="off" spellcheck="false" [value]="ip() ?? ''"><button hlmBtn type="submit">Look up</button></form>
    @if (note()) { <p role="status" class="mb-3 text-sm text-good">{{ note() }}</p> }
    @if (problem()) { <p role="alert" class="mb-3 text-sm text-destructive">{{ problem() }}</p> }
    @if (ip() && list().length) { <div class="mb-4 flex flex-wrap gap-2"><button hlmBtn variant="destructive" (click)="block().ask(bare())">Block {{ bare() }}</button><button hlmBtn variant="outline" (click)="chosen.of(bare())" routerLink="/">Show its requests</button><button hlmBtn variant="outline" (click)="load()">Refresh</button></div> }
    <ul class="grid gap-3">
      @for (r of list(); track r.server) {
        <li class="rounded-xl border bg-card px-4 py-3 text-sm">
          <p class="flex flex-wrap items-center gap-2"><b class="font-medium">{{ servers.names().get(r.server) }}</b>
            @if (r.found; as f) { <span hlmBadge [variant]="f.state === 'blocked' || f.state === 'listed' ? 'destructive' : 'secondary'">{{ STATES[f.state] }}</span>@if (f.score !== null) { <span hlmBadge variant="outline">AbuseIPDB {{ f.score }}%</span> } }</p>
          @if (r.text) { <p class="mt-1 text-destructive">{{ r.text }}</p> }
          @if (r.found; as f) {
            @if (f.text) { <p class="mt-1 break-words">{{ f.text }}@if (f.until) { <span class="text-muted-foreground"> · {{ f.until >= FOREVER ? 'forever' : 'until ' + (f.until | date: 'MMM d, HH:mm') }}</span> }</p> }
            @if (f.careful) { <p class="mt-1 text-accent">{{ f.careful }}</p> }
            @if (f.range) { <p class="mt-1">Its network is watched: {{ f.range }}. One attack blocks it.</p> }
            @if (f.suspect; as s) { <p class="mt-1"><b class="font-medium">Suspect, {{ LEVELS[s.level].toLowerCase() }}:</b> {{ s.text }}</p> }
            @if (f.reported) { <p class="mt-1">Reported to AbuseIPDB {{ f.reported | date: 'MMM d, HH:mm' }}</p> }
            @if (f.rules.length) { <ul class="mt-2 grid gap-0.5">@for (x of f.rules; track x.id) { <li class="flex gap-2"><span class="w-10 shrink-0 text-right text-muted-foreground">{{ x.count }}×</span><span class="min-w-0 break-words">{{ x.explain }}</span></li> }</ul> }
            @else { <p class="mt-1 text-muted-foreground">Nothing suspicious in the history of this server.</p> }
            @if (f.decisions.length) { <details class="mt-2"><summary class="cursor-pointer">{{ f.decisions.length }} decision{{ f.decisions.length === 1 ? '' : 's' }}</summary><ul class="mt-1 grid gap-1">@for (d of f.decisions; track d.id) { <li class="break-words"><span class="text-muted-foreground">{{ d.at | date: 'MMM d, HH:mm' }} · {{ d.state }}</span> {{ d.reason }}@if (d.why) { ({{ d.why }}) }</li> }</ul></details> }
            @if (scores()[r.server]; as s) { <p class="mt-2 rounded-lg border px-3 py-2"><b class="font-medium">AbuseIPDB: {{ s.score }}%</b>, {{ s.reports }} reports in 90 days by {{ s.people }} people@if (s.last) {, last {{ s.last | date: 'MMM d, HH:mm' }}}<span class="block break-words text-muted-foreground">{{ about(s) }}</span></p> }
            <div class="mt-3 flex flex-wrap gap-2">
              @if (servers.can(r.server, 'score') && f.state !== 'allowed') { <button hlmBtn variant="outline" size="sm" [disabled]="busy()" (click)="ask(r.server)">Ask AbuseIPDB</button> }
              @if ((f.state === 'blocked' || f.state === 'listed') && servers.can(r.server, 'unblock')) { <button hlmBtn variant="outline" size="sm" [disabled]="busy()" (click)="act('/api/unblock', { ip: f.ip, servers: [r.server] }, 'Unblocked.')">Unblock</button> }
              @if (f.suspect && servers.can(r.server, 'checked')) { <button hlmBtn variant="outline" size="sm" [disabled]="busy()" (click)="one(r.server, 'checked', { ip: f.suspect.ip }, 'It comes back only if it does something new.')">Checked</button> }
              @if (f.reported && servers.can(r.server, 'retract')) { <button hlmBtn variant="outline" size="sm" [disabled]="busy()" (click)="one(r.server, 'retract', { ip: f.ip }, 'Your reports about it are deleted at AbuseIPDB.')">Take back the report</button> }
              @if (f.state !== 'allowed' && servers.can(r.server, 'allow')) { <form class="flex gap-2" (submit)="$event.preventDefault(); one(r.server, 'allow', { ip: f.ip, name: who.value.trim() }, 'It is never blocked there from now on.')"><input hlmInput #who class="!h-7 !w-32" aria-label="Name" placeholder="Name" required><button hlmBtn variant="outline" size="sm" type="submit" [disabled]="busy()">Never block</button></form> }
            </div>
          }
        </li>
      }
    </ul>
    @if (ip() && loaded() && !list().length) { <p class="rounded-xl border border-dashed p-8 text-center text-muted-foreground">No server is online that can answer this. It needs worker 0.7.</p> }
    <app-block (done)="load()" />`,
})
export class Address {
  protected chosen = inject(Chosen); protected FOREVER = FOREVER; readonly ip = input<string>(); private router = inject(Router); protected servers = inject(Servers); protected block = viewChild.required(Block); protected LEVELS = LEVELS
  protected STATES = { blocked: 'blocked', listed: 'blocked by the AbuseIPDB list', allowed: 'never blocked', '': 'not blocked' } as const
  protected list = signal<Found[]>([]); protected scores = signal<Record<string, Score>>({}); protected problem = signal(''); protected note = signal(''); protected busy = signal(false); protected loaded = signal(false)
  protected bare = computed(() => (this.ip() ?? '').split('/')[0]!)
  private online = computed(() => this.servers.list().filter(s => s.state === 'online').map(s => s.id).sort().join())
  constructor() { effect(() => { if (this.ip() && this.online()) { this.scores.set({}); this.note.set(''); void this.load() } }) }
  protected go(ip: string) { void this.router.navigate(['/address', ip.trim()].filter(Boolean)) }
  protected about(s: Score) { return [s.use, s.provider, s.domain, s.country, s.tor ? 'Tor' : ''].filter(Boolean).join(', ') }
  protected async load() { const ip = this.ip(); if (!ip) return; try { const list = await send<Found[]>('/api/lookup', { ip }); if (ip !== this.ip()) return; this.list.set(list); this.problem.set(''); this.loaded.set(true) } catch (e) { this.list.set([]); this.problem.set(say(e)) } }
  private async work(what: () => Promise<void>) { this.busy.set(true); this.problem.set(''); this.note.set(''); try { await what(); await this.load() } catch (e) { this.problem.set(say(e)) } finally { this.busy.set(false) } }
  protected ask(server: string) { return this.work(async () => { const s = await send<Score>(`/api/servers/${server}/score`, { ip: this.bare() }); this.scores.update(x => ({ ...x, [server]: s })) }) }
  protected one(server: string, what: string, body: unknown, done: string) { return this.act(`/api/servers/${server}/${what}`, body, done) }
  protected act(path: string, body: unknown, done: string) { return this.work(async () => { const a = await send<unknown>(path, body), bad = Array.isArray(a) ? a.find(x => !x.ok) : undefined; if (bad) throw new Error(bad.text); this.note.set(done) }) }
}

@Component({
  selector: 'app-preview', imports: [DatePipe, HlmBadge, HlmButton, RouterLink],
  template: `
    @if (busy()) { <p role="status" class="text-sm text-muted-foreground">Reading the last 7 days…</p> }
    @if (problem()) { <p role="alert" class="text-sm text-destructive">{{ problem() }}</p> }
    @if (found(); as p) {
      <section class="rounded-xl border bg-card text-sm" aria-label="Preview">
        <div class="flex items-start gap-3 px-3 py-3"><div class="min-w-0 flex-1"><p><b class="font-medium">{{ title() }}:</b> {{ p.total }} visitor{{ p.total === 1 ? '' : 's' }} would be blocked, and {{ p.stopped }} of their later attacks stopped.@if (tried()) { Compared with now: {{ p.added }} more, {{ p.gone }} fewer. }</p>
          <p class="mt-0.5 text-xs text-muted-foreground">From {{ p.events }} suspicious events since {{ p.since | date: 'MMM d, HH:mm' }}, without AbuseIPDB. Nothing was changed. Many normal answers can mean a real visitor.</p></div>
          <button hlmBtn variant="ghost" size="sm" (click)="found.set(undefined)">Close</button></div>
        <ol class="max-h-[28rem] divide-y overflow-y-auto border-t empty:hidden">@for (f of p.list; track f.ip) { <li class="px-3 py-2">
          <p class="flex flex-wrap items-center gap-2"><a class="font-mono break-all hover:underline" [routerLink]="['/address', f.ip]">{{ f.ip }}</a>@if (f.change !== 'same') { <span hlmBadge [variant]="f.change === 'new' ? 'destructive' : 'secondary'">{{ f.change === 'new' ? 'new' : 'no longer' }}</span> }<span [class]="f.passed >= 20 ? 'text-accent' : 'text-muted-foreground'">{{ f.passed }} normal answers</span></p>
          <p class="mt-0.5 break-words">{{ f.reason }}</p><p class="mt-0.5 text-xs text-muted-foreground">{{ f.first | date: 'MMM d, HH:mm' }}@if (f.times > 1) { · {{ f.times }} times }@if (f.stopped) { · {{ f.stopped }} later attacks stopped }</p></li> }</ol>
      </section>
    }`,
})
export class PreviewList {
  private place = inject<ElementRef<HTMLElement>>(ElementRef); readonly server = input.required<string>(); protected found = signal<Preview | undefined>(undefined); protected busy = signal(false); protected problem = signal(''); protected title = signal(''); protected tried = signal(false)
  async run(title: string, limits: unknown[]) {
    this.place.nativeElement.scrollIntoView({ block: 'nearest' })
    this.busy.set(true); this.problem.set(''); this.found.set(undefined); this.title.set(title); this.tried.set(limits.length > 0)
    try { this.found.set(await send<Preview>(`/api/servers/${this.server()}/preview`, { limits })) } catch (e) { this.problem.set(say(e)) } finally { this.busy.set(false) }
  }
}

@Component({
  selector: 'app-abuse', imports: [DatePipe, HlmButton, HlmInput, HlmLabel, HlmBadge, RouterLink],
  template: `
    @if (facts(); as a) {
      <div class="grid gap-4 text-sm">
        <section class="rounded-xl border bg-card px-4 py-3">
          <p class="flex items-center gap-2"><b class="font-medium">AbuseIPDB</b><span hlmBadge variant="secondary">{{ a.key ? 'on' : 'off' }}</span></p>
          <p class="mt-1 text-muted-foreground">A public service where servers report attackers. Visitors that attacked here are looked up there with your own key. If others know them too, they are blocked at once. Only the address is sent.</p>
          @if (a.problem) { <p class="mt-2 text-destructive">Last problem: {{ a.problem }}</p> }
          @if (a.key) { <p class="mt-2">{{ a.used }} of {{ a.daily }} requests used today.</p> }
          @if (may()) {
            <form class="mt-3 flex flex-wrap items-end gap-2" (submit)="$event.preventDefault(); saveKey(key.value.trim()); key.value = ''">
              <div class="grid gap-1.5"><label hlmLabel for="abuse-key">{{ a.key ? 'Another key' : 'Your API key' }}</label><input hlmInput #key id="abuse-key" type="password" class="!w-64" autocomplete="off" required></div>
              @if (others().length) { <fieldset class="grid w-full gap-1.5"><legend class="mb-1">Also save it on</legend>@for (o of others(); track o.id) { <label class="flex items-center gap-2"><input type="checkbox" class="size-5 !min-h-0" [checked]="also().has(o.id)" (change)="toggle(o.id)">{{ o.name }}</label> }</fieldset> }
              @if (also().size) { <label class="grid w-full gap-1">Requests a day, for each of these {{ also().size + 1 }} servers<input hlmInput #each class="!w-28" type="number" min="1" max="100000" [value]="share()" required><span class="text-xs text-muted-foreground">A free account has 1,000 a day for all its servers together. It can also load the list of the worst addresses only 5 times a day, so on up to 5 servers. Use less if other programs have the same key.</span></label> }
              <button hlmBtn type="submit" [disabled]="busy()">{{ busy() ? 'Trying it…' : 'Save' }}</button>
              @if (a.key) { <button hlmBtn type="button" variant="outline" [disabled]="busy()" (click)="save({ key: '' }, 'AbuseIPDB is off, and the key is removed from this server.')">Remove the key</button> }</form>
            <p class="mt-2 text-xs text-muted-foreground">Make one at abuseipdb.com, under API. It stays on this server and is never shown again. Your servers may share one.@if (!a.key) { Blocked attackers are then also reported, which is public. You can turn that off below.}</p>
          }
        </section>
        <section class="divide-y rounded-xl border bg-card">
          <div class="flex items-center gap-3 px-4 py-3"><p class="flex-1">Report blocked attackers<span class="block text-muted-foreground">Public. Only the address, and fixed words such as “.env files”. At most once a day, never shared VPN addresses.</span></p><input type="checkbox" class="size-5 !min-h-0" aria-label="Report blocked attackers" [checked]="a.report" [disabled]="!may() || busy()" (change)="save({ report: !a.report }, 'Saved.')"></div>
          <div class="flex items-center gap-3 px-4 py-3"><p class="flex-1">Block the worst 10,000 addresses<span class="block text-muted-foreground">{{ !a.list ? 'Off.' : a.listed ? a.listed + ' addresses, renewed ' + (a.fetched | date: 'MMM d, HH:mm') + ', ' + a.stopped + ' packets stopped.' : !a.key ? 'Renewed every day.' : blocks() ? 'Not downloaded yet.' : 'Only on servers that block. This one only watches.' }} Allowed addresses, shared VPNs and search engines are left out.</span></p><input type="checkbox" class="size-5 !min-h-0" aria-label="Block the worst 10,000 addresses" [checked]="a.list" [disabled]="!may() || busy()" (change)="save({ list: !a.list }, 'Saved.')"></div>
          <form class="grid gap-3 px-4 py-3 sm:grid-cols-3" (submit)="$event.preventDefault(); save({ attack: +attack.value, other: +other.value, daily: +daily.value }, 'Saved.')">
            <label class="grid gap-1">Block after one attack, from<span class="flex items-center gap-2"><input hlmInput #attack class="!w-20" type="number" min="1" max="100" [value]="a.attack" [disabled]="!may()">%</span></label>
            <label class="grid gap-1">After 5 missing pages, from<span class="flex items-center gap-2"><input hlmInput #other class="!w-20" type="number" min="1" max="100" [value]="a.other" [disabled]="!may()">%</span></label>
            <label class="grid gap-1">Requests a day, at most<input hlmInput #daily class="!w-28" type="number" min="1" max="100000" [value]="a.daily" [disabled]="!may()"></label>
            @if (may()) { <div><button hlmBtn variant="outline" type="submit" [disabled]="busy()">Save</button></div> }</form>
        </section>
        @if (a.skipped.length) { <p class="break-words text-muted-foreground">Unblocked by hand, so the list leaves them out: {{ a.skipped.join(', ') }}</p> }
        @if (a.reported.length) { <section><h2 class="mb-2 font-medium">Reported</h2><ul class="divide-y rounded-xl border bg-card">@for (r of a.reported; track r.ip) { <li class="px-4 py-2.5"><p><a class="font-mono break-all hover:underline" [routerLink]="['/address', r.ip]">{{ r.ip }}</a> <span class="text-muted-foreground">{{ r.at | date: 'MMM d, HH:mm' }}</span></p><p class="break-words text-muted-foreground">{{ r.text }}</p></li> }</ul></section> }
      </div>
    }`,
})
export class AbuseTab {
  readonly server = input.required<string>(); readonly may = input(false); readonly blocks = input(false); readonly done = output<string>(); readonly failed = output<string>()
  protected facts = signal<Abuse | undefined>(undefined); protected busy = signal(false)
  private servers = inject(Servers); protected also = signal<ReadonlySet<string>>(new Set()); protected each = viewChild<ElementRef<HTMLInputElement>>('each')
  protected others = computed(() => this.servers.list().filter(s => s.id !== this.server() && s.state === 'online' && s.can.includes('setAbuse')))
  protected share = computed(() => Math.floor(1000 / (this.also().size + 1)))
  constructor() { effect(() => { this.server(); this.also.set(new Set()); void this.load() }) }
  protected toggle(id: string) { this.also.update(s => { const n = new Set(s); if (!n.delete(id)) n.add(id); return n }) }
  protected async saveKey(key: string) {
    const more = [...this.also()], daily = Number(this.each()?.nativeElement.value)
    if (!more.length) return this.save({ key }, 'The key works and is saved on this server.')
    this.busy.set(true); this.failed.emit(''); this.done.emit('')
    try {
      const a = await send<Answer[]>('/api/abuse', { key, daily, servers: [this.server(), ...more] }), name = (x: Answer) => this.servers.names().get(x.server) ?? '', good = a.filter(x => x.ok), bad = a.filter(x => !x.ok)
      if (good.length) this.done.emit(`The key works and is saved on ${good.map(name).join(', ')}.`)
      if (bad.length) this.failed.emit(bad.map(x => `${name(x)}: ${x.text}`).join('. ')); else this.also.set(new Set())
    } catch (e) { this.failed.emit(say(e)) } finally { await this.load(); this.busy.set(false) }
  }
  private async load() { try { this.facts.set(await get<Abuse>(`/api/servers/${this.server()}/abuse`)) } catch (e) { this.failed.emit(say(e)) } }
  protected async save(body: unknown, text: string) { this.busy.set(true); this.failed.emit(''); this.done.emit(''); try { await send(`/api/servers/${this.server()}/abuse`, body); this.done.emit(text) } catch (e) { this.failed.emit(say(e)) } finally { await this.load(); this.busy.set(false) } }
}
