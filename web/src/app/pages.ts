import { DatePipe } from '@angular/common'
import { Component, computed, DestroyRef, effect, ElementRef, inject, input, signal, viewChild } from '@angular/core'
import { Router, RouterLink } from '@angular/router'
import { HlmBadge } from '@spartan-ng/helm/badge'
import { HlmButton } from '@spartan-ng/helm/button'
import { HlmCard } from '@spartan-ng/helm/card'
import { HlmInput } from '@spartan-ng/helm/input'
import { HlmLabel } from '@spartan-ng/helm/label'
import { get, send, type AddonInfo, type Allowed, type AllowedName, type Change, type Decision, type Exception, type Limit, type ModuleInfo, type Rule, type State } from './api.ts'
import { Block } from './block.ts'
import { AbuseTab, PreviewList } from './more.ts'
import { FOREVER, Sort, sorted, type Columns, type Order } from './parts.ts'
import { PortsTab } from './ports.ts'
import { Websites } from './websites.ts'
import { Blocks, Events, Meanings, Ranges, say, Servers } from './stores.ts'

const LEVEL: Record<string, string> = { read: 'Read', block: 'Block', write: 'Full' }
const value = (e: globalThis.Event) => (e.target as HTMLInputElement).value

@Component({
  imports: [DatePipe, HlmButton, HlmBadge, HlmInput, RouterLink, Block, Sort],
  template: `
    <header class="mb-4 flex flex-wrap items-center gap-2">
      <h1 class="mr-auto text-lg font-semibold">Blocked</h1>
      <div class="flex gap-1" role="group" aria-label="What to show">
        <button hlmBtn [variant]="!nets() && blocks.what() === 'blocks' ? 'secondary' : 'ghost'" [attr.aria-pressed]="!nets() && blocks.what() === 'blocks'" (click)="nets.set(false); blocks.load('blocks')">Now</button>
        <button hlmBtn [variant]="!nets() && blocks.what() === 'decisions' ? 'secondary' : 'ghost'" [attr.aria-pressed]="!nets() && blocks.what() === 'decisions'" (click)="nets.set(false); blocks.load('decisions')">All decisions</button>
        <button hlmBtn [variant]="nets() ? 'secondary' : 'ghost'" [attr.aria-pressed]="nets()" (click)="nets.set(true); ranges.load()">Networks</button>
      </div>
      <button hlmBtn variant="outline" [disabled]="blocks.loading() || ranges.loading()" (click)="nets() ? ranges.load() : blocks.load()">Refresh</button>
    </header>
    @for (t of problems(); track t) { <p role="alert" class="mb-3 text-sm text-destructive">{{ t }}</p> }
    @if (nets()) {
      <p class="mb-3 text-sm text-muted-foreground">Several addresses of these networks attacked together. For a day, each address there that attacks again is blocked at once. The others stay free.</p>
      @if (!watched().length) { <p class="rounded-xl border border-dashed p-8 text-center text-muted-foreground">{{ ranges.loading() ? 'Loading…' : 'No network is watched now.' }}</p> }
      <ol class="divide-y rounded-xl border bg-card empty:hidden">@for (r of watched(); track r.server + r.id) { <li class="flex items-center gap-3 px-3 py-2.5 text-sm"><div class="min-w-0 flex-1"><p class="font-mono break-all">{{ r.net }}</p><p class="mt-0.5 break-words">{{ r.reason }}</p><p class="mt-0.5 text-xs text-muted-foreground">{{ servers.names().get(r.server) }} · until {{ r.until | date: 'MMM d, HH:mm' }}</p></div>
        @if (servers.can(r.server, 'endRange')) { <button hlmBtn variant="outline" size="sm" (click)="ranges.end(r.server, r.id)">Stop watching</button> }</li> }</ol>
    } @else {
    @if (all().length) { <div class="mb-3 grid grid-cols-2 gap-2 sm:flex">
      <select aria-label="Group" (change)="group.set($any(val($event)))">@for (g of GROUPS; track g[0]) { <option [value]="g[0]" [selected]="g[0] === group()">{{ g[1] }}</option> }</select>
      <input hlmInput class="sm:!w-56" type="search" placeholder="Find an IP or words" aria-label="Find" [value]="find()" (input)="find.set(val($event))"></div> }
    @if (!list().length) { <p class="rounded-xl border border-dashed p-8 text-center text-muted-foreground">{{ blocks.loading() ? 'Loading…' : all().length ? 'Nothing matches.' : blocks.what() === 'blocks' ? 'Nobody is blocked now. Servers that only watch show what they would do under “All decisions”.' : 'Nothing was decided yet.' }}</p> }
    @if (group() && list().length) { <app-sort [columns]="GROUPED" [(order)]="counted" />
      <ol class="divide-y rounded-xl border bg-card">@for (g of groups(); track g.key) { <li class="flex items-center gap-3 px-3 py-2.5 text-sm"><span class="w-12 shrink-0 text-right font-medium">{{ g.count }}×</span><div class="min-w-0 flex-1"><p class="break-words" [class.font-mono]="group() === 'ip'">{{ g.key }}</p><p class="mt-0.5 text-xs text-muted-foreground">last {{ g.at | date: 'MMM d, HH:mm' }}</p></div><button hlmBtn variant="outline" size="sm" (click)="find.set(g.find); group.set('')">Show</button></li> }</ol> }
    @else if (list().length) { <app-sort [columns]="COLUMNS" [(order)]="order" />
    <ol class="divide-y rounded-xl border bg-card empty:hidden">
      @for (d of list(); track d.server + d.id) {
        <li class="flex items-center gap-3 px-3 py-2.5 text-sm">
          <div class="min-w-0 flex-1">
            <p class="flex flex-wrap items-center gap-2"><a class="font-mono break-all hover:underline" [routerLink]="['/address', d.ip]">{{ d.ip }}</a><span hlmBadge [variant]="d.state === 'blocked' ? 'destructive' : 'secondary'">{{ STATE[d.state] ?? d.state }}</span></p>
            <p class="mt-0.5 break-words">{{ d.reason }}@if (d.why) { <span class="text-muted-foreground"> ({{ d.why }})</span> }</p>
            <p class="mt-0.5 text-xs text-muted-foreground">{{ servers.names().get(d.server) }} · {{ d.at | date: 'MMM d, HH:mm' }}@if (active(d)) { · {{ d.until >= FOREVER ? 'forever' : 'until ' + (d.until | date: 'MMM d, HH:mm') }} }</p>
          </div>
          <span class="flex flex-col-reverse items-end gap-1 sm:flex-row sm:items-center">@if (active(d) && servers.can(d.server, 'block')) { <button hlmBtn variant="ghost" size="sm" title="Block it for another time, or forever" (click)="block().ask(d.ip)">Change</button> }
          @if (active(d) && servers.can(d.server, 'unblock')) { <button hlmBtn variant="outline" size="sm" [disabled]="busy() === d.server + d.id" (click)="undo(d)">Unblock</button> }</span>
        </li>
      }
    </ol> } }
    <app-block (done)="blocks.load()" />`,
})
export class Blocked {
  protected nets = signal(false); protected ranges = inject(Ranges)
  protected watched = computed(() => this.ranges.lists().flatMap(l => l.list.map(r => ({ ...r, server: l.server }))).sort((a, b) => b.at - a.at))
  protected blocks = inject(Blocks); protected servers = inject(Servers); protected busy = signal(''); private failed = signal('')
  protected STATE: Record<string, string> = { blocked: 'blocked', 'would-block': 'would be blocked', spared: 'never blocked', noticed: 'only noticed', undone: 'unblocked' }
  protected FOREVER = FOREVER; protected val = value; protected block = viewChild.required(Block); protected find = signal(''); protected group = signal<'' | 'ip' | 'rule' | 'server' | 'state'>('')
  protected order = signal<Order>({ by: 'at', down: true }); protected counted = signal<Order>({ by: 'count', down: true })
  protected GROUPS = [['', 'One by one'], ['ip', 'By address'], ['rule', 'By rule'], ['server', 'By server'], ['state', 'By decision']] as const
  protected COLUMNS: Columns = [[['ip', 'Address'], ['reason', 'Reason'], ['state', 'Decision'], ['server', 'Server'], ['at', 'Since'], ['until', 'Until']]]; protected GROUPED: Columns = [[['count', 'How many'], ['key', 'Name'], ['at', 'Last']]]
  private meanings = inject(Meanings)
  private name(d: Decision & { server: string }, by: string) { return by === 'server' ? this.servers.names().get(d.server) ?? '' : by === 'state' ? this.STATE[d.state] ?? d.state : by === 'rule' ? d.rule === 'by-hand' ? 'Blocked by hand' : this.meanings.rules()[d.server]?.[d.rule]?.explain ?? d.rule : d[by as 'ip'] }
  protected list = computed(() => {
    const words = this.find().trim().toLowerCase().split(/\s+/)
    return sorted(this.all().filter(d => { const all = `${d.ip} ${d.rule} ${d.reason} ${d.why} ${['server', 'state', 'rule'].map(b => this.name(d, b)).join(' ')}`.toLowerCase(); return words.every(w => all.includes(w)) }), (d, by) => by === 'server' || by === 'state' ? this.name(d, by) : d[by as 'at'], this.order())
  })
  protected groups = computed(() => {
    const by = this.group(), all = new Map<string, { key: string; count: number; at: number; find: string }>()
    if (by) for (const d of this.list()) { const key = this.name(d, by), g = all.get(key) ?? { key, count: 0, at: 0, find: by === 'rule' ? d.rule : key }; g.count++; g.at = Math.max(g.at, d.at); all.set(key, g) }
    return sorted([...all.values()], (g, b) => g[b as 'count'], this.counted())
  })
  protected all = computed(() => this.blocks.lists().flatMap(l => l.list.map(d => ({ ...d, server: l.server }))).sort((a, b) => b.at - a.at))
  protected problems = computed(() => [this.failed(), this.blocks.text(), this.ranges.text(), ...(this.nets() ? this.ranges : this.blocks).lists().filter(l => l.text).map(l => `${this.servers.names().get(l.server)}: ${l.text}`)].filter(Boolean))
  constructor() { void this.blocks.load() }
  protected active(d: Decision) { return d.state === 'blocked' && d.until > Date.now() }
  protected async undo(d: Decision & { server: string }) {
    this.busy.set(d.server + d.id); this.failed.set('')
    try { const [a] = await this.blocks.unblock(d.ip, [d.server]); if (!a!.ok) this.failed.set(a!.text); await this.blocks.load() } catch (e) { this.failed.set(say(e)) } finally { this.busy.set('') }
  }
}

@Component({
  imports: [HlmButton, HlmBadge, HlmCard, HlmInput, HlmLabel, RouterLink],
  template: `
    <header class="mb-4 flex items-center gap-2"><h1 class="mr-auto text-lg font-semibold">Servers</h1>@if (servers.list().length) { <button hlmBtn [variant]="adding() ? 'ghost' : 'default'" (click)="adding.set(!adding())">{{ adding() ? 'Cancel' : 'Add a server' }}</button> }</header>
    @if (adding() || !servers.list().length) {
      <form hlmCard class="mb-6 gap-4 px-4" (submit)="$event.preventDefault(); add(text.value, name.value, address.value, port.value, key.value)">
        <div class="grid gap-2"><label hlmLabel for="text">Connection text</label>
          <input hlmInput #text id="text" autocomplete="off" spellcheck="false" placeholder="lzc_…">
          <p class="text-muted-foreground">Make one on the server: <code class="font-mono text-foreground">sudo lazysec-worker key add {{ 'NAME' }} --block</code>. Use <code class="font-mono">--read</code> to only look, or <code class="font-mono">--write</code> for full access.</p></div>
        <details [open]="byHand()"><summary class="cursor-pointer">Or enter it by hand (workers before 0.4)</summary>
          <div class="mt-3 grid gap-3 sm:grid-cols-2">
            <div class="grid gap-1.5"><label hlmLabel for="name">Name</label><input hlmInput #name id="name" placeholder="web-1" autocomplete="off"></div>
            <div class="grid gap-1.5"><label hlmLabel for="address">Tailscale address</label><input hlmInput #address id="address" placeholder="100.64.0.1" autocomplete="off"></div>
            <div class="grid gap-1.5"><label hlmLabel for="port">Port</label><input hlmInput #port id="port" value="9119" inputmode="numeric"></div>
            <div class="grid gap-1.5"><label hlmLabel for="key">Key</label><input hlmInput #key id="key" type="password" placeholder="lzs_…" autocomplete="off"></div>
          </div></details>
        @if (problem()) { <p role="alert" class="text-destructive">{{ problem() }}</p> }
        <div><button hlmBtn type="submit" [disabled]="busy()">{{ busy() ? 'Connecting…' : 'Add' }}</button></div>
      </form>
    }
    <ul class="grid gap-3 md:grid-cols-2">
      @for (s of servers.sorted(); track s.id) {
        <li><a hlmCard size="sm" class="h-full gap-2 px-4 hover:ring-foreground/25" [routerLink]="['/servers', s.id]">
          <span class="flex items-center gap-2"><span class="size-2 shrink-0 rounded-full" [class]="DOT[s.state]"></span><b class="truncate font-medium">{{ s.name }}</b><span class="ml-auto text-muted-foreground">{{ WORD[s.state] }}</span></span>
          @if (s.state === 'online') {
            <span class="flex flex-wrap gap-1.5"><span hlmBadge variant="secondary">{{ s.mode === 'block' ? 'Blocks attackers' : 'Only watches' }}</span><span hlmBadge variant="outline">{{ LEVEL[s.right] }} access</span></span>
            <span class="text-muted-foreground">{{ s.blocked }} blocked · {{ count(s.id) }} recent attacks · worker {{ s.worker }}</span>
          } @else { <span class="text-muted-foreground">{{ s.text || 'Connecting…' }}</span> }
        </a></li>
      }
    </ul>`,
})
export class ServerList {
  protected servers = inject(Servers); private events = inject(Events)
  protected adding = signal(false); protected busy = signal(false); protected problem = signal(''); protected byHand = signal(false); protected LEVEL = LEVEL
  protected DOT: Record<State['state'], string> = { online: 'bg-good', connecting: 'bg-muted-foreground', offline: 'bg-accent', refused: 'bg-destructive' }
  protected WORD: Record<State['state'], string> = { online: 'online', connecting: 'connecting', offline: 'offline', refused: 'key refused' }
  protected count(id: string) { return this.events.list().filter(e => e.server === id).length }
  protected async add(text: string, name: string, address: string, port: string, key: string) {
    this.busy.set(true); this.problem.set(''); const hand = !text.trim(); this.byHand.set(hand)
    try { await send('/api/servers', hand ? { name: name.trim(), address: address.trim(), port: Number(port), key: key.trim() } : { text: text.trim() }); this.adding.set(false); this.byHand.set(false) } catch (e) { this.problem.set(say(e)) } finally { this.busy.set(false) }
  }
}

@Component({
  imports: [DatePipe, HlmButton, HlmBadge, HlmInput, RouterLink, AbuseTab, PortsTab, PreviewList, Sort, Websites],
  template: `
    @if (server(); as s) {
      <header class="mb-4 flex flex-wrap items-center gap-2">
        <a routerLink="/servers" class="text-muted-foreground hover:underline">Servers</a><span class="text-muted-foreground">/</span><h1 class="text-lg font-semibold">{{ s.name }}</h1><span hlmBadge variant="outline">{{ LEVEL[s.right] ?? '…' }} access</span><span class="basis-full sm:flex-1 sm:basis-0"></span>
        @if (can('update')) { <button hlmBtn variant="outline" (click)="change('update', {}, 'The worker looks for a newer version now.')">Update</button> }
        <button hlmBtn variant="destructive" (click)="gone.showModal()">Remove</button>
      </header>
      <p class="mb-4 text-sm text-muted-foreground">{{ s.address }}:{{ s.port }} · {{ s.state === 'online' ? 'worker ' + s.worker + ' · updates: ' + s.updates : s.text || s.state }}</p>
      <nav class="mb-4 flex gap-1 overflow-x-auto" aria-label="Parts">@for (t of tabs(); track t[0]) { <button hlmBtn [variant]="tab() === t[0] ? 'secondary' : 'ghost'" [attr.aria-pressed]="tab() === t[0]" #part (click)="tab.set(t[0]); part.scrollIntoView({ block: 'nearest', inline: 'nearest' })">{{ t[1] }}</button> }</nav>
      @if (note()) { <p role="status" class="mb-3 text-sm text-good">{{ note() }}</p> }
      @if (problem()) { <p role="alert" class="mb-3 text-sm text-destructive">{{ problem() }}</p> }
      @if (tab() === 'allowed' && can('allow')) {
        <form class="mb-4 flex flex-wrap gap-2" (submit)="$event.preventDefault(); change('allow', { ip: ip.value.trim(), name: who.value.trim() }, ip.value + ' is never blocked from now on.')">
          <input hlmInput #ip class="!w-52" aria-label="Address or network" placeholder="203.0.113.5 or 203.0.113.0/24" required><input hlmInput #who class="!w-40" aria-label="Name" placeholder="Name, such as office" required><button hlmBtn type="submit">Never block</button></form>
      }
      @if (tab() === 'allowed' && can('allowName')) {
        <form class="mb-4 flex flex-wrap gap-2" (submit)="$event.preventDefault(); change('allowname', { host: host.value.trim(), name: whose.value.trim() }, 'The address of ' + host.value + ' is never blocked, also after it changes.')">
          <input hlmInput #host class="!w-52" aria-label="Host name" placeholder="home.example.com" autocapitalize="off" spellcheck="false" required><input hlmInput #whose class="!w-40" aria-label="Name of this host" placeholder="Name, such as home" required><button hlmBtn type="submit" variant="outline">Follow this name</button></form>
      }
      @if (tab() === 'limits' && can('preview')) { <p class="mb-3 flex flex-wrap items-center gap-3 text-sm text-muted-foreground"><button hlmBtn variant="outline" (click)="trial().run('With the limits of now', [])">Show the last 7 days</button><span class="flex-1 basis-56">Who these limits would block. “Try” shows it for a changed limit, without saving it.</span></p> }
      @if (tab() === 'limits') { <app-preview class="mb-4 block empty:hidden" [server]="s.id" /> }
      @if (tab() === 'abuse' && !can('abuse')) { <div class="rounded-xl border bg-card px-4 py-3 text-sm"><p>{{ s.worker ? 'AbuseIPDB needs worker 0.7 or newer. This server runs ' + s.worker + '.' : 'This server is not connected now.' }}</p>@if (s.worker) { <p class="mt-1 text-muted-foreground">{{ can('update') ? 'Press “Update” above. If nothing newer is found, it is not released yet.' : 'On the server: sudo lazysec-worker update' }}</p> }</div> }
      @if (tab() === 'abuse' && can('abuse')) { <app-abuse [server]="s.id" [may]="can('setAbuse')" [blocks]="s.mode === 'block'" (done)="note.set($event)" (failed)="problem.set($event)" /> }
      @if (tab() === 'websites') { <app-websites [server]="s.id" [may]="can('site')" (done)="note.set($event)" (failed)="problem.set($event)" /> }
      @if (tab() === 'ports') { <app-ports [server]="s.id" [may]="can('setPort')" (done)="note.set($event)" (failed)="problem.set($event)" /> }
      @if (tab() === 'rules' && rules().length) { <app-sort [columns]="RULES" [(order)]="order" /> }
      <ul class="divide-y rounded-xl border bg-card text-sm empty:hidden">
        @switch (tab()) {
          @case ('modules') { @for (m of modules(); track m.name) {
            <li class="flex items-center gap-3 px-3 py-3"><div class="min-w-0 flex-1">
              <p class="flex flex-wrap items-center gap-2"><b class="font-medium">{{ m.name }}</b>@if (m.state !== 'on' && m.state !== 'off') { <span hlmBadge [variant]="m.state === 'broken' ? 'destructive' : 'secondary'">{{ MODULE[m.state] }}</span> }@if (m.own) { <span hlmBadge variant="outline">your own</span> }</p>
              <p class="mt-0.5 break-words">{{ m.text || m.description }}</p>
              <p class="mt-0.5 text-xs break-all text-muted-foreground">{{ m.found || (m.state === 'broken' ? '' : 'Nothing found for it on this server') }}@if (m.state === 'on') { · {{ m.rules }} rules · {{ m.today }} in 24 hours }</p></div>
              @if (m.state !== 'broken') { @if (can('module') && !m.fixed) { <button hlmBtn [variant]="m.state === 'on' ? 'outline' : m.state === 'suggested' ? 'default' : 'outline'" size="sm" (click)="m.state === 'on' ? ask(m) : change('module', { id: m.name, on: true }, m.name + ' is on. It reads what happens from now on.')">{{ m.state === 'on' ? 'Turn off' : 'Turn on' }}</button> } @else { <span hlmBadge variant="secondary">{{ m.state === 'on' ? 'on' : 'off' }}</span> } }</li> } }
          @case ('rules') { @for (r of ordered(); track r.id) {
            <li class="flex items-center gap-3 px-3 py-2.5"><div class="min-w-0 flex-1"><p class="break-words">{{ r.explain }}</p><p class="text-xs text-muted-foreground">{{ r.id }} · {{ r.today }} in 24 hours · {{ does(r, s.mode === 'block') }}</p></div>
              @if (can('rule')) { <select [attr.aria-label]="'What ' + r.id + ' does'" (change)="change('rule', { id: r.id, action: val($event) }, r.id + ' is changed.')">@for (a of ACTIONS; track a[0]) { <option [value]="a[0]" [selected]="a[0] === r.action">{{ a[1] }}{{ a[0] === r.original ? ' (original)' : '' }}</option> }</select> } @else { <span hlmBadge variant="secondary">{{ r.action }}</span> }</li> } }
          @case ('limits') { @for (l of limits(); track l.id) {
            <li class="flex flex-wrap items-center gap-3 px-3 py-2.5"><div class="min-w-48 flex-1"><p class="break-words">{{ l.explain }}</p><p class="text-xs text-muted-foreground">{{ l.id }}</p></div>
              <form class="flex flex-wrap items-center gap-2" (submit)="$event.preventDefault(); change('limit', amount(l, count, within, hours, suspect), l.id + ' is changed.')">
                <input hlmInput #count class="!w-20" type="number" min="1" max="10000" aria-label="How many" [value]="l.count" [disabled]="!can('limit')">in<input hlmInput #within class="!w-24" type="number" min="10" max="86400" aria-label="Seconds" [value]="l.within" [disabled]="!can('limit')">seconds
                <span class="flex items-center gap-2" [class.hidden]="!l.hours">blocks for<input hlmInput #hours class="!w-20" type="number" min="1" max="720" aria-label="Hours" [value]="l.hours" [disabled]="!can('limit')">hours</span>
                <span class="flex items-center gap-2" [class.hidden]="!l.suspect">suspects after<input hlmInput #suspect class="!w-20" type="number" min="1" max="10000" aria-label="How many for suspects" [value]="l.suspect" [disabled]="!can('limit')"></span>
                @if (can('preview')) { <button hlmBtn variant="ghost" size="sm" type="button" (click)="trial().run('If ' + l.id + ' were ' + count.value, [amount(l, count, within, hours, suspect)])">Try</button> }
                @if (can('limit')) { <button hlmBtn variant="outline" size="sm" type="submit">Save</button> }</form></li> } }
          @case ('allowed') {
            @for (n of hosts(); track n.id) { <li class="flex flex-wrap items-center gap-x-3 gap-y-1 px-3 py-2.5"><div class="min-w-40 flex-1"><p><span class="font-mono break-all">{{ n.host }}</span> {{ n.name }}</p><p class="break-words">{{ n.ips.length ? 'now ' + n.ips.join(', ') : 'no address yet' }}@if (n.problem) { <span class="text-destructive"> {{ n.problem }}</span> }</p><p class="text-xs text-muted-foreground">looked up {{ n.looked | date: 'MMM d, HH:mm' }} · by {{ n.by }}, {{ n.at | date: 'MMM d, HH:mm' }}</p></div>
              @if (can('nameMayOpen')) { <button hlmBtn [variant]="n.private ? 'secondary' : 'ghost'" size="sm" [attr.aria-pressed]="!!n.private" (click)="open(n.id, n.host, !n.private, true)">{{ n.private ? 'Opens what is private' : 'Allow what is private' }}</button> }
              @if (can('disallowName')) { <button hlmBtn variant="outline" size="sm" (click)="change('disallowname', { id: n.id }, n.host + ' is no longer followed.')">Remove</button> }</li> } @for (a of allowed(); track a.id) {
            <li class="flex flex-wrap items-center gap-x-3 gap-y-1 px-3 py-2.5"><div class="min-w-40 flex-1"><p><span class="font-mono break-all">{{ a.ip }}</span> {{ a.name }}</p><p class="text-xs text-muted-foreground">by {{ a.by }}, {{ a.at | date: 'MMM d, HH:mm' }}</p></div>
              @if (can('mayOpen')) { <button hlmBtn [variant]="a.private ? 'secondary' : 'ghost'" size="sm" [attr.aria-pressed]="!!a.private" (click)="open(a.id, a.ip, !a.private, false)">{{ a.private ? 'Opens what is private' : 'Allow what is private' }}</button> }
              @if (can('disallow')) { <button hlmBtn variant="outline" size="sm" (click)="change('disallow', { id: a.id }, a.ip + ' is no longer on the list.')">Remove</button> }</li> } }
          @case ('changes') { @for (c of changes(); track c.id) { <li class="px-3 py-2.5"><p class="break-words">{{ c.what }}</p><p class="text-xs text-muted-foreground">{{ c.by }}, {{ c.at | date: 'MMM d, HH:mm' }}</p></li> } }
        }
      </ul>
      @if (tab() === 'rules' && exceptions().length) { <section class="mt-5 text-sm"><h2 class="mb-2 font-medium">Turned off for one website</h2><ul class="divide-y rounded-xl border bg-card">@for (x of exceptions(); track x.id) {
        <li class="flex items-center gap-3 px-3 py-2.5"><div class="min-w-0 flex-1"><p class="break-all">{{ x.site }}</p><p class="mt-0.5 break-words">{{ explain(x.rule) }}</p><p class="mt-0.5 text-xs text-muted-foreground">by {{ x.by }}, {{ x.at | date: 'MMM d, HH:mm' }}</p></div>
          @if (can('endException')) { <button hlmBtn variant="outline" size="sm" (click)="change('endexception', { id: x.id }, 'The rule counts for ' + x.site + ' again.')">Turn on again</button> }</li> }</ul></section> }
      @if (tab() === 'modules' && loaded()) { <p class="mt-3 text-sm text-muted-foreground">{{ modules()[0]?.fixed ? 'This server chooses its modules in config.toml.' : 'A module knows one kind of log and its attacks. If a server gets something new, its module is suggested here, never turned on by itself.' }}</p>
        @if (addons().length) { <section class="mt-5 text-sm"><h2 class="mb-1 font-medium">Add-ons</h2><p class="mb-2 text-muted-foreground">Separate programs that may change one part of this server. You can only add and remove them on the server itself.</p>
          <ul class="divide-y rounded-xl border bg-card">@for (a of addons(); track a.name) { <li class="px-3 py-3"><p class="flex flex-wrap items-center gap-2"><b class="font-medium">{{ a.title }}</b><span hlmBadge [variant]="a.state === 'on' ? 'secondary' : 'outline'">{{ a.state === 'on' ? 'added' : a.state === 'off' ? 'not added' : 'not available here' }}</span></p>
            <p class="mt-0.5">{{ a.description }}</p>@if (a.state === 'missing') { <p class="mt-0.5 text-muted-foreground">{{ a.text }}</p> } @else { <code class="mt-1 block text-xs break-all">sudo lazysec-worker addon {{ a.state === 'on' ? 'remove' : 'add' }} {{ a.name }}</code> }</li> }</ul></section> }
        @if (s.nginxLog === 'off') { <div class="mt-3 rounded-lg border px-3 py-2.5 text-sm"><p>The Nginx log does not say which website was asked for. With it, scanners that only know the server’s IP are found sooner.</p><p class="mt-1 text-muted-foreground">You can only turn this on there, because it changes the settings of Nginx. It shows what changes and asks first:</p><code class="mt-1 block text-xs break-all">sudo lazysec-worker nginx-log on</code></div> }
        @if (s.docker === 'off') { <div class="mt-3 rounded-lg border px-3 py-2.5 text-sm"><p>This server has Docker, but the logs of its containers are not read.</p><p class="mt-1 text-muted-foreground">You can only turn this on there, because it needs more rights:</p><code class="mt-1 block text-xs break-all">sudo lazysec-worker docker on</code></div> }
        @if (s.docker === 'on') { <div class="mt-3 rounded-lg border px-3 py-2.5 text-sm"><p class="flex items-center gap-2"><b class="font-medium">Docker</b><span hlmBadge variant="secondary">on</span></p>
          <p class="mt-0.5 break-words">{{ s.read.length ? 'Reads the logs of ' + s.read.join(', ') : 'Reads no container now' }}</p>
          <p class="mt-0.5 text-xs text-muted-foreground">{{ s.containers }} running. The others have no module for their logs yet, or it is turned off.</p></div> }
        @if (s.docker === 'problem') { <p class="mt-3 text-sm text-destructive">The logs of its containers cannot be read now. On the server: journalctl -u lazysec-docker</p> } }
      <dialog #off aria-labelledby="off-title">@if (leaving(); as m) { <h2 id="off-title" class="text-base font-medium">Turn off {{ m.name }}?</h2><p class="mt-2 text-sm text-muted-foreground">Its attacks are no longer seen or blocked on {{ s.name }}. Blocks that run now stay.</p>
        @if (m.protects) { <p class="mt-2 text-sm text-destructive">This module also remembers who logged in, so that you are never blocked by mistake. Without it, add your own address under “Never blocked”.</p> }
        <div class="mt-5 flex justify-end gap-2"><button hlmBtn variant="ghost" (click)="off.close()">Cancel</button><button hlmBtn variant="destructive" (click)="off.close(); change('module', { id: m.name, on: false }, m.name + ' is off.')">Turn off</button></div> }</dialog>
      @if (loaded() && empty()) { <p class="rounded-xl border border-dashed p-8 text-center text-muted-foreground">Nothing here yet.</p> }
      <dialog #gone aria-labelledby="gone-title"><h2 id="gone-title" class="text-base font-medium">Remove {{ s.name }}?</h2><p class="mt-2 text-sm text-muted-foreground">Only from this list. The server stays protected, and its key still works until you remove it there.</p>
        <div class="mt-5 flex justify-end gap-2"><button hlmBtn variant="ghost" (click)="gone.close()">Cancel</button><button hlmBtn variant="destructive" (click)="gone.close(); drop()">Remove</button></div></dialog>
    } @else { <p class="text-muted-foreground">This server is not on the list. <a routerLink="/servers" class="underline">All servers</a></p> }`,
})
export class OneServer {
  readonly id = input.required<string>()
  private servers = inject(Servers); private router = inject(Router)
  protected server = computed(() => this.servers.list().find(s => s.id === this.id()))
  private online = computed(() => this.server()?.state === 'online')
  protected exceptions = signal<Exception[]>([]); protected order = signal<Order>({ by: 'module', down: false }); protected RULES: Columns = [[['module', 'Module'], ['explain', 'Name'], ['today', 'In 24 hours'], ['action', 'What it does']]]
  protected ordered = computed(() => sorted(this.rules(), (r, by) => r[by as 'today'], this.order())); protected explain(id: string) { return this.rules().find(r => r.id === id)?.explain ?? id }
  protected trial = viewChild.required(PreviewList); protected hosts = signal<AllowedName[]>([])
  protected tab = signal<'modules' | 'websites' | 'ports' | 'rules' | 'limits' | 'allowed' | 'abuse' | 'changes'>('rules'); protected problem = signal(''); protected note = signal(''); protected loaded = signal(false)
  protected modules = signal<ModuleInfo[]>([]); protected leaving = signal<ModuleInfo | undefined>(undefined); private off = viewChild<ElementRef<HTMLDialogElement>>('off'); private meanings = inject(Meanings)
  protected MODULE: Record<string, string> = { suggested: 'suggested', missing: 'not found here', broken: 'has a mistake' }
  protected rules = signal<Rule[]>([]); protected limits = signal<Limit[]>([]); protected allowed = signal<Allowed[]>([]); protected changes = signal<Change[]>([])
  private ALL = [['modules', 'Modules'], ['websites', 'Websites'], ['ports', 'Ports'], ['rules', 'Rules'], ['limits', 'Limits'], ['allowed', 'Never blocked'], ['abuse', 'AbuseIPDB'], ['changes', 'Changes']] as const
  /** Workers before 0.5 have no list of modules. AbuseIPDB is always shown, with what is missing for it. */
  protected tabs = computed(() => this.ALL.filter(t => (t[0] !== 'modules' || this.can('modules')) && (t[0] !== 'websites' || this.can('nginx')) && (t[0] !== 'ports' || this.can('ports'))))
  protected ACTIONS = [['block', 'Block'], ['watch', 'Only watch'], ['off', 'Off']] as const
  protected LEVEL = LEVEL; protected val = value
  protected empty = computed(() => { const t = this.tab(); return t !== 'abuse' && t !== 'websites' && t !== 'ports' && !this[t]().length && !(t === 'allowed' && this.hosts().length) })
  /** Older workers do not know hours and suspects, and refuse nothing they do not know. */
  protected amount(l: Limit, count: HTMLInputElement, within: HTMLInputElement, hours: HTMLInputElement, suspect: HTMLInputElement) { return { id: l.id, count: +count.value, within: +within.value, ...(l.hours ? { hours: +hours.value } : {}), ...(l.suspect ? { suspect: +suspect.value } : {}) } }
  constructor() { effect(() => { this.tab(); if (this.online()) { this.note.set(''); void this.load() } }) }
  protected can(what: string) { return this.online() && this.servers.can(this.id(), what) }
  private async load() {
    const tab = this.tab(); this.loaded.set(false)
    if (tab === 'abuse' || tab === 'websites' || tab === 'ports') return void this.problem.set('')
    try { if (tab === 'modules') this.addons.set(this.can('addons') ? await get<AddonInfo[]>(`/api/servers/${this.id()}/addons`) : []); if (tab === 'rules') this.limits.set(await get<Limit[]>(`/api/servers/${this.id()}/limits`)); if (tab === 'rules') this.exceptions.set(this.can('exceptions') ? await get<Exception[]>(`/api/servers/${this.id()}/exceptions`) : []); if (tab === 'allowed') this.hosts.set(this.can('names') ? await get<AllowedName[]>(`/api/servers/${this.id()}/names`) : []); const list = await get<never[]>(`/api/servers/${this.id()}/${tab}`); this[tab].set(list); this.problem.set(''); if (tab === this.tab()) this.loaded.set(true) } catch (e) { this.problem.set(say(e)) }
  }
  protected async change(what: string, body: unknown, done: string) {
    this.problem.set(''); this.note.set('')
    try { await send(`/api/servers/${this.id()}/${what}`, body); if (what === 'module') void this.meanings.load(this.id()); await this.load(); this.note.set(done) } catch (e) { await this.load(); this.problem.set(say(e)) }
  }
  protected addons = signal<AddonInfo[]>([])
  /** What really happens with a rule on this server. */
  protected does(r: Rule, blocks: boolean) {
    if (r.action !== 'block') return r.action === 'off' ? 'off' : 'only watches'
    const l = this.limits().find(l => l.id === r.limit), m = l ? l.within / 60 : 0, after = l ? ` after ${l.count} in ${m >= 120 ? `${Math.round(m / 60)} hours` : m >= 2 ? `${Math.round(m)} minutes` : `${l.within} seconds`}` : ''
    return `${r.refused ? 'refused at once, ' : ''}${blocks ? 'blocked' : 'would be blocked'}${after}`
  }
  protected open(id: number, who: string, yes: boolean, host: boolean) { return this.change('mayopen', { id, private: yes, host }, `${who} ${yes ? 'may open' : 'can no longer open'} private websites and ports.`) }
  protected ask(m: ModuleInfo) { this.leaving.set(m); this.off()?.nativeElement.showModal() }
  protected async drop() { try { await send(`/api/servers/${this.id()}`, undefined, 'DELETE'); void this.router.navigateByUrl('/servers') } catch (e) { this.problem.set(say(e)) } }
}
