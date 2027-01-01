import { DatePipe } from '@angular/common'
import { Component, computed, effect, ElementRef, inject, input, signal, viewChild } from '@angular/core'
import { Router, RouterLink } from '@angular/router'
import { HlmBadge } from '@spartan-ng/helm/badge'
import { HlmButton } from '@spartan-ng/helm/button'
import { HlmCard } from '@spartan-ng/helm/card'
import { HlmInput } from '@spartan-ng/helm/input'
import { HlmLabel } from '@spartan-ng/helm/label'
import { get, send, type Allowed, type Change, type Decision, type Limit, type ModuleInfo, type Rule, type State } from './api.ts'
import { Block } from './block.ts'
import { Blocks, Events, Meanings, say, Servers } from './stores.ts'

const LEVEL: Record<string, string> = { read: 'Read', block: 'Block', write: 'Full' }
const value = (e: globalThis.Event) => (e.target as HTMLInputElement).value

@Component({
  imports: [DatePipe, HlmButton, HlmInput, RouterLink, Block],
  template: `
    <header class="mb-4 flex flex-wrap items-center gap-2">
      <h1 class="mr-auto text-lg font-semibold">Live</h1>
      <input hlmInput class="order-last !w-full sm:order-none sm:!w-44" type="search" placeholder="Find an IP or text" aria-label="Find" [value]="find()" (input)="find.set(val($event))">
      @if (servers.list().length > 1) {
        <select aria-label="Server" (change)="only.set(val($event))"><option value="">All servers</option>@for (s of servers.sorted(); track s.id) { <option [value]="s.id">{{ s.name }}</option> }</select>
      }
      <button hlmBtn variant="outline" (click)="events.hold(!events.held())">{{ events.held() ? 'Continue' : 'Pause' }}@if (events.waiting()) { ({{ events.waiting() }} new) }</button>
    </header>
    @if (!servers.list().length) {
      <div class="rounded-xl border border-dashed p-8 text-center"><p>There are no servers yet.</p><a hlmBtn class="mt-4" routerLink="/servers">Add a server</a></div>
    } @else if (!list().length) {
      <p class="rounded-xl border border-dashed p-8 text-center text-muted-foreground">{{ find() || only() ? 'Nothing matches.' : 'No attacks yet. They appear here the moment they happen.' }}</p>
    }
    <ol class="divide-y rounded-xl border bg-card empty:hidden">
      @for (e of list(); track e.server + e.id) {
        <li class="grid grid-cols-[1fr_auto] items-center gap-x-3 gap-y-1 px-3 py-2.5 text-sm sm:grid-cols-[9.5rem_11rem_1fr_auto]">
          <span class="text-xs text-muted-foreground sm:text-sm"><time>{{ e.at | date: 'MMM d, HH:mm:ss' }}</time><span class="sm:block"><span class="sm:hidden"> · </span>{{ servers.names().get(e.server) }}</span></span>
          <button class="row-start-2 truncate text-left font-mono hover:underline sm:row-start-auto" title="Only this address" (click)="find.set(e.ip)">{{ e.ip }}</button>
          <div class="col-span-2 row-start-3 min-w-0 sm:col-span-1 sm:row-start-auto">
            <p class="break-words font-medium" [title]="e.rules.join(', ')">{{ e.means[0] ?? 'Noticed' }}</p>
            <p class="mt-0.5 font-mono text-xs break-all text-muted-foreground">{{ e.text }}</p>
            @if (e.means.length > 1) { <p class="mt-0.5 text-xs text-muted-foreground">Also: {{ e.means.slice(1).join('. ') }}</p> }
          </div>
          @if (e.ip) { <button hlmBtn variant="destructive" size="sm" class="col-start-2 row-span-2 row-start-1 sm:col-start-auto sm:row-span-1 sm:row-start-auto" (click)="block().ask(e.ip)">Block</button> }
        </li>
      }
    </ol>
    <app-block />`,
})
export class Live {
  protected events = inject(Events); protected servers = inject(Servers); private meanings = inject(Meanings); protected block = viewChild.required(Block)
  protected find = signal(''); protected only = signal(''); protected val = value
  protected list = computed(() => { const f = this.find().trim().toLowerCase(), o = this.only(); return this.events.shown().filter(e => !o || e.server === o).map(e => ({ ...e, means: this.meanings.of(e) })).filter(e => !f || `${e.ip} ${e.text} ${e.rules.join(' ')} ${e.means.join(' ')}`.toLowerCase().includes(f)).slice(0, 200) })
}

@Component({
  imports: [DatePipe, HlmButton, HlmBadge],
  template: `
    <header class="mb-4 flex flex-wrap items-center gap-2">
      <h1 class="mr-auto text-lg font-semibold">Blocked</h1>
      <div class="flex gap-1" role="group" aria-label="What to show">
        <button hlmBtn [variant]="blocks.what() === 'blocks' ? 'secondary' : 'ghost'" [attr.aria-pressed]="blocks.what() === 'blocks'" (click)="blocks.load('blocks')">Now</button>
        <button hlmBtn [variant]="blocks.what() === 'decisions' ? 'secondary' : 'ghost'" [attr.aria-pressed]="blocks.what() === 'decisions'" (click)="blocks.load('decisions')">All decisions</button>
      </div>
      <button hlmBtn variant="outline" [disabled]="blocks.loading()" (click)="blocks.load()">Refresh</button>
    </header>
    @for (t of problems(); track t) { <p role="alert" class="mb-3 text-sm text-destructive">{{ t }}</p> }
    @if (!list().length) { <p class="rounded-xl border border-dashed p-8 text-center text-muted-foreground">{{ blocks.loading() ? 'Loading…' : blocks.what() === 'blocks' ? 'Nobody is blocked now. Servers that only watch show what they would do under “All decisions”.' : 'Nothing was decided yet.' }}</p> }
    <ol class="divide-y rounded-xl border bg-card empty:hidden">
      @for (d of list(); track d.server + d.id) {
        <li class="flex items-center gap-3 px-3 py-2.5 text-sm">
          <div class="min-w-0 flex-1">
            <p class="flex flex-wrap items-center gap-2"><span class="font-mono break-all">{{ d.ip }}</span><span hlmBadge [variant]="d.state === 'blocked' ? 'destructive' : 'secondary'">{{ STATE[d.state] ?? d.state }}</span></p>
            <p class="mt-0.5 break-words">{{ d.reason }}@if (d.why) { <span class="text-muted-foreground"> ({{ d.why }})</span> }</p>
            <p class="mt-0.5 text-xs text-muted-foreground">{{ servers.names().get(d.server) }} · {{ d.at | date: 'MMM d, HH:mm' }}@if (active(d)) { · until {{ d.until | date: 'MMM d, HH:mm' }} }</p>
          </div>
          @if (active(d) && servers.can(d.server, 'unblock')) { <button hlmBtn variant="outline" size="sm" [disabled]="busy() === d.server + d.id" (click)="undo(d)">Unblock</button> }
        </li>
      }
    </ol>`,
})
export class Blocked {
  protected blocks = inject(Blocks); protected servers = inject(Servers); protected busy = signal(''); private failed = signal('')
  protected STATE: Record<string, string> = { blocked: 'blocked', 'would-block': 'would be blocked', spared: 'never blocked', noticed: 'only noticed', undone: 'unblocked' }
  protected list = computed(() => this.blocks.lists().flatMap(l => l.list.map(d => ({ ...d, server: l.server }))).sort((a, b) => b.at - a.at))
  protected problems = computed(() => [this.failed(), this.blocks.text(), ...this.blocks.lists().filter(l => l.text).map(l => `${this.servers.names().get(l.server)}: ${l.text}`)].filter(Boolean))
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
  imports: [DatePipe, HlmButton, HlmBadge, HlmInput, RouterLink],
  template: `
    @if (server(); as s) {
      <header class="mb-4 flex flex-wrap items-center gap-2">
        <a routerLink="/servers" class="text-muted-foreground hover:underline">Servers</a><span class="text-muted-foreground">/</span><h1 class="text-lg font-semibold">{{ s.name }}</h1><span hlmBadge variant="outline">{{ LEVEL[s.right] ?? '…' }} access</span><span class="basis-full sm:flex-1 sm:basis-0"></span>
        @if (can('update')) { <button hlmBtn variant="outline" (click)="change('update', {}, 'The worker looks for a newer version now.')">Update</button> }
        <button hlmBtn variant="destructive" (click)="gone.showModal()">Remove</button>
      </header>
      <p class="mb-4 text-sm text-muted-foreground">{{ s.address }}:{{ s.port }} · {{ s.state === 'online' ? 'worker ' + s.worker + ' · updates: ' + s.updates : s.text || s.state }}</p>
      <nav class="mb-4 flex gap-1 overflow-x-auto" aria-label="Parts">@for (t of tabs(); track t[0]) { <button hlmBtn [variant]="tab() === t[0] ? 'secondary' : 'ghost'" [attr.aria-pressed]="tab() === t[0]" (click)="tab.set(t[0])">{{ t[1] }}</button> }</nav>
      @if (note()) { <p role="status" class="mb-3 text-sm text-good">{{ note() }}</p> }
      @if (problem()) { <p role="alert" class="mb-3 text-sm text-destructive">{{ problem() }}</p> }
      @if (tab() === 'allowed' && can('allow')) {
        <form class="mb-4 flex flex-wrap gap-2" (submit)="$event.preventDefault(); change('allow', { ip: ip.value.trim(), name: who.value.trim() }, ip.value + ' is never blocked from now on.')">
          <input hlmInput #ip class="!w-52" aria-label="Address or network" placeholder="203.0.113.5 or 203.0.113.0/24" required><input hlmInput #who class="!w-40" aria-label="Name" placeholder="Name, such as office" required><button hlmBtn type="submit">Never block</button></form>
      }
      <ul class="divide-y rounded-xl border bg-card text-sm empty:hidden">
        @switch (tab()) {
          @case ('modules') { @for (m of modules(); track m.name) {
            <li class="flex items-center gap-3 px-3 py-3"><div class="min-w-0 flex-1">
              <p class="flex flex-wrap items-center gap-2"><b class="font-medium">{{ m.name }}</b>@if (m.state !== 'on' && m.state !== 'off') { <span hlmBadge [variant]="m.state === 'broken' ? 'destructive' : 'secondary'">{{ MODULE[m.state] }}</span> }@if (m.own) { <span hlmBadge variant="outline">your own</span> }</p>
              <p class="mt-0.5 break-words">{{ m.text || m.description }}</p>
              <p class="mt-0.5 text-xs break-all text-muted-foreground">{{ m.found || (m.state === 'broken' ? '' : 'Nothing found for it on this server') }}@if (m.state === 'on') { · {{ m.rules }} rules · {{ m.today }} in 24 hours }</p></div>
              @if (m.state !== 'broken') { @if (can('module') && !m.fixed) { <button hlmBtn [variant]="m.state === 'on' ? 'outline' : m.state === 'suggested' ? 'default' : 'outline'" size="sm" (click)="m.state === 'on' ? ask(m) : change('module', { id: m.name, on: true }, m.name + ' is on. It reads what happens from now on.')">{{ m.state === 'on' ? 'Turn off' : 'Turn on' }}</button> } @else { <span hlmBadge variant="secondary">{{ m.state === 'on' ? 'on' : 'off' }}</span> } }</li> } }
          @case ('rules') { @for (r of rules(); track r.id) {
            <li class="flex items-center gap-3 px-3 py-2.5"><div class="min-w-0 flex-1"><p class="break-words">{{ r.explain }}</p><p class="text-xs text-muted-foreground">{{ r.id }} · {{ r.today }} in 24 hours</p></div>
              @if (can('rule')) { <select [attr.aria-label]="'What ' + r.id + ' does'" (change)="change('rule', { id: r.id, action: val($event) }, r.id + ' is changed.')">@for (a of ACTIONS; track a[0]) { <option [value]="a[0]" [selected]="a[0] === r.action">{{ a[1] }}{{ a[0] === r.original ? ' (original)' : '' }}</option> }</select> } @else { <span hlmBadge variant="secondary">{{ r.action }}</span> }</li> } }
          @case ('limits') { @for (l of limits(); track l.id) {
            <li class="flex flex-wrap items-center gap-3 px-3 py-2.5"><div class="min-w-48 flex-1"><p class="break-words">{{ l.explain }}</p><p class="text-xs text-muted-foreground">{{ l.id }}</p></div>
              <form class="flex items-center gap-2" (submit)="$event.preventDefault(); change('limit', { id: l.id, count: +count.value, within: +within.value }, l.id + ' is changed.')">
                <input hlmInput #count class="!w-20" type="number" min="1" max="10000" aria-label="How many" [value]="l.count" [disabled]="!can('limit')">in<input hlmInput #within class="!w-24" type="number" min="10" max="86400" aria-label="Seconds" [value]="l.within" [disabled]="!can('limit')">seconds
                @if (can('limit')) { <button hlmBtn variant="outline" size="sm" type="submit">Save</button> }</form></li> } }
          @case ('allowed') { @for (a of allowed(); track a.id) {
            <li class="flex items-center gap-3 px-3 py-2.5"><div class="min-w-0 flex-1"><p><span class="font-mono break-all">{{ a.ip }}</span> {{ a.name }}</p><p class="text-xs text-muted-foreground">by {{ a.by }}, {{ a.at | date: 'MMM d, HH:mm' }}</p></div>
              @if (can('disallow')) { <button hlmBtn variant="outline" size="sm" (click)="change('disallow', { id: a.id }, a.ip + ' is no longer on the list.')">Remove</button> }</li> } }
          @case ('changes') { @for (c of changes(); track c.id) { <li class="px-3 py-2.5"><p class="break-words">{{ c.what }}</p><p class="text-xs text-muted-foreground">{{ c.by }}, {{ c.at | date: 'MMM d, HH:mm' }}</p></li> } }
        }
      </ul>
      @if (tab() === 'modules' && loaded()) { <p class="mt-3 text-sm text-muted-foreground">{{ modules()[0]?.fixed ? 'This server chooses its modules in config.toml.' : 'A module knows one kind of log and its attacks. If a server gets something new, its module is suggested here, never turned on by itself.' }}</p>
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
  protected tab = signal<'modules' | 'rules' | 'limits' | 'allowed' | 'changes'>('rules'); protected problem = signal(''); protected note = signal(''); protected loaded = signal(false)
  protected modules = signal<ModuleInfo[]>([]); protected leaving = signal<ModuleInfo | undefined>(undefined); private off = viewChild<ElementRef<HTMLDialogElement>>('off'); private meanings = inject(Meanings)
  protected MODULE: Record<string, string> = { suggested: 'suggested', missing: 'not found here', broken: 'has a mistake' }
  protected rules = signal<Rule[]>([]); protected limits = signal<Limit[]>([]); protected allowed = signal<Allowed[]>([]); protected changes = signal<Change[]>([])
  private ALL = [['modules', 'Modules'], ['rules', 'Rules'], ['limits', 'Limits'], ['allowed', 'Never blocked'], ['changes', 'Changes']] as const
  /** Workers before 0.5 have no list of modules. */
  protected tabs = computed(() => this.ALL.filter(t => t[0] !== 'modules' || this.can('modules')))
  protected ACTIONS = [['block', 'Block'], ['watch', 'Only watch'], ['off', 'Off']] as const
  protected LEVEL = LEVEL; protected val = value
  protected empty = computed(() => !this[this.tab()]().length)
  constructor() { effect(() => { this.tab(); if (this.online()) { this.note.set(''); void this.load() } }) }
  protected can(what: string) { return this.online() && this.servers.can(this.id(), what) }
  private async load() {
    const tab = this.tab(); this.loaded.set(false)
    try { const list = await get<never[]>(`/api/servers/${this.id()}/${tab}`); this[tab].set(list); this.problem.set(''); if (tab === this.tab()) this.loaded.set(true) } catch (e) { this.problem.set(say(e)) }
  }
  protected async change(what: string, body: unknown, done: string) {
    this.problem.set(''); this.note.set('')
    try { await send(`/api/servers/${this.id()}/${what}`, body); if (what === 'module') void this.meanings.load(this.id()); await this.load(); this.note.set(done) } catch (e) { await this.load(); this.problem.set(say(e)) }
  }
  protected ask(m: ModuleInfo) { this.leaving.set(m); this.off()?.nativeElement.showModal() }
  protected async drop() { try { await send(`/api/servers/${this.id()}`, undefined, 'DELETE'); void this.router.navigateByUrl('/servers') } catch (e) { this.problem.set(say(e)) } }
}
