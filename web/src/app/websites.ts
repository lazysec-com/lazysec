import { DatePipe } from '@angular/common'
import { Component, computed, effect, type ElementRef, input, output, signal, viewChild } from '@angular/core'
import { HlmBadge } from '@spartan-ng/helm/badge'
import { HlmButton } from '@spartan-ng/helm/button'
import { HlmInput } from '@spartan-ng/helm/input'
import { get, send, type Nginx, type Refusals, type Site } from './api.ts'
import { Sort, sorted, type Columns, type Order } from './parts.ts'
import { say } from './stores.ts'

/** What the add-on nginx does on one server. */
@Component({
  selector: 'app-websites', imports: [DatePipe, HlmBadge, HlmButton, HlmInput, Sort],
  template: `
    @if (data(); as d) {
      @if (d.state === 'off') {
        <div class="rounded-xl border bg-card px-4 py-4 text-sm"><p class="font-medium">Nginx protection is not added on this server</p>
          <p class="mt-1">It refuses clear attacks at the first request, and lets you make websites private: only addresses that you choose can open them.</p>
          <p class="mt-2 text-muted-foreground">You can only add it there, because it changes the settings of Nginx. It shows what changes and asks first:</p><code class="mt-1 block text-xs break-all">sudo lazysec-worker addon add nginx</code></div>
      } @else {
        @if (d.state === 'problem') { <p role="alert" class="mb-4 rounded-lg border border-destructive px-3 py-2.5 text-sm break-words text-destructive">{{ d.text }}</p> }
        @if (d.state === 'waiting') { <p role="status" class="mb-4 rounded-lg bg-muted px-3 py-2.5 text-sm">Nginx is being changed…</p> }
        <section class="mb-6 text-sm" aria-labelledby="refuse-title">
          <div class="flex flex-wrap items-center gap-3 rounded-xl border bg-card px-4 py-3"><div class="min-w-56 flex-1"><h2 id="refuse-title" class="flex items-center gap-2 font-medium">Refuse clear attacks <span hlmBadge [variant]="d.refuse ? 'secondary' : 'outline'">{{ d.refuse ? 'on' : 'off' }}</span></h2>
              <p class="mt-0.5 text-muted-foreground">{{ d.refuse ? 'They get “403” at the first request, from every address. Who goes on is still blocked.' : 'Now Nginx still answers an attacker until it is blocked. First look at what would have been refused.' }}</p></div>
            <button hlmBtn variant="outline" size="sm" [disabled]="busy()" (click)="look()">{{ past() ? 'Hide' : 'Last 7 days' }}</button>
            @if (may()) { <button hlmBtn size="sm" [variant]="d.refuse ? 'outline' : 'default'" [disabled]="busy()" (click)="change('nginx', { refuse: !d.refuse }, d.refuse ? 'Attacks are no longer refused.' : 'Clear attacks are refused from now on.')">{{ d.refuse ? 'Turn off' : 'Turn on' }}</button> }</div>
          @if (past(); as p) { <div class="mt-3 rounded-xl border bg-card px-4 py-3">
            <p>{{ p.total }} requests in 7 days {{ d.refuse ? 'match these rules' : 'would have been refused' }}. {{ p.passed ? p.passed + ' of them got a normal answer: look if one of these is no attack.' : 'None of them got a normal answer.' }}</p>
            <ul class="mt-2 divide-y">@for (g of p.list.slice(0, 30); track $index) { <li class="flex items-baseline gap-3 py-1.5"><span class="min-w-0 flex-1 break-all"><span class="font-mono">{{ g.site }}{{ g.path }}</span><span class="block text-xs text-muted-foreground">{{ name(g.rule) }}</span></span><span class="text-right whitespace-nowrap">{{ g.count }}×@if (g.passed) { <span class="block text-xs text-destructive">{{ g.passed }} answered</span> }</span></li> }</ul></div> }
          <details class="mt-3 rounded-xl border bg-card px-4 py-3"><summary class="cursor-pointer">Which attacks: {{ active() }} of {{ d.rules.length }}</summary>
            <ul class="mt-2 divide-y">@for (r of d.rules; track r.id) { <li class="flex items-center gap-3 py-2"><div class="min-w-0 flex-1"><p class="break-words">{{ r.explain }}</p>@if (!r.active) { <p class="text-xs text-muted-foreground">Not refused, because this rule only watches or is off. See Rules.</p> }</div>
              @if (may() && r.active) { <button hlmBtn size="sm" variant="ghost" [disabled]="busy()" [attr.aria-pressed]="r.on" (click)="change('refuserule', { id: r.id, on: !r.on }, r.on ? 'This attack is only counted now.' : 'This attack is included again.')">{{ r.on ? 'Leave out' : 'Include' }}</button> }</li> }</ul></details>
        </section>
        <section class="text-sm" aria-labelledby="sites-title">
          <div class="mb-3 flex flex-wrap items-center gap-3"><div class="min-w-56 flex-1"><h2 id="sites-title" class="font-medium">Websites</h2>
              <p class="mt-0.5 text-muted-foreground">@if (d.closed) { They cannot be made private here. {{ d.closed }}. } @else { {{ closed() }} private. {{ d.friends ? d.friends + (d.friends === 1 ? ' address may' : ' addresses may') + ' open them.' : 'No address may open them yet: choose one under “Never blocked”.' }} }</p></div>
            <input hlmInput #find class="!w-44" type="search" placeholder="Find" aria-label="Find a website" (input)="words.set(find.value)"></div>
          <app-sort [columns]="COLUMNS" [(order)]="order" />
          <ul class="divide-y rounded-xl border bg-card empty:hidden">@for (s of shown(); track s.name) {
            <li class="flex items-center gap-3 px-3 py-2.5"><div class="min-w-0 flex-1"><p class="flex flex-wrap items-center gap-x-2 gap-y-1"><b class="font-medium break-all">{{ s.name || '(no name)' }}</b><span hlmBadge [variant]="s.private ? 'default' : 'outline'">{{ s.private ? 'private' : 'public' }}</span>@if (s.private && !s.ready) { <span hlmBadge variant="destructive">not done yet</span> }</p>
                @if (s.names.length > 1) { <p class="mt-0.5 text-xs break-all text-muted-foreground">also {{ s.names.slice(1, 6).join(', ') }}{{ s.names.length > 6 ? ' and ' + (s.names.length - 6) + ' more' : '' }}</p> }
                @if (s.forwards || s.own) { <p class="mt-0.5 text-xs text-muted-foreground">{{ s.forwards ? 'Only sends visitors on to another address.' : '' }} {{ s.own ? 'Its settings also allow or refuse some visitors.' : '' }}</p> }
                @if (s.problem) { <p class="mt-0.5 text-xs text-destructive">{{ s.problem }}</p> }</div>
              @if (may() && !d.closed) { <button hlmBtn size="sm" variant="outline" [disabled]="busy() || (!s.private && !!s.problem)" [attr.aria-label]="(s.private ? 'Make public: ' : 'Make private: ') + s.name" (click)="ask(s)">{{ s.private ? 'Make public' : 'Make private' }}</button> }</li> }</ul>
          @if (!d.closed) { <label class="mt-3 flex items-start gap-2"><input type="checkbox" class="mt-0.5" [checked]="d.fresh" [disabled]="!may() || busy()" (change)="change('nginx', { fresh: !d.fresh }, d.fresh ? 'New websites begin as public.' : 'New websites begin as private.')"><span>Websites that I add later begin as private<span class="block text-muted-foreground">Those that are here now stay as they are.</span></span></label> }
          @if (d.repairs.length) { <details class="mt-4 rounded-lg border px-3 py-2.5"><summary class="cursor-pointer">The line of lazysec was missing {{ d.repairs.length }} {{ d.repairs.length === 1 ? 'time' : 'times' }} and was put back</summary><p class="mt-1 text-muted-foreground">Another program, or a person, removed it from the settings of Nginx.</p><ul class="mt-1">@for (r of d.repairs.toReversed(); track $index) { <li class="break-all">{{ r.at | date: 'MMM d, HH:mm' }} · {{ r.site || '(no name)' }}</li> }</ul></details> }
        </section>
      }
    }
    <dialog #sure aria-labelledby="sure-title">@if (chosen(); as s) {
      <h2 id="sure-title" class="text-base font-medium break-all">Make {{ s.name || 'this website' }} {{ s.private ? 'public' : 'private' }}?</h2>
      <p class="mt-2 text-sm text-muted-foreground">{{ s.private ? 'Everybody on the internet can open it again.' : (data()!.friends === 1 ? 'Only the address' : 'Only the ' + data()!.friends + ' addresses') + ' that you chose can open it. Everybody else gets “403”. Its certificate can still be renewed.' }}</p>
      @if (proxy()) { <p class="mt-2 text-sm text-destructive">{{ proxy() }}</p> }
      <div class="mt-5 flex justify-end gap-2"><button hlmBtn variant="ghost" (click)="sure.close()">Cancel</button><button hlmBtn [variant]="s.private || proxy() ? 'destructive' : 'default'" (click)="sure.close(); decide(s)">{{ s.private ? 'Make public' : proxy() ? 'Make private anyway' : 'Make private' }}</button></div> }</dialog>`,
})
export class Websites {
  readonly server = input.required<string>(); readonly may = input(false); readonly done = output<string>(); readonly failed = output<string>()
  private sure = viewChild.required<ElementRef<HTMLDialogElement>>('sure');
  protected data = signal<Nginx | undefined>(undefined); protected past = signal<Refusals | undefined>(undefined); protected busy = signal(false); protected chosen = signal<Site | undefined>(undefined); protected proxy = signal('')
  protected words = signal(''); protected order = signal<Order>({ by: 'name', down: false }); protected COLUMNS: Columns = [[['name', 'Website'], ['private', 'Private']]]
  protected active = computed(() => this.data()!.rules.filter(r => r.on && r.active).length); protected closed = computed(() => this.data()!.sites.filter(s => s.private).length)
  protected shown = computed(() => { const w = this.words().trim().toLowerCase(); return sorted(this.data()!.sites.filter(s => !w || s.names.some(n => n.includes(w))), (s, by) => by === 'private' ? Number(s.private) : s.name, this.order()) })
  constructor() {
    effect(() => { this.server(); this.past.set(undefined); void this.load() })
    effect(stop => { if (this.data()?.state === 'waiting') { const t = setTimeout(() => void this.load(), 2000); stop(() => clearTimeout(t)) } })
  }
  protected name(rule: string) { return this.data()?.rules.find(r => r.id === rule)?.explain ?? rule }
  private async load() { const id = this.server(); try { const d = await get<Nginx>(`/api/servers/${id}/nginx`); if (id === this.server()) this.data.set(d) } catch (e) { this.failed.emit(say(e)) } }
  protected async look() {
    if (this.past()) return this.past.set(undefined)
    this.busy.set(true); try { this.past.set(await get<Refusals>(`/api/servers/${this.server()}/refusals`)) } catch (e) { this.failed.emit(say(e)) } finally { this.busy.set(false) }
  }
  protected ask(s: Site) { this.proxy.set(''); this.chosen.set(s); this.sure().nativeElement.showModal() }
  protected async decide(s: Site) {
    const force = !!this.proxy(), wrong = await this.change('site', { name: s.name, private: !s.private, ...(force ? { force } : {}) }, `${s.name || 'The website'} is ${s.private ? 'public' : 'private'} now.`)
    // The only refusal that the owner can know better.
    if (wrong.includes('through a proxy')) { this.failed.emit(''); this.proxy.set(wrong.replace(/ Send "force".*$/, '')); this.sure().nativeElement.showModal() }
  }
  protected async change(what: string, body: unknown, done: string): Promise<string> {
    this.busy.set(true); this.failed.emit(''); this.done.emit(''); let wrong = ''
    try { await send(`/api/servers/${this.server()}/${what}`, body) } catch (e) { wrong = say(e) }
    await this.load(); this.busy.set(false)
    if (wrong) this.failed.emit(wrong); else this.done.emit(done)
    return wrong
  }
}
