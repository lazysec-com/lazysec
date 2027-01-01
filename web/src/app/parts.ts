/** Small parts that several pages use: sortable headings, a chart, and a rule that was wrong. */
import { DatePipe } from '@angular/common'
import { Component, computed, ElementRef, inject, input, model, output, signal, viewChild } from '@angular/core'
import { RouterLink } from '@angular/router'
import { HlmButton } from '@spartan-ng/helm/button'
import { send, type Answer } from './api.ts'
import { Meanings, say, Servers } from './stores.ts'

export type Order = { by: string; down: boolean }
/** One heading per column. A column can hold several things to sort by. */
export type Columns = (readonly (readonly [id: string, label: string])[])[]
export const sorted = <T>(list: readonly T[], of: (x: T, by: string) => string | number | undefined, { by, down }: Order) => list.toSorted((a, b) => {
  const x = of(a, by) ?? '', y = of(b, by) ?? ''
  return (down ? -1 : 1) * (typeof x === 'number' && typeof y === 'number' ? x - y : String(x).localeCompare(String(y), 'en', { numeric: true, sensitivity: 'base' }))
})
/** Names start at A, numbers and times at the largest. */
const NUMBERS = ['at', 'until', 'last', 'count', 'visitors', 'took', 'attacks', 'passed', 'today', 'level', 'status']
export const FOREVER = Date.UTC(9999, 11, 31)

@Component({
  selector: 'app-sort',
  template: `<div role="group" aria-label="Sort by" class="mb-1 flex flex-wrap items-center gap-x-1 px-2 text-xs text-muted-foreground" [class]="grid()">
    @for (cell of columns(); track $index) { <span class="contents sm:flex sm:flex-wrap">@for (c of cell; track c[0]) {
      <button type="button" class="rounded px-1 py-1.5 whitespace-nowrap hover:text-foreground" [class]="order().by === c[0] ? 'font-medium text-foreground' : ''" [attr.aria-pressed]="order().by === c[0]" [title]="order().by === c[0] ? 'Turn the order around' : 'Sort by this'" (click)="pick(c[0])">{{ c[1] }}<span class="ml-0.5 inline-block w-2" aria-hidden="true">{{ order().by === c[0] ? order().down ? '↓' : '↑' : '' }}</span>@if (order().by === c[0]) { <span class="sr-only">{{ order().down ? 'downwards' : 'upwards' }}</span> }</button> }</span> }</div>`,
})
export class Sort {
  readonly columns = input.required<Columns>(); readonly order = model.required<Order>(); /** The same columns as the rows, on wide screens. */ readonly grid = input('')
  protected pick(by: string) { const o = this.order(); this.order.set(o.by === by ? { by, down: !o.down } : { by, down: NUMBERS.includes(by) }) }
}

@Component({
  selector: 'app-chart', imports: [DatePipe],
  template: `
    <figure class="mb-3 rounded-xl border bg-card px-3 pt-2 pb-1.5 text-xs text-muted-foreground" (mouseleave)="at.set(-1)">
      <figcaption class="flex flex-wrap justify-between gap-x-3"><span class="text-sm text-foreground">{{ label() }}</span>
        <span aria-live="off">@if (at() >= 0) { {{ start(at()) | date: form() }} – {{ start(at() + 1) | date: form() }}: <b class="font-medium text-foreground">{{ bars()[at()]!.toLocaleString('en') }}</b> } @else if (most()) { at most {{ most().toLocaleString('en') }} in {{ step() }} }</span></figcaption>
      <div class="mt-2 flex h-16 items-stretch border-b" role="img" [attr.aria-label]="label() + ', at most ' + most() + ' in ' + step()">
        @for (n of bars(); track $index) { <span class="flex min-w-0 flex-1 items-end px-px" (mouseenter)="at.set($index)" (click)="at.set($index)"><span class="w-full max-w-6 rounded-t-[3px]" [class]="at() === $index ? 'bg-foreground' : 'bg-muted-foreground'" [style.height]="n ? 'max(2px, ' + n / most() * 100 + '%)' : '0'"></span></span> }</div>
      <div class="mt-1 flex justify-between"><span>{{ since() | date: form() }}</span><span>{{ until() | date: form() }}</span></div>
    </figure>`,
})
export class Chart {
  readonly bars = input.required<number[]>(); readonly since = input.required<number>(); readonly until = input.required<number>(); readonly label = input.required<string>()
  protected at = signal(-1); protected most = computed(() => Math.max(0, ...this.bars()))
  private each = computed(() => (this.until() - this.since()) / Math.max(1, this.bars().length))
  protected start(i: number) { return this.since() + i * this.each() }
  protected form = computed(() => this.until() - this.since() > 43200000 ? 'MMM d, HH:mm' : 'HH:mm')
  protected step = computed(() => { const m = this.each() / 60000; return m < 1 ? `${Math.round(m * 60)} seconds` : m < 60 ? `${Math.round(m)} minute${Math.round(m) === 1 ? '' : 's'}` : `${Math.round(m / 60)} hour${Math.round(m / 60) === 1 ? '' : 's'}` })
}

export type Mistake = { server: string; ip: string; site: string; named: boolean; rules: string[]; blocked: boolean }
@Component({
  selector: 'app-wrong', imports: [HlmButton, RouterLink],
  template: `
    <dialog #box aria-labelledby="wrong-title" (close)="what.set(undefined)">@if (what(); as w) {
      <h2 id="wrong-title" class="text-base font-medium">Not an attack?</h2>
      @if (done()) { <p role="status" class="mt-3 text-sm">{{ done() }}</p><div class="mt-5 flex justify-end"><button hlmBtn (click)="box.close()">Close</button></div> }
      @else if (!w.named) { <p class="mt-3 text-sm">{{ name(w) }} does not know which website this was, so a rule cannot be turned off for only one. Its log can say it, after this on the server:</p><code class="mt-2 block text-xs break-all">sudo lazysec-worker nginx-log on</code>
        <p class="mt-2 text-sm text-muted-foreground">Or change the rule for the whole server under <a class="underline" [routerLink]="['/servers', w.server]" (click)="box.close()">Rules</a>.</p><div class="mt-5 flex justify-end"><button hlmBtn (click)="box.close()">Close</button></div> }
      @else {
        <p class="mt-3 text-sm">Turn off for <b class="font-medium break-all">{{ w.site }}</b> on {{ name(w) }}:</p>
        <div class="mt-2 grid gap-1 text-sm">@for (r of w.rules; track r) { <label class="flex items-start gap-2 py-1"><input type="checkbox" class="mt-0.5 size-4 shrink-0 !min-h-0" [checked]="chosen().has(r)" (change)="flip(r)"><span class="min-w-0 break-words">{{ means(w, r) }}</span></label> }</div>
        <p class="mt-2 text-sm text-muted-foreground">Other websites keep these rules, and this one keeps all others. You can undo it under Servers, Rules.@if (w.blocked) { {{ w.ip }} is unblocked too. }</p>
        @if (problem()) { <p role="alert" class="mt-2 text-sm text-destructive">{{ problem() }}</p> }
        <div class="mt-5 flex justify-end gap-2"><button hlmBtn variant="ghost" (click)="box.close()">Cancel</button><button hlmBtn [disabled]="!chosen().size || busy()" (click)="go(w)">Turn off there</button></div> }
    }</dialog>`,
})
export class Wrong {
  private servers = inject(Servers); private meanings = inject(Meanings); readonly changed = output<void>()
  protected what = signal<Mistake | undefined>(undefined); protected chosen = signal<ReadonlySet<string>>(new Set()); protected problem = signal(''); protected done = signal(''); protected busy = signal(false)
  private box = viewChild.required<ElementRef<HTMLDialogElement>>('box')
  ask(w: Mistake) { this.what.set(w); this.chosen.set(new Set(w.rules.length === 1 ? w.rules : [])); this.problem.set(''); this.done.set(''); this.box().nativeElement.showModal() }
  protected name(w: Mistake) { return this.servers.names().get(w.server) ?? '' }
  protected means(w: Mistake, r: string) { return this.meanings.rules()[w.server]?.[r]?.explain ?? r }
  protected flip(r: string) { const c = new Set(this.chosen()); if (!c.delete(r)) c.add(r); this.chosen.set(c) }
  protected async go(w: Mistake) {
    this.busy.set(true); this.problem.set('')
    try {
      for (const rule of this.chosen()) await send(`/api/servers/${w.server}/except`, { rule, site: w.site }).catch(e => { if (!say(e).includes('already')) throw e })
      let more = ''
      if (w.blocked) { const [a] = await send<Answer[]>('/api/unblock', { ip: w.ip, servers: [w.server] }); more = a?.ok ? ` ${w.ip} is unblocked.` : ` ${w.ip}: ${a?.text}` }
      this.done.set(`Turned off for ${w.site}.${more}`); this.changed.emit()
    } catch (e) { this.problem.set(say(e)) } finally { this.busy.set(false) }
  }
}
