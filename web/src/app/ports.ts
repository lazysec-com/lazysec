import { Component, computed, effect, type ElementRef, inject, input, output, signal, viewChild } from '@angular/core'
import { HlmBadge } from '@spartan-ng/helm/badge'
import { HlmButton } from '@spartan-ng/helm/button'
import { HlmInput } from '@spartan-ng/helm/input'
import { get, send, type PortInfo, type Ports } from './api.ts'
import { Sort, sorted, type Columns, type Order } from './parts.ts'
import { say } from './stores.ts'

/** Which ports of one server the internet can reach. */
@Component({
  selector: 'app-ports', imports: [HlmBadge, HlmButton, HlmInput, Sort],
  template: `
    @if (data(); as d) {
      @if (d.text) { <p role="alert" class="mb-4 rounded-lg border border-destructive px-3 py-2.5 text-sm break-words text-destructive">{{ d.text }}</p> }
      @if (left(); as m) { <div role="status" class="mb-4 flex flex-wrap items-center gap-3 rounded-lg border border-primary px-3 py-2.5 text-sm"><p class="min-w-56 flex-1"><b class="font-medium">Does everything still work?</b> {{ trial() }} {{ m === 1 ? 'opens again in a minute' : 'opens again in ' + m + ' minutes' }}, unless you keep it private.</p>
        @if (may()) { <button hlmBtn size="sm" [disabled]="busy()" (click)="change('confirmports', {}, 'It stays private.')">Keep private</button> }</div> }
      <p class="mb-3 text-sm text-muted-foreground">Private ports can be reached only through Tailscale{{ d.friends ? ' and from ' + d.friends + (d.friends === 1 ? ' address' : ' addresses') + ' that you chose under “Never blocked”' : '' }}. “Public” means that lazysec does not close it; another firewall still can.</p>
      <app-sort [columns]="COLUMNS" [(order)]="order" />
      <ul class="divide-y rounded-xl border bg-card text-sm empty:hidden">@for (p of shown(); track p.port) {
        <li class="flex items-center gap-3 px-3 py-2.5"><div class="min-w-0 flex-1"><p class="flex flex-wrap items-center gap-x-2 gap-y-1"><b class="font-mono font-medium">{{ p.port }}</b><span class="break-all">{{ p.what || p.service }}</span><span hlmBadge [variant]="p.private ? 'default' : 'outline'">{{ p.private ? 'private' : 'public' }}</span>@if (p.trial) { <span hlmBadge variant="secondary">on trial</span> }@if (p.what && !p.private && !p.fixed) { <span hlmBadge variant="destructive">should be private</span> }</p>
            <p class="mt-0.5 text-xs text-muted-foreground">{{ about(p) }}</p></div>
          @if (may() && !p.fixed && d.state !== 'missing') { <button hlmBtn size="sm" variant="outline" [disabled]="busy()" [attr.aria-label]="(p.private ? 'Make public: ' : 'Make private: ') + p.port" (click)="ask(p)">{{ p.private ? 'Make public' : 'Make private' }}</button> }</li> }</ul>
      @if (may() && d.state !== 'missing') { <form class="mt-3 flex flex-wrap items-center gap-2 text-sm" (submit)="$event.preventDefault(); ask({ port: +other.value, protocols: [], service: '', what: '', fixed: '', private: false, trial: false })">
        <label for="other-port">Another port</label><input hlmInput #other id="other-port" class="!w-28" type="number" min="1" max="65535" required><button hlmBtn variant="outline" type="submit">Make private</button></form> }
    }
    <dialog #sure aria-labelledby="port-title">@if (chosen(); as p) {
      <h2 id="port-title" class="text-base font-medium">Make port {{ p.port }} {{ p.private ? 'public' : 'private' }}?</h2>
      <p class="mt-2 text-sm text-muted-foreground">{{ p.private ? 'Everybody on the internet can reach it again, unless another firewall closes it.' : 'Only Tailscale' + (data()!.friends ? ' and the addresses that you chose' : '') + ' can reach it. Connections from elsewhere stop working at once. It opens again after 10 minutes, unless you confirm it.' }}</p>
      <div class="mt-5 flex justify-end gap-2"><button hlmBtn variant="ghost" (click)="sure.close()">Cancel</button><button hlmBtn [variant]="p.private ? 'destructive' : 'default'" (click)="sure.close(); change('port', { port: p.port, private: !p.private }, 'Port ' + p.port + ' is ' + (p.private ? 'public' : 'private') + ' now.')">{{ p.private ? 'Make public' : 'Make private' }}</button></div> }</dialog>`,
})
export class PortsTab {
  readonly server = input.required<string>(); readonly may = input(false); readonly done = output<string>(); readonly failed = output<string>()
  private sure = viewChild.required<ElementRef<HTMLDialogElement>>('sure'); private now = signal(Date.now())
  protected data = signal<Ports | undefined>(undefined); protected busy = signal(false); protected chosen = signal<PortInfo | undefined>(undefined)
  protected order = signal<Order>({ by: 'port', down: false }); protected COLUMNS: Columns = [[['port', 'Port'], ['name', 'Program'], ['private', 'Private']]]
  protected shown = computed(() => sorted(this.data()!.list, (p, by) => by === 'private' ? Number(p.private) : by === 'name' ? (p.what || p.service).toLowerCase() : p.port, this.order()))
  protected left = computed(() => { const u = this.data()?.until ?? 0; return u > this.now() ? Math.ceil((u - this.now()) / 60000) : 0 })
  protected trial = computed(() => { const l = this.data()!.list.filter(p => p.trial).map(p => p.port); return `${l.length === 1 ? 'Port' : 'Ports'} ${l.join(', ')}` })
  constructor() {
    effect(() => { this.server(); void this.load() })
    effect(stop => { const u = this.data()?.until; if (!u) return; const t = setInterval(() => { this.now.set(Date.now()); if (Date.now() > u + 3000) void this.load() }, 5000); stop(() => clearInterval(t)) })
  }
  protected about(p: PortInfo) { return [p.protocols.join(' and '), p.what ? p.service : '', p.fixed, p.protocols.length ? '' : 'nothing listens here now'].filter(Boolean).join(' · ') }
  private async load() { const id = this.server(); try { const d = await get<Ports>(`/api/servers/${id}/ports`); if (id === this.server()) { this.now.set(Date.now()); this.data.set(d) } } catch (e) { this.failed.emit(say(e)) } }
  protected ask(p: PortInfo) { this.chosen.set(this.data()!.list.find(x => x.port === p.port && !x.private && !p.private) ?? p); this.sure().nativeElement.showModal() }
  protected async change(what: string, body: unknown, done: string) {
    this.busy.set(true); this.failed.emit(''); this.done.emit(''); let wrong = ''
    try { await send(`/api/servers/${this.server()}/${what}`, body) } catch (e) { wrong = say(e) }
    await this.load(); this.busy.set(false)
    if (wrong) this.failed.emit(wrong); else this.done.emit(done)
  }
}
