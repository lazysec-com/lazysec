/** Asks for how long and on which servers, and shows what each one answered. */
import { Component, ElementRef, inject, output, signal, viewChild } from '@angular/core'
import { HlmButton } from '@spartan-ng/helm/button'
import type { Answer } from './api.ts'
import { Blocks, say, Servers } from './stores.ts'

@Component({
  selector: 'app-block', imports: [HlmButton],
  template: `
    <dialog #box aria-labelledby="block-title" (close)="ip.set('')">
      <h2 id="block-title" class="text-base font-medium">Block <span class="font-mono break-all">{{ ip() }}</span></h2>
      @if (answers(); as all) {
        <ul class="mt-4 grid gap-2 text-sm">
          @for (a of all; track a.server) { <li><b class="font-medium">{{ servers.names().get(a.server) }}</b>: <span [class]="a.ok ? 'text-good' : 'text-destructive'">{{ a.ok ? 'blocked' : a.text }}</span></li> }
        </ul>
        <div class="mt-5 flex justify-end"><button hlmBtn (click)="box.close()">Close</button></div>
      } @else {
        <div class="mt-4 grid gap-4 text-sm">
          <label class="flex items-center justify-between gap-3">For
            <select #time><option value="1">1 hour</option><option value="24" selected>24 hours</option><option value="168">7 days</option><option value="720">30 days</option><option value="0">Forever</option></select></label>
          <fieldset class="grid gap-1"><legend class="mb-1 text-muted-foreground">On these servers</legend>
            @for (s of servers.sorted(); track s.id) {
              <label class="flex items-center gap-2 py-1" [class.opacity-60]="!able(s.id)">
                <input type="checkbox" class="size-4 !min-h-0" [checked]="chosen().has(s.id)" [disabled]="!able(s.id)" (change)="flip(s.id)">{{ s.name }}
                @if (!able(s.id)) { <span class="text-xs text-muted-foreground">{{ why(s.id) }}</span> }</label>
            }
          </fieldset>
          @if (text()) { <p role="alert" class="text-destructive">{{ text() }}</p> }
        </div>
        <div class="mt-5 flex justify-end gap-2">
          <button hlmBtn variant="ghost" (click)="box.close()">Cancel</button>
          <button hlmBtn variant="destructive" [disabled]="!chosen().size || busy()" (click)="go(time.value)">{{ busy() ? 'Blocking…' : 'Block' }}</button>
        </div>
      }
    </dialog>`,
})
export class Block {
  protected servers = inject(Servers); private blocks = inject(Blocks)
  protected ip = signal(''); protected chosen = signal(new Set<string>()); protected busy = signal(false); protected text = signal(''); protected answers = signal<Answer[] | undefined>(undefined)
  readonly done = output<void>()
  private box = viewChild.required<ElementRef<HTMLDialogElement>>('box')
  ask(cidr: string) { const ip = cidr.split('/')[0]!; this.ip.set(ip); this.text.set(''); this.answers.set(undefined); this.chosen.set(new Set(this.servers.list().filter(s => this.able(s.id)).map(s => s.id))); this.box().nativeElement.showModal() }
  protected why(id: string) { const s = this.servers.list().find(x => x.id === id)!; return s.state !== 'online' ? 'offline' : !s.can.includes('block') ? 'this key only reads' : s.mode !== 'block' ? 'only watches' : '' }
  protected able(id: string) { return !this.why(id) }
  protected flip(id: string) { const c = new Set(this.chosen()); if (!c.delete(id)) c.add(id); this.chosen.set(c) }
  protected async go(hours: string) {
    this.busy.set(true); this.text.set('')
    try { this.answers.set(await this.blocks.block(this.ip(), Number(hours) || 24, hours === '0', 'by hand', [...this.chosen()])); this.done.emit() } catch (e) { this.text.set(say(e)) } finally { this.busy.set(false) }
  }
}
