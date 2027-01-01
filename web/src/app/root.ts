import { Component, computed, inject, signal } from '@angular/core'
import { RouterLink, RouterLinkActive, RouterOutlet, type Routes, withComponentInputBinding } from '@angular/router'
import { HlmButton } from '@spartan-ng/helm/button'
import { HlmInput } from '@spartan-ng/helm/input'
import { HlmLabel } from '@spartan-ng/helm/label'
import { Address, Suspects } from './more.ts'
import { Monitor } from './monitor.ts'
import { Blocked, OneServer, ServerList } from './pages.ts'
import { say, Servers, Session } from './stores.ts'

export const routes: Routes = [{ path: '', component: Monitor, title: 'Monitor · lazysec' }, { path: 'blocked', component: Blocked, title: 'Blocked · lazysec' }, { path: 'suspects', component: Suspects, title: 'Suspects · lazysec' }, { path: 'address', component: Address, title: 'Look up · lazysec' }, { path: 'address/:ip', component: Address, title: 'Look up · lazysec' }, { path: 'servers', component: ServerList, title: 'Servers · lazysec' }, { path: 'servers/:id', component: OneServer, title: 'Server · lazysec' }, { path: '**', redirectTo: '' }]
export const features = [withComponentInputBinding()]

@Component({
  selector: 'app-login', imports: [HlmButton, HlmInput, HlmLabel],
  template: `
    <main class="mx-auto grid min-h-dvh max-w-sm content-center gap-6 p-6">
      <div><p class="text-2xl font-semibold tracking-tight">lazysec</p>
        @if (session.start(); as s) { <p class="mt-1 text-sm text-muted-foreground">{{ !s.new ? (s.locked ? 'Locked. Your servers keep watching meanwhile.' : 'Log in on this device.') : s.here ? 'Choose a password. It encrypts the keys of your servers.' : 'Open lazysec on the computer where it runs, and choose a password there first.' }}</p> }</div>
      @if (session.text()) { <p role="alert" class="text-sm text-destructive">{{ session.text() }}</p><button hlmBtn variant="outline" (click)="session.open()">Try again</button> }
      @if (session.start(); as s) { @if (!s.new || s.here) {
        <form class="grid gap-4" (submit)="$event.preventDefault(); go(password.value, again?.value)">
          <input type="text" autocomplete="username" value="lazysec" hidden>
          <div class="grid gap-2"><label hlmLabel for="password">Password</label><input hlmInput #password id="password" type="password" [autocomplete]="s.new ? 'new-password' : 'current-password'" required autofocus></div>
          @if (s.new) { <div class="grid gap-2"><label hlmLabel for="again">The same again</label><input hlmInput id="again" name="again" type="password" autocomplete="new-password" required (input)="again = $any($event.target)">
            <p class="text-sm text-muted-foreground">At least {{ s.shortest }} characters. It cannot be recovered: without it, you add your servers again.</p></div> }
          @if (problem()) { <p role="alert" class="text-sm text-destructive">{{ problem() }}</p> }
          <button hlmBtn size="lg" type="submit" [disabled]="busy()">{{ busy() ? 'One moment…' : s.new ? 'Start' : s.locked ? 'Unlock' : 'Log in' }}</button>
        </form>
        @if (!s.new) { @if (s.here) { <button hlmBtn variant="link" class="justify-self-start !px-0 text-muted-foreground" (click)="problem.set(''); forgot.showModal()">Forgot the password?</button> }
          @else { <p class="text-sm text-muted-foreground">Forgot the password? Clear it on the computer that runs lazysec.</p> } }
      } }
      <dialog #forgot aria-labelledby="forgot-title"><h2 id="forgot-title" class="text-base font-medium">Clear the password?</h2>
        <p class="mt-2 text-sm text-muted-foreground">This also removes all saved servers and their keys, because only the password can open them. You choose a new password and add your servers again.</p>
        <p class="mt-2 text-sm text-muted-foreground">The servers themselves do not change and keep working.</p>
        <div class="mt-5 flex justify-end gap-2"><button hlmBtn variant="ghost" autofocus (click)="forgot.close()">Cancel</button><button hlmBtn variant="destructive" [disabled]="busy()" (click)="forgot.close(); clear()">Clear password and servers</button></div></dialog>
    </main>`,
})
export class Login {
  protected session = inject(Session); protected problem = signal(''); protected busy = signal(false); protected again: HTMLInputElement | undefined
  protected async clear() { this.busy.set(true); try { await this.session.reset() } catch (e) { this.problem.set(say(e)) } finally { this.busy.set(false) } }
  protected async go(password: string, again: string | undefined) {
    const s = this.session.start()!
    if (s.new && password !== again) return this.problem.set('The two passwords are not the same')
    this.busy.set(true); this.problem.set('')
    try { await this.session.enter(password) } catch (e) { this.problem.set(say(e)) } finally { this.busy.set(false) }
  }
}

@Component({
  selector: 'app-root', imports: [RouterOutlet, RouterLink, RouterLinkActive, HlmButton, Login],
  template: `
    @if (session.in()) {
      <div class="mx-auto flex min-h-dvh max-w-6xl flex-col sm:flex-row">
        <nav class="fixed inset-x-0 bottom-0 z-10 flex border-t bg-background pb-[env(safe-area-inset-bottom)] sm:sticky sm:top-0 sm:h-dvh sm:w-44 sm:flex-col sm:gap-1 sm:border-t-0 sm:border-r sm:p-4" aria-label="Main">
          <p class="mb-4 hidden px-3 text-lg font-semibold tracking-tight sm:block">lazysec</p>
          @for (l of LINKS; track l[0]) { <a [routerLink]="l[0]" routerLinkActive="!text-foreground sm:bg-muted font-medium" [routerLinkActiveOptions]="{ exact: l[0] === '/' }" ariaCurrentWhenActive="page" class="flex-auto px-1 py-3.5 text-center text-xs whitespace-nowrap text-muted-foreground hover:text-foreground sm:flex-none sm:px-3 sm:text-sm sm:rounded-lg sm:py-2 sm:text-left">{{ l[1] }}@if (l[0] === '/suspects' && suspects()) { <span class="ml-1 rounded-full bg-destructive px-1.5 py-0.5 text-[0.65rem] font-medium text-background" [attr.aria-label]="suspects() + ' to check'">{{ suspects() }}</span> }</a> }
          <button class="flex-auto px-1 py-3.5 text-xs text-muted-foreground hover:text-foreground sm:mt-auto sm:flex-none sm:px-3 sm:text-sm sm:py-2 sm:text-left" (click)="out.showModal()">Lock</button>
        </nav>
        <main class="min-w-0 flex-1 px-4 pt-[max(1rem,env(safe-area-inset-top))] pb-24 sm:p-6">
          @if (!session.connected()) { <p role="status" class="mb-4 rounded-lg bg-muted px-3 py-2 text-sm">Connecting to lazysec…</p> }
          <router-outlet />
        </main>
      </div>
      <dialog #out aria-labelledby="out-title"><h2 id="out-title" class="text-base font-medium">Lock lazysec?</h2><p class="mt-2 text-sm text-muted-foreground">Locking logs out every device and forgets the keys until somebody enters the password. Your servers keep watching.</p>
        <div class="mt-5 flex flex-wrap justify-end gap-2"><button hlmBtn variant="ghost" (click)="out.close()">Cancel</button><button hlmBtn variant="outline" (click)="out.close(); session.leave(false)">Log out here only</button><button hlmBtn (click)="out.close(); session.leave(true)">Lock</button></div></dialog>
    } @else { <app-login /> }`,
})
export class Root {
  protected session = inject(Session); protected LINKS = [['/', 'Monitor'], ['/suspects', 'Suspects'], ['/blocked', 'Blocked'], ['/address', 'Look up'], ['/servers', 'Servers']] as const; private servers = inject(Servers)
  protected suspects = computed(() => this.servers.list().reduce((n, s) => n + (s.state === 'online' ? s.suspects : 0), 0))
  constructor() { void this.session.open(); this.session.wait() }
}
