import { computed, effect, inject } from '@angular/core'
import { patchState, signalStore, withComputed, withHooks, withMethods, withState } from '@ngrx/signals'
import { get, live, Refused, send, session, type Answer, type Each, type Lists, type Range, type Rule, type Seen, type Start, type State, type Suspect } from './api.ts'

const MOST = 500
export const say = (e: unknown) => e instanceof Error ? e.message : 'Something went wrong'

/** After an update the open page is an old one: load it again, but never twice for the same build. */
const own = [...document.querySelectorAll('script[src], link[rel=stylesheet]')].map(e => (e.getAttribute('src') ?? e.getAttribute('href'))!.split('/').pop()!).filter(f => /^(main|styles)-/.test(f)).sort().join(' ')
const fresh = (page: string) => { try { if (page && page !== own && sessionStorage.getItem('lazysec-page') !== page) { sessionStorage.setItem('lazysec-page', page); location.reload() } } catch {} }

export const Servers = signalStore({ providedIn: 'root' },
  withState({ list: [] as State[] }),
  withComputed(s => ({ names: computed(() => new Map(s.list().map(x => [x.id, x.name]))), sorted: computed(() => s.list().toSorted((a, b) => a.name.localeCompare(b.name))) })),
  withMethods(s => ({
    all: (list: State[]) => patchState(s, { list }),
    put: (x: State) => patchState(s, { list: [...s.list().filter(y => y.id !== x.id), x] }),
    drop: (id: string) => patchState(s, { list: s.list().filter(x => x.id !== id) }),
    can: (id: string, what: string) => s.list().find(x => x.id === id)?.can.includes(what) ?? false,
  })))

/** What the rules of each server mean, in its own words: servers can have different modules and versions. */
export const Meanings = signalStore({ providedIn: 'root' },
  withState({ rules: {} as Record<string, Record<string, Rule>> }),
  withMethods(s => ({
    /** After a change in what a server has. */
    async load(id: string) { try { const list = await get<Rule[]>(`/api/servers/${id}/rules`); patchState(s, { rules: { ...s.rules(), [id]: Object.fromEntries(list.map(r => [r.id, r])) } }) } catch {} },
    /** The clearest first: what may block says more than what is only watched. */
    of(e: Seen): string[] {
      const known = s.rules()[e.server] ?? {}, sure = (id: string) => known[id]?.original === 'block' ? 0 : 1
      return e.rules.toSorted((a, b) => sure(a) - sure(b)).map(id => known[id]?.explain || id)
    },
  })),
  withHooks((s, servers = inject(Servers)) => {
    const have = new Map<string, string>()
    return { onInit() { effect(() => { for (const x of servers.list()) if (x.state !== 'online') have.delete(x.id); else if (have.get(x.id) !== x.worker) { have.set(x.id, x.worker); void s.load(x.id) } }) } }
  }))

export const Events = signalStore({ providedIn: 'root' },
  withState({ list: [] as Seen[], held: undefined as Seen[] | undefined }),
  withComputed(s => ({ shown: computed(() => s.held() ?? s.list()), waiting: computed(() => { const h = s.held(); return h ? s.list().filter(e => !h.includes(e)).length : 0 }) })),
  withMethods(s => ({
    all: (list: Seen[]) => patchState(s, { list: list.toReversed(), held: undefined }),
    add: (news: Seen[]) => patchState(s, { list: [...news.toReversed(), ...s.list()].slice(0, MOST) }),
    drop: (id: string) => patchState(s, { list: s.list().filter(e => e.server !== id), held: s.held()?.filter(e => e.server !== id) }),
    hold: (on: boolean) => patchState(s, { held: on ? s.list() : undefined }),
  })))

export const Blocks = signalStore({ providedIn: 'root' },
  withState({ lists: [] as Lists, what: 'blocks' as 'blocks' | 'decisions', loading: false, text: '' }),
  withMethods(s => ({
    async load(what = s.what()) {
      patchState(s, { what, loading: true, ...(what === s.what() ? {} : { lists: [] }) })
      try { const lists = await get<Lists>(`/api/${what}`); if (s.what() === what) patchState(s, { lists, text: '' }) } catch (e) { patchState(s, { text: say(e) }) } finally { patchState(s, { loading: false }) }
    },
    block: (ip: string, hours: number, forever: boolean, reason: string, servers: string[]) => send<Answer[]>('/api/block', { ip, hours, forever, reason, servers }),
    unblock: (ip: string, servers: string[]) => send<Answer[]>('/api/unblock', { ip, servers }),
  })))

export const Suspected = signalStore({ providedIn: 'root' },
  withState({ lists: [] as Each<Suspect>, loading: false, text: '' }),
  withMethods(s => {
    const load = async () => { patchState(s, { loading: true }); try { patchState(s, { lists: await get<Each<Suspect>>('/api/suspects'), text: '' }) } catch (e) { patchState(s, { text: say(e) }) } finally { patchState(s, { loading: false }) } }
    return { load, async checked(server: string, ip: string) { try { await send(`/api/servers/${server}/checked`, { ip }); await load() } catch (e) { patchState(s, { text: say(e) }) } } }
  }))

export const Ranges = signalStore({ providedIn: 'root' },
  withState({ lists: [] as Each<Range>, loading: false, text: '' }),
  withMethods(s => {
    const load = async () => { patchState(s, { loading: true }); try { patchState(s, { lists: await get<Each<Range>>('/api/ranges'), text: '' }) } catch (e) { patchState(s, { text: say(e) }) } finally { patchState(s, { loading: false }) } }
    return { load, async end(server: string, id: number) { try { await send(`/api/servers/${server}/endrange`, { id }); await load() } catch (e) { patchState(s, { text: say(e) }) } } }
  }))

/** Which of the addresses on the screen are blocked or allowed, on each server. */
export const Standing = signalStore({ providedIn: 'root' },
  withState({ known: {} as Record<string, Record<string, string>> }),
  withMethods(s => ({ async ask(ips: string[]) { try { patchState(s, { known: ips.length ? await send<Record<string, Record<string, string>>>('/api/standing', { ips }) : {} }) } catch { /* the next time */ } } })))

export const Session = signalStore({ providedIn: 'root' },
  withState({ start: undefined as Start | undefined, in: false, connected: false, text: '' }),
  withMethods((s, servers = inject(Servers), events = inject(Events)) => {
    let stop: AbortController | undefined
    const leave = () => { stop?.abort(); session.set(''); servers.all([]); events.all([]); patchState(s, { in: false, connected: false }) }
    const look = async () => { try { const start = await get<Start>('/api/state'); fresh(start.page); patchState(s, { start, text: '' }); return start } catch (e) { patchState(s, { text: say(e) }); return undefined } }
    const follow = async () => {
      stop?.abort(); const mine = stop = new AbortController()
      for (let wait = 500; !mine.signal.aborted; wait = Math.min(wait * 2, 15000)) {
        // Many events in one moment are shown together, so an attack does not freeze the page.
        let news: Seen[] = [], planned: ReturnType<typeof setTimeout> | undefined
        try {
          await live(n => {
            if (n.type === 'start') { fresh(n.page); servers.all(n.servers); events.all(n.events); patchState(s, { connected: true }); wait = 500 }
            else if (n.type === 'event') { news.push(n.event); planned ??= setTimeout(() => { events.add(news); news = []; planned = undefined }, 200) }
            else if (n.type === 'server') servers.put(n.server)
            else if (n.type === 'page') fresh(n.page)
            else if (n.type === 'removed') { servers.drop(n.id); events.drop(n.id) }
          }, mine.signal)
        } catch (e) { if (mine.signal.aborted) return; if (e instanceof Refused && e.status === 401) { leave(); await look(); return } } finally { clearTimeout(planned) }
        if (mine.signal.aborted) return
        patchState(s, { connected: false })
        await new Promise(r => setTimeout(r, wait))
      }
    }
    return {
      /** The login page has no live connection, so it asks now and then. */
      wait() { setInterval(() => { if (!s.in() && !document.hidden) void look() }, 3000) },
      async open() { const start = await look(); if (start?.session) { patchState(s, { in: true }); void follow() } },
      async enter(password: string) {
        const { token } = await send<{ token: string }>(s.start()?.new ? '/api/setup' : '/api/login', { password })
        session.set(token); patchState(s, { in: true }); void look(); void follow()
      },
      async reset() { await send('/api/reset', { confirm: 'remove all servers' }); leave(); await look() },
      async leave(all: boolean) { try { await send(all ? '/api/lock' : '/api/logout') } catch {} leave(); await look() },
    }
  }))
