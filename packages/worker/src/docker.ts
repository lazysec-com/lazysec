/**
 * Logs of Docker containers, in two halves. Docker's socket is as good as root, so only the helper gets it: a service of
 * its own that can list running containers and pass on their logs, nothing else. The worker, which reads what attackers
 * wrote, asks the helper and never sees the socket.
 */
import { chmodSync, existsSync, rmSync } from 'node:fs'
import type { Module } from './modules.ts'

export const DOCKER = '/run/docker.sock', HELPER = '/run/lazysec-docker/logs.sock'
/** `module`: the label lazysec.module, for an image whose name does not say what runs in it. */
export type Container = { id: string; name: string; image: string; module: string }

const ID = /^[0-9a-f]{64}$/, SINCE = /^[0-9]{1,11}(\.[0-9]{9})?$/, MOST = 500, LARGEST = 20_000_000
const text = (v: unknown, most: number) => typeof v === 'string' ? v.replace(/\p{C}/gu, '').slice(0, most) : ''

async function json(url: string, unix: string): Promise<unknown> {
  const r = await fetch(url, { unix, signal: AbortSignal.timeout(10000) }), parts: Uint8Array[] = []
  if (!r.ok) throw new Error(`Docker answered ${r.status}`)
  let size = 0
  for await (const p of r.body ?? []) { if ((size += p.length) > LARGEST) throw new Error('Docker sent too much'); parts.push(p) }
  return JSON.parse(Buffer.concat(parts).toString())
}
/** Only these fields leave the helper. Docker also gives commands and labels, which can hold passwords. */
function containers(list: unknown): Container[] {
  if (!Array.isArray(list)) return []
  return list.slice(0, MOST).map((c: Record<string, any>) => ({ id: text(c?.Id ?? c?.id, 64), name: text(c?.Names?.[0] ?? c?.name, 100).replace(/^\//, ''), image: text(c?.Image ?? c?.image, 300), module: text(c?.Labels?.['lazysec.module'] ?? c?.module, 60) }))
    .filter(c => ID.test(c.id) && /^[A-Za-z0-9][A-Za-z0-9_.-]*$/.test(c.name))
}

/** The helper. Two questions are possible; what goes to Docker is made here, never taken over from the one who asks. */
export function serveLogs(docker = DOCKER, socket = HELPER) {
  rmSync(socket, { force: true })
  let open = 0
  const server = Bun.serve({
    unix: socket, maxRequestBodySize: 0,
    async fetch(request, server) {
      const url = new URL(request.url), id = url.searchParams.get('id') ?? '', since = url.searchParams.get('since') ?? ''
      if (request.method !== 'GET') return new Response(null, { status: 405 })
      try {
        if (url.pathname === '/containers') return Response.json(containers(await json('http://docker/containers/json', docker)))
        if (url.pathname !== '/logs') return new Response(null, { status: 404 })
        if (!ID.test(id) || !SINCE.test(since)) return new Response(null, { status: 400 })
        if (open >= MOST) return new Response(null, { status: 429 })
        server.timeout(request, 0)
        const stop = new AbortController(), answer = await fetch(`http://docker/containers/${id}/logs?follow=1&stdout=1&stderr=1&timestamps=1&since=${since}`, { unix: docker, signal: AbortSignal.any([stop.signal, request.signal]), timeout: false } as RequestInit)
        if (!answer.ok || !answer.body) { stop.abort(); return new Response(null, { status: answer.status === 404 ? 404 : 502 }) }
        const from = answer.body
        open++
        return new Response((async function* () {
          // First something empty: otherwise a quiet container looks like a helper that does not answer.
          try { yield new Uint8Array([10]); for await (const p of from as unknown as AsyncIterable<Uint8Array>) yield p } catch { /* one of both sides stopped */ } finally { open--; stop.abort() }
        })() as unknown as ReadableStream)
      } catch { return new Response(null, { status: 502 }) }
    },
  })
  chmodSync(socket, 0o660)
  return server
}

/** What the worker asks. */
export const listContainers = async (helper = HELPER) => containers(await json('http://helper/containers', helper))
export async function followLogs(id: string, since: string, signal: AbortSignal, helper = HELPER): Promise<AsyncIterable<Uint8Array>> {
  const r = await fetch(`http://helper/logs?id=${id}&since=${since}`, { unix: helper, signal, timeout: false } as RequestInit)
  if (!r.ok || !r.body) throw new Error(r.status === 404 ? 'the container is gone' : `the helper answered ${r.status}`)
  return r.body as unknown as AsyncIterable<Uint8Array>
}

/** "docker.io/library/nginx:1.29@sha256:..." is "nginx". */
export const imageName = (image: string) => image.replace(/@sha256:.*$/, '').replace(/:[^:/]*$/, '').replace(/^(index\.)?docker\.io\//, '').replace(/^library\//, '')
/**
 * The label decides if there is one, also to say that no module fits: lazysec.module=none
 * Only modules made for containers: what a container writes must not count as a login of this server.
 */
export const fits = (m: Module, c: Container) => m.sources.some(s => s.type === 'docker' && (c.module ? c.module === m.name : s.images.includes(imageName(c.image))))

const LONGEST = 65536
/** Puts lines together. Docker sends stdout and stderr mixed, in pieces with a header of 8 bytes, unless the container has a terminal. */
export class Lines {
  private rest = Buffer.alloc(0)
  private framed: boolean | undefined
  private streams = new Map<number, { text: Buffer[]; size: number }>()
  /** Every line begins with its time, which Docker adds. */
  add(part: Uint8Array): { time: string; text: string }[] {
    const out: { time: string; text: string }[] = []
    let data = Buffer.concat([this.rest, part])
    if (this.framed === undefined) {
      while (data[0] === 10) data = data.subarray(1)
      if (!data.length) return out
      this.framed = data[0]! <= 2 // a time begins with a digit
    }
    if (!this.framed) { this.take(1, data, out); this.rest = Buffer.alloc(0); return out }
    let at = 0
    while (data.length - at >= 8) {
      const size = data.readUInt32BE(at + 4), stream = data[at]!
      if (stream > 2 || size > 10_000_000) throw new Error('Docker sent something unknown')
      if (data.length - at - 8 < size) break
      this.take(stream, data.subarray(at + 8, at + 8 + size), out); at += 8 + size
    }
    this.rest = Buffer.from(data.subarray(at))
    return out
  }
  private take(stream: number, data: Buffer, out: { time: string; text: string }[]) {
    let s = this.streams.get(stream)
    if (!s) this.streams.set(stream, s = { text: [], size: 0 })
    for (let from = 0; from < data.length;) {
      const end = data.indexOf(10, from), piece = data.subarray(from, end < 0 ? data.length : end)
      // A line without an end: keep its start only. It must not fill the memory.
      if (s.size < LONGEST && piece.length) { const keep = Buffer.from(piece.subarray(0, LONGEST - s.size)); s.text.push(keep); s.size += keep.length }
      if (end < 0) return
      const m = /^([0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9:]{8}\.[0-9]{9}Z) (.*?)\r?$/s.exec(Buffer.concat(s.text).toString('utf8'))
      if (m) out.push({ time: m[1]!, text: m[2]! })
      s.text = []; s.size = 0; from = end + 1
    }
  }
}
/** "2027-01-01T10:00:00.123456789Z" as Docker wants it back. */
export const since = (time: string) => `${Math.floor(Date.parse(time) / 1000)}.${time.slice(20, 29)}`
export const hasDocker = () => existsSync(DOCKER)
