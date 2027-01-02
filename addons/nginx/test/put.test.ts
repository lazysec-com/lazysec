import { expect, test } from 'bun:test'
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { Moved, Writing } from '../src/put.ts'

const make = () => {
  const dir = mkdtempSync(join(tmpdir(), 'lazysec-put-')), [a, b, own] = ['a', 'b', 'own'].map(f => join(dir, f)) as [string, string, string]
  writeFileSync(a, 'A'); writeFileSync(b, 'B')
  const next = new Map([[a, 'A+'], [b, 'B+'], [own, 'O']]), read = new Map([[a, 'A'], [b, 'B']])
  return { a, b, own, start: () => new Writing(next, read), text: (f: string) => existsSync(f) ? readFileSync(f, 'utf8') : undefined }
}

test('everything is written, and can be taken back', () => {
  const { a, b, own, start, text } = make(), w = start()
  w.write(); expect([a, b, own].map(text)).toEqual(['A+', 'B+', 'O'])
  w.back(); expect([a, b, own].map(text)).toEqual(['A', 'B', undefined])
})
test('a file that somebody deletes at the same moment never comes back', () => {
  const one = make(); rmSync(one.b); expect(one.start).toThrow(Moved); expect(one.text(one.a)).toBe('A')
  const two = make(), w = two.start(); rmSync(two.b); expect(() => w.write()).toThrow(Moved); w.back(); expect([two.a, two.b, two.own].map(two.text)).toEqual(['A', undefined, undefined])
  const three = make(), x = three.start(); x.write(); rmSync(three.b); x.back(); expect([three.a, three.b, three.own].map(three.text)).toEqual(['A', undefined, undefined])
})
test('an edit that somebody saves at the same moment is never lost, and its line still points to something', () => {
  const one = make(), w = one.start(); writeFileSync(one.b, 'mine'); expect(() => w.write()).toThrow(Moved); w.back(); expect([one.a, one.b].map(one.text)).toEqual(['A', 'mine'])
  const two = make(), x = two.start(); x.write(); writeFileSync(two.b, 'B+ mine'); x.back(); expect([two.a, two.b, two.own].map(two.text)).toEqual(['A', 'B+ mine', 'O'])
})
