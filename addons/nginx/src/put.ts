/** Writing several files, and taking it back. Somebody else may edit or delete one of them at the same moment: theirs counts, never ours. */
import { existsSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { write as replace } from '../../../packages/worker/src/nginx-text.ts'

/** A file is not what it was when it was read. Nothing is wrong: look again. */
export class Moved extends Error { constructor(file: string) { super(`${file} was changed by somebody else at the same moment, so lazysec left everything as it is. Try again`) } }

const now = (f: string) => existsSync(f) ? readFileSync(f, 'latin1') : undefined
/** `next`: what the files become. `read`: what the files of others were when that was worked out. Files that are not in it are the add-on's own. */
export class Writing {
  readonly old = new Map<string, string | undefined>()
  constructor(private next: Map<string, string>, private read: Map<string, string>) {
    for (const f of next.keys()) { const text = now(f); if (read.has(f) && text !== read.get(f)) throw new Moved(f); this.old.set(f, text) }
  }
  private put(f: string, text: string) { if (existsSync(f)) replace(f, text); else if (!this.read.has(f)) writeFileSync(f, text, { encoding: 'latin1', mode: 0o600 }) }
  /** The own files first: a line must never point to nothing. */
  write() {
    const all = [...this.next]
    for (const [f, text] of all.filter(([f]) => !this.read.has(f))) this.put(f, text)
    for (const [f, text] of all.filter(([f]) => this.read.has(f))) { if (now(f) !== this.old.get(f)) throw new Moved(f); this.put(f, text) }
  }
  back() {
    let theirs = false
    for (const f of this.next.keys()) if (this.read.has(f)) { const text = now(f), old = this.old.get(f)!; if (text === this.next.get(f)) this.put(f, old); else if (text !== undefined && text !== old) theirs = true }
    // A file that somebody edited after us may have our line, so what it points to must stay.
    for (const [f, old] of this.old) if (!this.read.has(f)) { if (old !== undefined) this.put(f, old); else if (!theirs) rmSync(f, { force: true }) }
  }
}
