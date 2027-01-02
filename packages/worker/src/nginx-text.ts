/** What is shared by everything that reads or changes the settings of Nginx: the command nginx-log and the add-on nginx. */
import { chmodSync, chownSync, existsSync, readFileSync, realpathSync, renameSync, statSync, writeFileSync } from 'node:fs'
import { basename, dirname, join } from 'node:path'
import { run } from './system.ts'

export const NGINX = '/usr/sbin/nginx'
export const runs = () => existsSync(NGINX) && run('systemctl', 'is-active', '--quiet', 'nginx.service').ok

export type Word = { text: string; start: number; end: number }
export type Statement = { words: Word[]; end: number; block: boolean; inside: string[] }

/** Nginx's own rules for words, quotes and comments. */
export function read(text: string, file: string): Statement[] {
  const out: Statement[] = [], inside: string[] = []
  let words: Word[] = [], i = 0
  const wrong = () => new Error(`${file} could not be understood, so nothing was changed`)
  while (i < text.length) {
    const c = text[i]!
    if (/\s/.test(c)) i++
    else if (c === '#') { const end = text.indexOf('\n', i); i = end < 0 ? text.length : end }
    else if (c === ';') { if (!words.length) throw wrong(); out.push({ words, end: i, block: false, inside: [...inside] }); words = []; i++ }
    else if (c === '{') {
      if (!words.length) throw wrong()
      out.push({ words, end: i, block: true, inside: [...inside] }); i++
      if (words[0]!.text.endsWith('_by_lua_block')) for (let open = 1; open; i++) { if (i >= text.length) throw wrong(); if (text[i] === '{') open++; else if (text[i] === '}') open-- }
      else inside.push(words[0]!.text)
      words = []
    } else if (c === '}') { if (words.length || inside.pop() === undefined) throw wrong(); i++ }
    else {
      const start = i, quote = c === '"' || c === "'" ? c : ''
      let word = ''
      if (quote) i++
      for (;; i++) {
        const x = text[i]
        if (x === undefined) { if (quote) throw wrong(); break }
        if (x === '\\' && i + 1 < text.length) { const next = text[++i]!; word += `"'\\`.includes(next) ? next : `\\${next}`; continue }
        if (quote ? x === quote : /[\s;]/.test(x) || (x === '{' && text[i - 1] !== '$')) break
        word += x
      }
      if (quote) i++
      words.push({ text: word, start, end: i })
    }
  }
  if (words.length || inside.length) throw wrong()
  return out
}

/** Replaces a file in one step, and keeps its owner and rights. */
export function write(file: string, text: string) {
  const s = statSync(file), next = join(dirname(file), `.${basename(file)}.lazysec-new`)
  writeFileSync(next, text, { encoding: 'latin1', mode: 0o600 }); chownSync(next, s.uid, s.gid); chmodSync(next, s.mode & 0o7777); renameSync(next, file)
}

/** All files that Nginx reads now, under the name it uses. As bytes, so that unusual characters stay what they are. Fails if Nginx finds a mistake in them. */
export function settings(): Map<string, { real: string; text: string }> {
  const all = run(NGINX, '-T')
  if (!all.ok) throw new Error(`Nginx's own check finds a mistake in its settings. Repair that first: ${mistake(all.text) ?? 'sudo nginx -t'}`)
  return new Map([...all.text.matchAll(/^# configuration file (\/.+):$/gm)].map(m => m[1]!).filter(f => existsSync(f)).map(f => { const real = realpathSync(f); return [f, { real, text: readFileSync(real, 'latin1') }] as const }))
}
export const mistake = (text: string) => text.split('\n').find(l => /\[emerg\]/.test(l))?.slice(0, 300)
/** Why a file is left alone, or ''. Whoever else may change it could change it back, or is responsible for it. */
export function foreign(file: string): string {
  const s = statSync(file)
  return s.uid !== 0 || s.mode & 0o022 ? 'others than root may change its file' : s.nlink !== 1 ? 'its file has a second name' : ''
}
