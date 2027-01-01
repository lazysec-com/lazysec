/** Patterns from modules run on text that attackers choose, so only simple and fast ones are accepted. */
export const LONGEST = 4096

/** Turns a module pattern into a RegExp. Accepts only what Rust's regex crate also knows. */
export function pattern(source: string, whole = false): RegExp {
  let text = source, flags = ''
  if (text.startsWith('(?i)')) { flags = 'i'; text = text.slice(4) }
  const bad = (why: string): never => { throw new Error(`${why}: ${source.slice(0, 80)}`) }
  if (text.length > 1000) bad('Pattern too long')
  if (whole && !(text.startsWith('^') && text.endsWith('$') && !text.endsWith('\\$'))) bad('A pattern for a line must go from ^ to $')
  // Walk through it: groups that repeat may hold neither another repetition nor a choice.
  const open: { at: number; varies: boolean }[] = []
  let closed: { varies: boolean } | undefined
  for (let i = 0; i < text.length; i++) {
    const c = text[i]!
    let after = i + 1
    if (c === '\\') {
      if (/[1-9kpPuxcbBG]/.test(text[i + 1] ?? '')) bad('Not allowed after a backslash')
      after = ++i + 1; closed = undefined
    } else if (c === '[') {
      i++
      if (text[i] === '^') i++
      if (text[i] === ']' || text[i] === '[') bad('Put a backslash before a bracket inside brackets')
      for (; i < text.length && text[i] !== ']'; i++) { if (text[i] === '\\') i++; else if (text[i] === '[' || text.startsWith('&&', i) || text.startsWith('--', i)) bad('Not allowed inside brackets') }
      if (i >= text.length) bad('Missing ]')
      after = i + 1; closed = undefined
    } else if (c === '(') {
      const kind = /^\((\?:|\?P<[a-z_]{1,30}>|(?!\?))/.exec(text.slice(i))
      if (!kind) bad('Look-around and other special groups are not allowed')
      open.push({ at: i, varies: false })
      i += kind![0].length - 1; closed = undefined
      continue
    } else if (c === ')') {
      const group = open.pop() ?? bad('Too many )')
      closed = { varies: group.varies }
      if (group.varies) for (const o of open) o.varies = true
    } else if (c === '|') {
      for (const o of open) o.varies = true
      closed = undefined
      continue
    } else closed = undefined
    const repeat = /^(\*|\+|\?|\{([0-9]{1,4})(,([0-9]{0,4}))?\})\??/.exec(text.slice(after))
    if (!repeat) { if ('*+?'.includes(text[after] ?? 'x')) bad('Invalid repetition'); continue }
    const fixed = repeat[2] !== undefined && repeat[3] === undefined
    if (closed?.varies && repeat[1] !== '?') bad('A repeated group may only hold fixed text')
    if (!fixed && repeat[1] !== '?') for (const o of open) o.varies = true
    i = after + repeat[0].length - 1; closed = undefined
    if ('*+?{'.includes(text[i + 1] ?? 'x')) bad('Repetition of a repetition')
  }
  if (open.length) bad('Missing )')
  const made = new RegExp(text.replaceAll('(?P<', '(?<'), flags)
  const slow = slowest(made, text)
  if (slow > 50) bad(`Too slow on a hostile line (${Math.round(slow)} ms)`)
  return made
}

/** Milliseconds for the worst of many long lines made from the characters of the pattern itself. */
function slowest(made: RegExp, source: string): number {
  const plain = source.replace(/\(\?P<\w+>|\\[sSdDwW]|[()[\]{}?*+|^$\\]/g, ' ')
  const bits = new Set<string>(['a', '0', ' ', '.', '/', '"', ':', '\\', 'a ', '0.', './', 'A0', '" '])
  for (const c of plain) bits.add(c)
  for (const word of plain.split(/\s+/)) if (word && word.length < 40) { bits.add(word); bits.add(word + ' ') }
  const start = plain.trim().split(/\s{2,}/)[0] ?? ''
  let worst = 0
  // A search cannot be interrupted, so start short and double the length: a bad pattern shows itself long before it hangs.
  for (let length = 16; length <= LONGEST; length *= 2) for (const bit of bits) for (const before of ['', start + ' ']) {
    const line = (before + bit.repeat(Math.ceil(length / bit.length))).slice(0, length - 1) + '\u0001'
    let time = Infinity
    for (let i = 0; i < 2 && time > 50; i++) { const t = performance.now(); made.test(line); time = Math.min(time, performance.now() - t) }
    worst = Math.max(worst, time)
    if (worst > 50) return worst
  }
  return worst
}
