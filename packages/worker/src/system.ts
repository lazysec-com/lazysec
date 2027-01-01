/** What the commands of the owner use, as root. Programs get a list of arguments, never a shell. */
export function run(...command: string[]): { ok: boolean; text: string } {
  const p = Bun.spawnSync(command, { stdin: 'ignore', stdout: 'pipe', stderr: 'pipe', env: { PATH: '/usr/sbin:/usr/bin:/sbin:/bin', LC_ALL: 'C' } })
  return { ok: p.exitCode === 0, text: (p.stdout.toString() + p.stderr.toString()).trim() }
}
export function must(...command: string[]) { const r = run(...command); if (!r.ok) throw new Error(`${command.slice(0, 3).join(' ')}: ${r.text.split('\n')[0]?.slice(0, 200)}`); return r.text }
export function needRoot() { if (process.getuid?.() !== 0) throw new Error('Run this with sudo') }
export function yes(question: string, normal = true): boolean {
  for (;;) {
    const a = (prompt(`${question} ${normal ? '[Y/n]' : '[y/N]'}`) ?? '').trim().toLowerCase()
    if (a === '') return normal
    if (['y', 'yes'].includes(a)) return true
    if (['n', 'no'].includes(a)) return false
  }
}
