/** One text with everything the interface needs to reach a server. It holds the key, so it is as secret as the key. */
export type Invite = { name: string; address: string; port: number; key: string }

export const NAME = /^[A-Za-z0-9][A-Za-z0-9._-]{0,59}$/, KEY = /^lzs_[A-Za-z0-9_-]{43}$/
/** 100.64.0.0/10, the addresses of Tailscale. */
export const isTailscale = (ip: string) => { const m = /^100\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(ip); return !!m && m.slice(1).every(p => String(Number(p)) === p && Number(p) < 256) && Number(m[1]) >= 64 && Number(m[1]) < 128 }

/** The first problem, or undefined. Only Tailscale and this computer: anywhere else the key would travel unprotected. */
export function inviteProblem(i: Record<string, unknown>): string | undefined {
  if (typeof i.name !== 'string' || !NAME.test(i.name)) return 'The name may have letters, numbers, dots and dashes, at most 60'
  if (typeof i.address !== 'string' || !(i.address === '127.0.0.1' || isTailscale(i.address))) return 'The address must be a Tailscale address, such as 100.64.0.1'
  if (!Number.isInteger(i.port) || (i.port as number) < 1024 || (i.port as number) > 65535) return 'The port must be between 1024 and 65535'
  if (typeof i.key !== 'string' || !KEY.test(i.key)) return 'The key is not complete. It starts with lzs_ and has 47 characters'
}
export const writeInvite = (i: Invite) => 'lzc_' + btoa(JSON.stringify([1, i.name, i.address, i.port, i.key])).replaceAll('+', '-').replaceAll('/', '_').replaceAll('=', '')
export function readInvite(text: string): Invite | string {
  const given = /^lzc_([A-Za-z0-9_-]{20,400})$/.exec(text.replace(/\s/g, ''))?.[1]
  let list: unknown
  try { list = given && JSON.parse(atob(given.replaceAll('-', '+').replaceAll('_', '/'))) } catch {}
  if (!Array.isArray(list)) return 'This is not a complete connection text. It starts with lzc_'
  if (list[0] !== 1) return 'This text comes from a newer worker. Update lazysec first'
  const invite = { name: list[1], address: list[2], port: list[3], key: list[4] }
  return inviteProblem(invite) ?? invite
}
