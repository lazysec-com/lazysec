/** IP addresses as numbers. IPv4 inside IPv6 (::ffff:192.0.2.1) is the same as IPv4. */
export type Net = { v: 4 | 6; from: bigint; to: bigint }

function number(ip: string): { v: 4 | 6; n: bigint } | undefined {
  if (/^[0-9]{1,3}(\.[0-9]{1,3}){3}$/.test(ip)) {
    const parts = ip.split('.').map(Number)
    if (parts.some((p, i) => p > 255 || String(p) !== ip.split('.')[i])) return
    return { v: 4, n: parts.reduce((n, p) => n * 256n + BigInt(p), 0n) }
  }
  if (!/^[0-9a-fA-F:.]{2,45}$/.test(ip) || !ip.includes(':')) return
  const last = ip.slice(ip.lastIndexOf(':') + 1)
  if (last.includes('.')) {
    const v4 = number(last)
    if (!v4 || v4.v !== 4) return
    ip = ip.slice(0, -last.length) + (v4.n >> 16n).toString(16) + ':' + (v4.n & 0xffffn).toString(16)
  }
  const halves = ip.split('::')
  if (halves.length > 2) return
  const [a, b] = halves.map(h => h ? h.split(':') : []) as [string[], string[] | undefined]
  const missing = 8 - a.length - (b?.length ?? 0)
  if (b ? missing < 1 : missing !== 0) return
  const all = [...a, ...Array<string>(b ? missing : 0).fill('0'), ...(b ?? [])]
  if (all.some(p => !/^[0-9a-fA-F]{1,4}$/.test(p))) return
  const n = all.reduce((n, p) => n * 65536n + BigInt('0x' + p), 0n)
  return n >> 32n === 0xffffn ? { v: 4, n: n & 0xffffffffn } : { v: 6, n }
}

function write(v: 4 | 6, n: bigint): string {
  if (v === 4) return [24n, 16n, 8n, 0n].map(s => (n >> s) & 255n).join('.')
  const parts = Array.from({ length: 8 }, (_, i) => ((n >> BigInt(112 - i * 16)) & 0xffffn).toString(16))
  let best = { at: -1, length: 1 }
  for (let i = 0; i < 8; i++) { let j = i; while (j < 8 && parts[j] === '0') j++; if (j - i > best.length) best = { at: i, length: j - i } }
  return best.at < 0 ? parts.join(':') : `${parts.slice(0, best.at).join(':')}::${parts.slice(best.at + best.length).join(':')}`
}

/** One way to write each address, or undefined if it is not one. */
export function address(ip: string): string | undefined {
  const a = number(ip)
  return a && write(a.v, a.n)
}

export function network(text: string): Net | undefined {
  const [ip, size, more] = text.split('/')
  const a = number(ip!)
  if (!a || more !== undefined) return
  const bits = a.v === 4 ? 32 : 128
  if (size !== undefined && !/^[0-9]{1,3}$/.test(size)) return
  const length = size === undefined ? bits : Number(size)
  if (length > bits) return
  const span = 1n << BigInt(bits - length), from = a.n / span * span
  return { v: a.v, from, to: from + span - 1n }
}

export function inside(ip: string, nets: readonly Net[]): boolean {
  const a = number(ip)
  return !!a && nets.some(n => n.v === a.v && a.n >= n.from && a.n <= n.to)
}

/** One visitor: an IPv4 address, or the /64 that one IPv6 connection gets. */
export function visitor(ip: string): string {
  const a = number(ip)
  return !a || a.v === 4 ? ip : write(6, a.n >> 64n << 64n) + '/64'
}

/** Addresses that often belong to one owner: a /24, or a /48 of IPv6. */
export function range(ip: string): string {
  const a = number(ip.split('/')[0]!)
  return !a ? ip : a.v === 4 ? `${write(4, a.n >> 8n << 8n)}/24` : `${write(6, a.n >> 80n << 80n)}/48`
}

const nets = (...list: string[]) => list.map(n => network(n)!)
export const LOOPBACK = nets('127.0.0.0/8', '::1')
export const TAILSCALE = nets('100.64.0.0/10', 'fd7a:115c:a1e0::/48')
export const INTERNAL = nets('0.0.0.0/8', '10.0.0.0/8', '100.64.0.0/10', '127.0.0.0/8', '169.254.0.0/16', '172.16.0.0/12', '192.168.0.0/16', '224.0.0.0/3', '::/127', 'fc00::/7', 'fe80::/10', 'ff00::/8')
/** Cloudflare's own servers (cloudflare.com/ips, checked 2026-12-31): many websites and visitors share them. */
export const PROXIES = nets(
  '173.245.48.0/20', '103.21.244.0/22', '103.22.200.0/22', '103.31.4.0/22', '141.101.64.0/18', '108.162.192.0/18', '190.93.240.0/20', '188.114.96.0/20',
  '197.234.240.0/22', '198.41.128.0/17', '162.158.0.0/15', '104.16.0.0/13', '104.24.0.0/14', '172.64.0.0/13', '131.0.72.0/22',
  '2400:cb00::/32', '2606:4700::/32', '2803:f800::/32', '2405:b500::/32', '2405:8100::/32', '2a06:98c0::/29', '2c0f:f248::/32')

/** VPN addresses that many people share, so a block is short and they are never reported. */
export const SHARED = nets('104.28.0.0/16')
/** The main ranges of Google, Bing, Apple and Yandex. Asking DNS about thousands of addresses would take too long. */
export const SEARCH = nets('66.249.64.0/19', '40.77.167.0/24', '157.55.39.0/24', '207.46.13.0/24', '52.167.144.0/24', '17.0.0.0/8', '5.255.192.0/18', '77.88.0.0/18', '87.250.224.0/19', '95.108.128.0/17', '213.180.192.0/19')

export const overlap = (a: Net, b: Net) => a.v === b.v && a.from <= b.to && b.from <= a.to
