const numbers = (v: string) => /^(0|[1-9]\d{0,5})\.(0|[1-9]\d{0,5})\.(0|[1-9]\d{0,5})$/.exec(v)?.slice(1).map(Number)
export const isVersion = (v: string) => !!numbers(v)
export function newer(a: string, b: string): boolean {
  const x = numbers(a), y = numbers(b)
  if (!x || !y) throw new Error('This is not a version')
  for (const i of [0, 1, 2]) if (x[i] !== y[i]) return x[i]! > y[i]!
  return false
}
