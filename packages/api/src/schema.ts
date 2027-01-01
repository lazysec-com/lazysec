/** A small part of JSON Schema: enough to check requests and to describe them in OpenAPI. */
export type Schema =
  | { type: 'string'; pattern?: string; enum?: readonly string[]; maxLength?: number; description?: string }
  | { type: 'integer'; minimum?: number; maximum?: number; description?: string }
  | { type: 'boolean'; description?: string }
  | { type: 'array'; items: Schema; description?: string }
  | { type: 'object'; properties: Record<string, Schema>; required?: readonly string[]; additionalProperties?: boolean; description?: string }

/** The first problem found, or undefined. Unknown fields are ignored, so newer interfaces keep working. */
export function problem(schema: Schema, value: unknown, name = 'body'): string | undefined {
  switch (schema.type) {
    case 'string':
      if (typeof value !== 'string') return `${name} must be text`
      if (value.length > (schema.maxLength ?? 200)) return `${name} is too long`
      if (/\p{C}/u.test(value)) return `${name} contains invisible characters`
      if (schema.enum && !schema.enum.includes(value)) return `${name} must be one of: ${schema.enum.join(', ')}`
      if (schema.pattern && !new RegExp(schema.pattern).test(value)) return `${name} is not valid`
      return
    case 'integer':
      if (typeof value !== 'number' || !Number.isSafeInteger(value)) return `${name} must be a whole number`
      if (value < (schema.minimum ?? 0) || value > (schema.maximum ?? Number.MAX_SAFE_INTEGER)) return `${name} must be between ${schema.minimum ?? 0} and ${schema.maximum}`
      return
    case 'boolean':
      return typeof value === 'boolean' ? undefined : `${name} must be true or false`
    case 'array':
      if (!Array.isArray(value)) return `${name} must be a list`
      for (const [i, v] of value.entries()) { const p = problem(schema.items, v, `${name}[${i}]`); if (p) return p }
      return
    case 'object': {
      if (typeof value !== 'object' || value === null || Array.isArray(value)) return `${name} must be an object`
      const given = value as Record<string, unknown>
      for (const r of schema.required ?? []) if (!Object.hasOwn(given, r)) return `${r} is missing`
      for (const [k, s] of Object.entries(schema.properties)) if (Object.hasOwn(given, k)) { const p = problem(s, given[k], k); if (p) return p }
    }
  }
}
