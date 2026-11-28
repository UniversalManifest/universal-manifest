// RFC 8785 JCS. The function body is a verbatim copy of canonicalizeJson in
// packages/universal-manifest/src/index.ts; test/pins.test.mjs checks that the two stay equal.
export function canonicalizeJson(value: unknown): string {
  if (value === null) return 'null'

  // RFC 8259 Section 7 and Section 8.1: JSON exchanged between systems is
  // encoded as UTF-8, and a string containing an unpaired UTF-16 surrogate has
  // no UTF-8 encoding at all. A JCS canonicalizer must not manufacture
  // canonical text for a value that cannot be transmitted intact, so reject a
  // lone surrogate in a key or a string value here rather than emit a \udXXX
  // escape (which JSON.stringify would otherwise do). A well-formed surrogate
  // pair is accepted and canonicalizes to the literal astral character.
  const requireWellFormedString = (text: string) => {
    for (let i = 0; i < text.length; i += 1) {
      const unit = text.charCodeAt(i)
      if (unit >= 0xd800 && unit <= 0xdbff) {
        const next = text.charCodeAt(i + 1)
        if (!(next >= 0xdc00 && next <= 0xdfff)) {
          throw new Error(
            'cannot canonicalize a string containing an unpaired high surrogate: it has no UTF-8 encoding (RFC 8259 Section 7)'
          )
        }
        i += 1
      } else if (unit >= 0xdc00 && unit <= 0xdfff) {
        throw new Error(
          'cannot canonicalize a string containing an unpaired low surrogate: it has no UTF-8 encoding (RFC 8259 Section 7)'
        )
      }
    }
  }

  if (typeof value === 'number') {
    // RFC 8785 Section 3.2.2.3: occurrences of NaN or Infinity MUST cause a
    // compliant JCS implementation to terminate with an error. JSON.stringify
    // would silently rewrite them to `null`, so the document that gets signed
    // would differ from the one on the wire; refuse instead.
    if (!Number.isFinite(value)) {
      throw new Error(
        'cannot canonicalize a non-finite number (NaN or Infinity): it has no JSON representation (RFC 8785 Section 3.2.2.3)'
      )
    }
    return JSON.stringify(value)
  }

  if (typeof value === 'string') {
    requireWellFormedString(value)
    return JSON.stringify(value)
  }

  if (typeof value === 'boolean') {
    return JSON.stringify(value)
  }

  if (Array.isArray(value)) {
    return `[${value.map((item) => canonicalizeJson(item)).join(',')}]`
  }

  if (typeof value !== 'object') {
    return JSON.stringify(value)
  }

  const obj = value as Record<string, unknown>
  const keys = Object.keys(obj)
    .filter((key) => obj[key] !== undefined)
    .sort((a, b) => (a < b ? -1 : a > b ? 1 : 0))

  return `{${keys
    .map((key) => {
      requireWellFormedString(key)
      return `${JSON.stringify(key)}:${canonicalizeJson(obj[key])}`
    })
    .join(',')}}`
}
