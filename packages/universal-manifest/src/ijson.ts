// RFC 7493 I-JSON ingestion: the Arrive-stage parser shared by the evaluator and
// the sealed-document code (jwe.ts), kept apart so neither imports the other.

/**
 * Reject a JSON document that carries a duplicate object member name.
 *
 * Base Section 1.6.3, verbatim:
 *
 * > *"JCS presumes I-JSON-compatible input: the JSON-LD production consumed for
 * > signing MUST be an I-JSON document [RFC 7493], and a document with
 * > duplicate member names MUST be rejected at the Arrive stage (Section 3.1.1)
 * > — parser behavior on duplicates is otherwise implementation-defined, which
 * > would make the signing input ambiguous between two conformant verifiers."*
 *
 * `JSON.parse` cannot express this rule: it collapses duplicates last-wins and
 * hands back an object whose keys are already unique, so by the time a value
 * exists the evidence is gone. The check therefore has to run over the document
 * **text**, which is why it is a separate function from every other validator
 * here and why {@link parseIJsonDocument} exists at all.
 *
 * **Why this is a rejection and not a collapse.** The rule sits underneath every
 * signature verification. Two implementations that collapse duplicates
 * differently derive different canonical bytes from the same bytes on the wire,
 * so an attacker who can get one verifier to read
 * `{"subject":"alice","subject":"mallory"}` as `alice` and another to read it as
 * `mallory` holds one signature that validates over two different meanings.
 * Rejecting is the only outcome that cannot be exploited.
 *
 * Member names are compared **after** escape decoding, so `{"	":1,"\t":2}`
 * is a duplicate — the two literals name the same member. Repeating a key across
 * sibling objects, or between nesting levels, is legitimate and accepted.
 *
 * Grammar errors are not this function's job: it scans a document that
 * `JSON.parse` has already accepted (see {@link parseIJsonDocument}). Called
 * directly on malformed text it simply declines to judge the member names it
 * cannot decode, and the caller's `JSON.parse` is what reports the syntax error.
 *
 * Added 2026-07-26 to close the third instance of a pattern already
 * closed twice: the Rust SDK core failed closed while this reference — the
 * oracle the conformance corpus scores every implementation against — was the
 * permissive side, which is the wrong way round for an oracle.
 *
 * @param text - The raw JSON document text.
 * @throws {Error} If any object in the document repeats a member name.
 */
export function assertNoDuplicateMemberNames(text: string) {
  // One frame per open container. `awaitingKey` is true only where the next
  // string literal in an object is a member name rather than a value, which is
  // what lets a value that happens to be a string be told apart from a key.
  const frames: { isObject: boolean; keys: Set<string>; awaitingKey: boolean }[] = []
  const byteOffset = (at: number) => new TextEncoder().encode(text.slice(0, at)).length

  let index = 0
  while (index < text.length) {
    const ch = text[index]

    if (ch === '"') {
      const start = index
      index += 1
      while (index < text.length) {
        if (text[index] === '\\') {
          index += 2
          continue
        }
        if (text[index] === '"') {
          index += 1
          break
        }
        index += 1
      }
      const frame = frames[frames.length - 1]
      if (frame !== undefined && frame.isObject && frame.awaitingKey) {
        let name
        try {
          name = JSON.parse(text.slice(start, index))
        } catch {
          // Undecodable literal: malformed text, which JSON.parse reports.
          frame.awaitingKey = false
          continue
        }
        if (typeof name === 'string') {
          if (frame.keys.has(name)) {
            throw new Error(
              `duplicate object member name ${JSON.stringify(name)}: a document with duplicate `
                + 'member names MUST be rejected at the Arrive stage (Base Section 1.6.3, '
                + 'RFC 7493 I-JSON) — collapsing it would make the signing input ambiguous '
                + `between two conformant verifiers (at byte ${byteOffset(start)})`
            )
          }
          frame.keys.add(name)
        }
        frame.awaitingKey = false
      }
      continue
    }

    if (ch === '{' || ch === '[') {
      frames.push({ isObject: ch === '{', keys: new Set(), awaitingKey: ch === '{' })
      index += 1
      continue
    }

    if (ch === '}' || ch === ']') {
      frames.pop()
      index += 1
      continue
    }

    if (ch === ',') {
      const frame = frames[frames.length - 1]
      if (frame !== undefined && frame.isObject) frame.awaitingKey = true
      index += 1
      continue
    }

    index += 1
  }
}

/**
 * The Arrive-stage ingestion of a JSON document (Base Section 3.1.1): parse the
 * text, and reject it if it is not I-JSON because it repeats a member name.
 *
 * This is the reference implementation's peer of the Rust core's `parse`, and
 * the entry point every caller that starts from **text** rather than from an
 * already-parsed value should use. The evaluation and validation entry points
 * here (`assertUniversalManifestV04`, `evaluateUniversalManifestV04`, …) take a
 * value, so they are structurally incapable of applying the duplicate rule; a
 * caller that reaches them via a bare `JSON.parse` has silently skipped Arrive.
 *
 * @param text - The raw JSON document text.
 * @returns The parsed value.
 * @throws {Error} On a JSON syntax error, a duplicate member name, a lone surrogate, or a number outside the double range.
 */
export function parseIJsonDocument(text: string): unknown {
  const value = JSON.parse(text)
  assertNoDuplicateMemberNames(text)
  assertIJsonValues(value)
  return value
}

const LONE_SURROGATE = /[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/

/**
 * RFC 7493 I-JSON: no string or member name may hold a lone surrogate, escaped or raw, and no number may
 * fall outside the IEEE 754 double range. `JSON.parse` keeps the first and turns the second into Infinity.
 * The walk is iterative, so a deep document cannot exhaust the stack.
 */
function assertIJsonValues(root: unknown): void {
  const stack: unknown[] = [root]
  while (stack.length > 0) {
    const item = stack.pop()
    if (typeof item === 'string') {
      if (LONE_SURROGATE.test(item)) throw new Error('I-JSON: a string holds a lone surrogate')
    } else if (typeof item === 'number') {
      if (!Number.isFinite(item)) throw new Error('I-JSON: a number is outside the IEEE 754 double range')
    } else if (Array.isArray(item)) {
      for (const child of item) stack.push(child)
    } else if (item && typeof item === 'object') {
      for (const [name, child] of Object.entries(item)) {
        if (LONE_SURROGATE.test(name)) throw new Error('I-JSON: a member name holds a lone surrogate')
        stack.push(child)
      }
    }
  }
}
