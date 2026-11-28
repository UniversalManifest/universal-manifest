// base58btc (Bitcoin alphabet), for did:key multibase values. Decoding refuses any character outside the alphabet.
const ALPHABET = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz'

export function base58btcEncode(bytes: Uint8Array): string {
  let n = 0n
  for (const b of bytes) n = n * 256n + BigInt(b)
  let out = ''
  while (n > 0n) { out = ALPHABET[Number(n % 58n)] + out; n /= 58n }
  for (const b of bytes) { if (b !== 0) break; out = '1' + out }
  return out
}

export function base58btcDecode(text: string): Uint8Array {
  if (text.length === 0) throw new Error('BASE58_EMPTY')
  let n = 0n
  for (const ch of text) {
    const v = ALPHABET.indexOf(ch)
    if (v < 0) throw new Error('BASE58_CHARACTER')
    n = n * 58n + BigInt(v)
  }
  const body: number[] = []
  while (n > 0n) { body.unshift(Number(n % 256n)); n /= 256n }
  let zeros = 0
  for (const ch of text) { if (ch !== '1') break; zeros++ }
  return Uint8Array.from([...new Array(zeros).fill(0), ...body])
}

// The multibase form a did:key carries: 'z' then base58btc.
export const base58btc = {
  encode: (bytes: Uint8Array) => 'z' + base58btcEncode(bytes),
  decode: (text: string) => {
    if (!text.startsWith('z')) throw new Error('MULTIBASE_PREFIX')
    return base58btcDecode(text.slice(1))
  },
}
