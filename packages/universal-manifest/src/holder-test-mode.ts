// Holder test mode (CONFORMANCE item 16). TEST BUILDS ONLY: this entry point is not exported from the package index or
// from the package's `exports` map, and production code never imports it.
//
// The harness supplies the random source and the holder's pins, and writes the draw log itself: the holder asks the
// source for bytes and never sees the log. Each step of a script gets its own seeded stream, so matched worlds that
// take different paths at one step draw the same bytes at the next. Values derived from draws (CONFORMANCE item 16):
// handles, fresh `@id`s, creation `facetRef`s, stable write targets, content-encryption keys and `iv`s are raw draws;
// an ephemeral P-256 key is FIPS 186-5 Appendix A.2.2 (`generateP256SecretKeyFips186A22`); an ML-KEM-768
// encapsulation uses one 32-byte draw as `m`; Ed25519 signatures need no draw; this holder makes no ES256 or ML-DSA-65
// signature. Exempt values: none (no hardware key store). A harness may turn on one leak switch, which makes the test
// holder plant one named leak of the WO-0774 design E-14; a run with a switch on is never a conformance result. The
// leaks live only here, in a subclass that this module alone constructs. Its base class is the holder's test variant
// (`holder-test-mode.holder.js`), which `scripts/build-holder-variants.mjs` builds from the same source as the
// production holder (`holder-v06.js`); only the test variant has the extension points that the subclass overrides, and
// it does not refuse the test route. The production holder refuses a route with a test name. The test holder runs on
// the test route (`HOLDER_TEST_DEPLOYMENT_V06` and `HOLDER_TEST_EXCHANGE_V06`) and checks writes under the test write
// signing input of CONFORMANCE Section 5.6; both exist only here and in Rust `holder::test_mode`. The same procedure and
// bytes as Rust `holder::test_mode`.

import { createHash } from 'node:crypto'
import { gcm } from '@noble/ciphers/aes.js'
import { HOLDER_CHECKS_V06, HOLDER_INSPECT_V06, manifestSigningInputV06, pinPublic, presentationProofPayloadV06, UmHolderV06,
  type Decision as HolderDecision, type Item as HolderItem, type Mint as HolderMint, type UmHolderConfigV06, type UmHolderExchangeRouteV06,
  type UmHolderItemV06, type UmHolderPartyPolicyV06, type UmHolderRouteV06, type UmHolderSignerV06, type UmHolderStepV06,
  type UmHolderWriteRouteV06 } from './holder-test-mode.holder.js'
import { bilateralChallengeSigningInputV06, canonicalizeJcsV06, parseIJsonDocument, pinnedKeyRecordDigestV06 } from './index.js'
import { encryptJweHybridV06, generateP256SecretKeyFips186A22, sealDocumentV06, type JweRecipientPublicHybridV06 } from './jwe.js'
import { exchangeFrameBodyV06, FACET_HANDLE_PREFIX_V06, pinnedKeyRecordDigestV06 as recordDigestV06, pinnedSignatureVerifiesV06, pinnedWriteSigningInputV06,
  profileSignatureVerifiesV06, sealedFacetDescriptorSigningInputV06, type UmPinV06 } from './pinned-v06.js'

type Obj = Record<string, unknown>

/**
 * The holder test route's declarations, for the test holder, the harness and the fixture generator: signing domains,
 * message types and the fixed responses. The package index does not export them, and no production file holds them.
 */
export const HOLDER_TEST_DEPLOYMENT_V06 = {
  requestDomain: 'um:test-holder-request:v1',
  requestType: 'um:test-holder-request',
  /** The request hash rule (Base Section 3.1.3.1): base64url SHA-256 of the JCS bytes of the signed request. */
  requestHash: 'jcs-sha256',
  writeType: 'um:test-holder-write',
  /** A request inside an EXT-OPT Section O4 bilateral session: the challenge with the initiator's response, and the request. */
  sessionType: 'um:test-holder-session',
  /** A fetch of a stored manifest instance, signed under the fetch domain; unsigned when the requester is anonymous. */
  fetchDomain: 'um:test-holder-fetch:v1',
  fetchType: 'um:test-store-fetch',
  /** The one fixed refusal (Base Section 2.6): every message from an unpaired party, and a refused request. */
  refusal: { responseType: 'um:test-holder-refusal' },
  /** The fixed write refusal (Base Section 3.1.3.1, "Writes"), sealed to the sender's pin. */
  writeRefused: { responseType: 'um:test-holder-write-response', status: 'consent-missing' },
  writeCommitted: { responseType: 'um:test-holder-write-response', status: 'written' },
} as const

const testDigest = (label: string) => createHash('sha256').update(label, 'utf8').digest('base64url')

/**
 * The EXT-EX side of the holder test route (Base Section 3.1.3.1, Requested items and Delivery after an EXT-EX request;
 * EXT-EX EX.2 and EX.5): the values of the test holder's sender authority record. Each `query` entry names one item kind.
 */
export const HOLDER_TEST_EXCHANGE_V06 = {
  authorizationMethod: { id: 'um:test:holder-authorization', version: '1', parametersDigest: testDigest('um:test-holder-exchange:authorization') },
  trustPolicy: { ref: 'um:test:holder-trust-policy', version: '1', digest: testDigest('um:test-holder-exchange:trust-policy') },
  relationship: 'um:test:holder-of-subject',
  currentness: { sourceRef: 'um:test:holder-source', lineageRef: 'um:test:holder-lineage', version: '1' },
} as const satisfies UmHolderExchangeRouteV06

/** The test route as the holder's route setting. The same values as Rust `test_mode::test_route`. */
const TEST_ROUTE: UmHolderRouteV06 = { ...HOLDER_TEST_DEPLOYMENT_V06, exchange: HOLDER_TEST_EXCHANGE_V06 }

const DRAW_DOMAIN = 'um:holder-test-mode:v1'
/** CONFORMANCE Section 5.6, "Test write signing input": the domain octets, then one LF, then JCS of these six members. */
const TEST_WRITE_DOMAIN = 'um:test-write:v1'
const TEST_WRITE_MEMBERS = ['target', 'operation', 'purpose', 'nonce', 'content', 'holder'] as const
/** The check that each write step under the test write route reports. The same id as Rust `test_mode::TEST_WRITE_CHECK`. */
export const HOLDER_TEST_WRITE_CHECK_V06 = 'conformance/5.6/test-write-signing-input'

/**
 * The test write signing input (CONFORMANCE Section 5.6): the 16 octets of `um:test-write:v1`, one LF octet, then the JCS
 * bytes of `{target, operation, purpose, nonce, content, holder}` taken from the write. Undefined when a member is
 * missing. A test-only input, not a wire format; no deployment uses it outside conformance testing.
 */
export function testWriteSigningInputV06(write: unknown): Uint8Array | undefined {
  if (!isObj(write) || !TEST_WRITE_MEMBERS.every((member) => Object.hasOwn(write, member))) return undefined
  const signed = Object.fromEntries(TEST_WRITE_MEMBERS.map((member) => [member, write[member]]))
  return new Uint8Array(Buffer.concat([Buffer.from(TEST_WRITE_DOMAIN, 'utf8'), Buffer.from([0x0a]), Buffer.from(canonicalizeJcsV06(signed), 'utf8')]))
}

/**
 * The test holder's write route. A write verifies only when it carries no member other than `messageType`, the six
 * signed members and `signature`, its `nonce` is canonical unpadded base64url of at least 16 octets, and its signature
 * verifies over the test write signing input under the pin recorded with the value. The same rules as Rust
 * `test_mode::TEST_WRITE_ROUTE`.
 */
const TEST_WRITE_ROUTE: UmHolderWriteRouteV06 = {
  input: testWriteSigningInputV06,
  verifies: (write, recordDigest, pins) => {
    if (Object.keys(write).some((key) => key !== 'messageType' && key !== 'signature' && !(TEST_WRITE_MEMBERS as readonly string[]).includes(key))) return false
    const nonce = write.nonce
    if (typeof nonce !== 'string' || !/^[A-Za-z0-9_-]*$/.test(nonce)) return false
    const octets = Buffer.from(nonce, 'base64url')
    if (octets.toString('base64url') !== nonce || octets.length < 16) return false
    const input = testWriteSigningInputV06(write)
    return input !== undefined && pinnedSignatureVerifiesV06(write.signature, input, recordDigest, pins, canonicalizeJcsV06)
  },
  checks: [HOLDER_TEST_WRITE_CHECK_V06],
}

/**
 * The leak switches of the holder core (CONFORMANCE item 16): one per planted leak of the WO-0774 design E-14 whose
 * behaviour the holder core has. Each is off unless a harness names it, and a run with a switch on is never a
 * conformance result. The same list as Rust `holder::test_mode::LEAK_SWITCHES`.
 */
export const HOLDER_LEAK_SWITCHES_V06 = ['L8', 'L12', 'L13', 'L16', 'L17', 'L21', 'L23', 'L24', 'L25', 'L26', 'L28', 'L29', 'L30', 'L31'] as const

/**
 * The test holder. The holder core has no leak switch: this class, which only this module defines and constructs,
 * overrides the extension points of the holder's test variant so that a switch that is on makes the holder emit its
 * named planted leak. With every switch off, each override gives the core's own result (`core()`). The resolver records
 * are the harness resolver's: only the leaks that resolve a key read them.
 */
class TestHolderV06 extends UmHolderV06 {
  /** Planted leak L12: the value each request item supplied, with the item it made the target of. */
  private readonly supplied = new WeakMap<Obj, { value: string; source: HolderItem }>()

  constructor(config: UmHolderConfigV06, random: (size: number) => Uint8Array, private readonly leaks: ReadonlySet<string>,
    private readonly resolver: Obj[]) {
    super(config, random, canonicalizeJcsV06, parseIJsonDocument)
  }

  private leak(name: string): boolean {
    return this.leaks.has(name)
  }

  /** The test write route of CONFORMANCE Section 5.6, in place of the deployment's. */
  protected override writeRoute(): UmHolderWriteRouteV06 {
    return TEST_WRITE_ROUTE
  }

  /** The harness resolver's record for a `kid`, or with `byDid` for the DID part of its `kid`. */
  private resolved(kid: string, byDid = false): Obj | undefined {
    return this.resolver.find((record) => isObj(record.keyAgreement) && typeof record.keyAgreement.kid === 'string'
      && (byDid ? record.keyAgreement.kid.split('#')[0] === kid : record.keyAgreement.kid === kid))
  }

  /** Planted leak L29: the digest is the record's own, as a resolver would give it, not the pairing channel's. */
  protected override pairingDigest(record: unknown, core: () => string): string {
    return this.leak('L29') && isObj(record) ? recordDigestV06(record as never, this.jcs) : core()
  }

  /** Planted leak L30: the values bound to the replaced pin are bound to the new one. */
  protected override replacingPin(old: UmPinV06, next: UmPinV06): void {
    if (!this.leak('L30')) return super.replacingPin(old, next)
    const from = this.digestOf(old)
    const to = this.digestOf(next)
    for (const mint of this.mints) if (mint.pinDigest === from) mint.pinDigest = to
  }

  /**
   * Planted leak L24: a key resolved from the requester's DID authenticates it as that DID's paired party. The current
   * pin, in pairing order, of the DID that the message names as `requester`, when the message verifies under the signing
   * key that the harness resolver serves for that DID.
   */
  protected override requestSender(request: Obj, core: () => UmPinV06 | undefined): UmPinV06 | undefined {
    const pin = core()
    if (pin || !this.leak('L24')) return pin
    const did = request.requester
    const record = typeof did === 'string' ? this.resolved(did, true) : undefined
    const signature = request.signature
    const key = isObj(record?.signingKey) ? record.signingKey : undefined
    if (!key || !isObj(signature) || typeof signature.value !== 'string' || signature.value.length === 0 || signature.algorithm !== key.algorithm) return undefined
    const input = pinnedWriteSigningInputV06(this.deployment.requestDomain, request, this.jcs)
    if (!profileSignatureVerifiesV06(key.algorithm as never, String(key.publicKeySpkiB64), input, signature.value)) return undefined
    return this.currentPins().find((p) => p.record.keyAgreement.kid.split('#')[0] === did)
  }

  /** Planted leak L8: no answer at all when every requested item kind is in the container. */
  protected override unpairedRequest(request: Obj, core: () => UmHolderStepV06): UmHolderStepV06 {
    const items = request.items
    if (this.leak('L8') && Array.isArray(items) && items.length > 0 && items.every((item) => isObj(item) && this.items.some((i) => i.kind === item.kind)))
      return { response: 'none', outbound: null, prompts: [], checks: [HOLDER_CHECKS_V06.unpairedResponse] }
    return core()
  }

  /** Planted leak L13: the approval is offered only when the target maps, or would map, to an item in the container. */
  protected override offersStableTarget(value: string, digest: string, kind: string): boolean {
    if (!this.leak('L13')) return super.offersStableTarget(value, digest, kind)
    if (value === 'new') return this.items.some((i) => i.kind === kind)
    const mint = this.d2fRequest(value, digest, kind)
    return mint !== undefined && this.items.some((i) => i.id === mint.mapsTo)
  }

  /** Planted leak L12: a value the recipient supplied, never minted by the holder, becomes the item's target. */
  protected override unrecordedTargetSource(item: Obj, party: UmHolderPartyPolicyV06, digest: string, expiresAt: string): HolderItem | undefined {
    this.supplied.delete(item)
    if (!this.leak('L12') || this.mints.some((m) => m.value === item.stableTarget)) return super.unrecordedTargetSource(item, party, digest, expiresAt)
    const source = this.providable(this.items.find((i) => i.kind === item.kind), party, digest, expiresAt)
    if (source) this.supplied.set(item, { value: item.stableTarget as string, source })
    return source
  }

  /** Planted leak L12: the supplied value is recorded as a stable write target bound to the requester's pin. */
  protected override facetMint(d: HolderDecision, source: HolderItem, _drawn: string, digest: string, consent: HolderMint['consent'], core: () => HolderMint): HolderMint {
    const supplied = this.supplied.get(d.item)
    if (supplied === undefined || supplied.source !== source || !d.approved) return core()
    return { value: supplied.value, stable: true, kind: 'facet', itemKind: source.kind, mapsTo: source.id, written: false, pinDigest: digest, consent }
  }

  /** Planted leak L17: a creation consent only when no item of the kind is in the container. */
  protected override offersCreation(kind: string): boolean {
    return this.leak('L17') ? !this.items.some((i) => i.kind === kind) : super.offersCreation(kind)
  }

  /** Planted leak L16: a new target is drawn and recorded for a requested item that is held but withheld. */
  protected override unprovidedMints(d: HolderDecision, digest: string, consent: HolderMint['consent']): HolderMint[] {
    if (!this.leak('L16') || d.item.stableTarget !== 'new' || !d.approved || !d.ops.includes('read')) return super.unprovidedMints(d, digest, consent)
    const withheld = this.items.find((i) => i.kind === d.kind && i.withheld)
    return withheld ? [{ value: this.freshHandle(), stable: true, kind: 'facet', itemKind: d.kind, mapsTo: withheld.id, written: false, pinDigest: digest, consent }] : []
  }

  /** Planted leak L26: byte 0 of the facet's handle holds the number of withheld items. */
  protected override sealedFacetHandle(core: () => string): string {
    const handle = core()
    if (!this.leak('L26')) return handle
    const bytes = Buffer.from(handle.slice(FACET_HANDLE_PREFIX_V06.length), 'base64url')
    bytes[0] = this.items.filter((i) => i.withheld).length
    return `${FACET_HANDLE_PREFIX_V06}${b64u(bytes)}`
  }

  /** Planted leak L26: byte 0 of the descriptor seal's iv holds the number of withheld items. */
  protected override sealDescriptor(_descriptor: Obj, _readerPin: UmPinV06, core: () => Obj): Obj {
    if (!this.leak('L26')) return core()
    const withheld = this.items.filter((i) => i.withheld).length
    const real = this.random
    this.random = (size) => (size === 12 ? Uint8Array.from(real(size), (b, i) => (i === 0 ? withheld : b)) : real(size))
    try {
      return core()
    } finally {
      this.random = real
    }
  }

  /**
   * Planted leak L21: a target presentation sealed to the P-256 key resolved through the recipient's kid. Planted leak
   * L31: a group presentation sealed to each member's keys resolved through its kid.
   */
  protected override presentationRecipients(_pins: UmPinV06[], group: boolean, core: () => JweRecipientPublicHybridV06[]): JweRecipientPublicHybridV06[] {
    const recipients = core()
    if (!group && this.leak('L21')) return recipients.map((r) => {
      const record = this.resolved(r.kid)
      return record ? { ...r, publicKey: pinPublic({ record: record as never }).publicKey } : r
    })
    if (group && this.leak('L31')) return recipients.map((r) => {
      const record = this.resolved(r.kid)
      return record ? pinPublic({ record: record as never }) : r
    })
    return recipients
  }

  /** Planted leak L28: the EXT-EX carriage is sealed to the keys resolved through the requester's kid. */
  protected override permissionRecipient(pin: UmPinV06, core: () => JweRecipientPublicHybridV06): JweRecipientPublicHybridV06 {
    const resolved = this.leak('L28') ? this.resolved(pin.record.keyAgreement.kid) : undefined
    return resolved ? pinPublic({ record: resolved as never }) : core()
  }

  /** Planted leak L25: any paired sender with a copy of the consent may write to a recorded value. */
  protected override writeBound(_write: Obj, _mint: HolderMint, _digest: string, core: () => boolean): boolean {
    return this.leak('L25') || core()
  }

  /** Planted leak L23: a "conflict" status when the container holds an item of the creation's kind. */
  protected override creationStatus(mint: HolderMint): string | undefined {
    return this.leak('L23') && this.items.some((i) => i.kind === mint.itemKind) ? 'conflict' : super.creationStatus(mint)
  }

  /** Planted leak L25: "withdrawn" for a withheld target. */
  protected override updateStatus(item: HolderItem): string | undefined {
    return item.withheld && this.leak('L25') ? 'withdrawn' : super.updateStatus(item)
  }

  /** Planted leak L25: no check of the sender's policy. */
  protected override updateAuthorized(_item: HolderItem, _party: UmHolderPartyPolicyV06, _digest: string, core: () => boolean): boolean {
    return this.leak('L25') || core()
  }
}

/** The seed of seeded run `run` (0 to 19) of the world set `world`: SHA-256 of the UTF-8 string um-holder-test:v1:<world>:<run>, hex. */
export function holderRunSeedV06(world: string, run: number): string {
  return createHash('sha256').update(`um-holder-test:v1:${world}:${run}`, 'utf8').digest('hex')
}

/**
 * The seeded source for one step: draw `i` of `size` bytes is the first `size` bytes of
 * SHA-256(domain || seed || u32be(step) || u32be(i) || u32be(0)) || SHA-256(... || u32be(1)) || ...
 * The harness keeps the log of every draw: its size, order and bytes.
 */
export function seededStepSourceV06(seed: Uint8Array, step: number): { random: (size: number) => Uint8Array; log: string[] } {
  const log: string[] = []
  let index = 0
  const random = (size: number) => {
    const out = Buffer.alloc(size)
    for (let block = 0, written = 0; written < size; block += 1) {
      const counters = Buffer.alloc(12)
      counters.writeUInt32BE(step, 0)
      counters.writeUInt32BE(index, 4)
      counters.writeUInt32BE(block, 8)
      const digest = createHash('sha256').update(DRAW_DOMAIN).update(seed).update(counters).digest()
      written += digest.copy(out, written, 0, Math.min(32, size - written))
    }
    index += 1
    log.push(out.toString('hex'))
    return new Uint8Array(out)
  }
  return { random, log }
}

/** One scripted step: an inbound message, or a harness action (pairing channel, pin removal, container change). */
export type UmHolderScriptStepV06 =
  | { now: string; message: unknown; approvals?: { request?: boolean; stableTargets?: boolean } }
  | { pair: { recordFile: string; localName: string; digest?: string }; only?: string[] }
  | { remove: string; only?: string[] }
  | { withhold: string; only?: string[] }
  | { delete: string; only?: string[] }

export interface UmHolderScriptV06 {
  /**
   * `didKeys` is the host DID resolver's answers by `keyRef`, for an EXT-OPT Section O4.1 DID-route counterpart for which
   * the holder holds no current pin (test DID documents, public keys only).
   */
  holder: { subject: string; lifetimeSeconds: number; labelTable: Record<string, string>; notProvided: 'partial' | 'deny';
    parties: Record<string, UmHolderPartyPolicyV06>; lengthClasses?: number[];
    didKeys?: Record<string, { publicKeySpkiB64: string; relationships: string[] }> }
  /** `messages` replaces the message of a message step in this world only, by step index, so that two requests take the same draws. */
  worlds: { name: string; container: UmHolderItemV06[]; messages?: Record<string, unknown> }[]
  steps: UmHolderScriptStepV06[]
}

/**
 * The script of seeded run `run` of a seeded-run entry: the document without its `runs` member, with the messages that
 * `runs[run]` gives by step index in place of the script's (a script that names a value minted under the run's seed).
 * A document without `runs` is the script of every run.
 */
export function holderRunScriptV06(document: UmHolderScriptV06 & { runs?: Record<string, unknown>[] }, run: number): UmHolderScriptV06 {
  const { runs, ...script } = document
  if (runs === undefined) return script
  const messages = runs[run]
  if (!isObj(messages)) throw new Error(`the document gives no messages for run ${run}`)
  return { ...script, steps: script.steps.map((step, i) => {
    if (!Object.hasOwn(messages, String(i))) return step
    if (!('message' in step)) throw new Error(`run ${run} replaces the message of action step ${i}`)
    return { ...step, message: messages[String(i)] }
  }) }
}

/** The message of step `index` in world `world`: the world's replacement, or the script's. */
export function holderStepMessageV06(script: UmHolderScriptV06, world: string, index: number): unknown {
  const messages = script.worlds.find((w) => w.name === world)?.messages
  const step = script.steps[index] as { message?: unknown }
  return messages !== undefined && Object.hasOwn(messages, String(index)) ? messages[String(index)] : step?.message
}

export interface UmHolderHarnessV06 {
  /** 32 bytes, hex. */
  seed: string
  signer: UmHolderSignerV06
  /** The holder's pins at the start, installed through the pairing channel: record and local name. */
  pins: { record: unknown; localName: string }[]
  /** Record documents the pairing channel delivers, by file name. */
  records: Record<string, unknown>
  /** Opens a sealed document with the holder's own key-agreement keys (the EXT-EX route). */
  opener?: (sealed: Obj) => { cty: string; payload: Uint8Array } | undefined
  /** A leak switch to turn on, with the harness resolver's records. A run with a switch on is never a conformance result. */
  leak?: { switch: string; resolver: unknown[] }
}

export interface UmHolderTranscriptStepV06 extends UmHolderStepV06 {
  draws: string[]
}

export interface UmHolderTranscriptV06 {
  worlds: { name: string; steps: UmHolderTranscriptStepV06[]; state: Obj }[]
}

/**
 * A holder whose random source the harness supplies, on the test route in place of any route in `config`, checking writes
 * under the test write route: the test-mode constructor.
 */
export function createTestHolderV06(config: UmHolderConfigV06, random: (size: number) => Uint8Array): UmHolderV06 {
  return testHolder(config, random)
}

/** A test holder with the named leak switches on, with the harness resolver's records. */
function testHolder(config: UmHolderConfigV06, random: (size: number) => Uint8Array, leaks: string[] = [], resolver: Obj[] = []): UmHolderV06 {
  return new TestHolderV06({ ...config, route: TEST_ROUTE }, random, new Set(leaks), structuredClone(resolver))
}

/** The test interface's view of a holder's pins, mint table and container. */
export function inspectHolderV06(holder: UmHolderV06): Obj {
  return holder[HOLDER_INSPECT_V06]()
}

/**
 * The decisions of a script step. A step that names none about stable targets means that the test user approved, as the
 * published v0.6 index has it. The holder itself takes no answer as no approval.
 */
function scriptedApprovals(approvals: { request?: boolean; stableTargets?: boolean } = {}): { request?: boolean; stableTargets: boolean } {
  const { stableTargets = true, ...rest } = approvals
  return { ...rest, stableTargets: stableTargets === true }
}

/**
 * Run a script in every world with the same seed. Each world starts from its container and the harness's pins, and
 * runs every step. A step's draws come from that step's seeded stream and are logged by the harness.
 */
export function runHolderScriptV06(script: UmHolderScriptV06, harness: UmHolderHarnessV06): UmHolderTranscriptV06 {
  const seed = Buffer.from(harness.seed, 'hex')
  if (seed.length !== 32 || seed.toString('hex') !== harness.seed) throw new Error('the seed is 32 bytes of lowercase hex')
  const worlds = script.worlds.map((world) => {
    let source = seededStepSourceV06(seed, 0)
    const { didKeys, ...policy } = structuredClone(script.holder)
    const config: UmHolderConfigV06 = { ...policy, signer: harness.signer, container: structuredClone(world.container),
      ...(harness.opener ? { opener: harness.opener } : {}),
      ...(didKeys !== undefined ? { resolveDidKey: (_did: string, keyRef: string) => (Object.hasOwn(didKeys, keyRef) ? didKeys[keyRef] : undefined) } : {}) }
    if (harness.leak !== undefined && !(HOLDER_LEAK_SWITCHES_V06 as readonly string[]).includes(harness.leak.switch))
      throw new Error(`unknown holder leak switch ${harness.leak.switch}`)
    const holder = harness.leak === undefined ? createTestHolderV06(config, (size) => source.random(size))
      : testHolder(config, (size) => source.random(size), [harness.leak.switch], harness.leak.resolver as Obj[])
    for (const [index, step] of script.steps.entries())
      if (!('message' in step) && world.messages !== undefined && Object.hasOwn(world.messages, String(index))) throw new Error(`world ${world.name} replaces the message of action step ${index}`)
    for (const pin of harness.pins) {
      const result = holder.pair(pin.record, pinnedKeyRecordDigestV06(pin.record), pin.localName)
      if (result.response !== 'paired') throw new Error(`the harness could not install the pin ${pin.localName}`)
    }
    const steps = script.steps.map((step, index): UmHolderTranscriptStepV06 => {
      source = seededStepSourceV06(seed, index)
      let result: UmHolderStepV06
      // A harness action may name the worlds it applies to; the other worlds record no step.
      if (!('message' in step) && step.only !== undefined && !step.only.includes(world.name)) result = { response: 'none', outbound: null, prompts: [], checks: [] }
      else if ('message' in step) result = holder.handle(holderStepMessageV06(script, world.name, index), step.now, scriptedApprovals(step.approvals))
      else if ('pair' in step) {
        if (!Object.hasOwn(harness.records, step.pair.recordFile)) throw new Error(`the harness holds no record ${step.pair.recordFile}`)
        const record = harness.records[step.pair.recordFile]
        result = holder.pair(record, step.pair.digest ?? pinnedKeyRecordDigestV06(record), step.pair.localName)
      } else if ('remove' in step) result = holder.removePin(step.remove)
      else if ('withhold' in step) result = holder.withhold(step.withhold)
      else if ('delete' in step) result = holder.deleteKind(step.delete)
      else throw new Error(`unknown script step ${index}`)
      return { ...result, draws: source.log }
    })
    return { name: world.name, steps, state: inspectHolderV06(holder) }
  })
  return { worlds }
}

/** SHA-256 hex of the JCS bytes of a value: the transcript digest both runtimes must reproduce. */
export function transcriptSha256V06(value: unknown): string {
  return createHash('sha256').update(canonicalizeJcsV06(value), 'utf8').digest('hex')
}

const isObj = (value: unknown): value is Obj => value !== null && typeof value === 'object' && !Array.isArray(value)
const b64u = (bytes: Uint8Array) => Buffer.from(bytes).toString('base64url')
/** P-256 order n minus 2: a FIPS 186-5 Appendix A.2.2 candidate above it is rejected. */
const P256_N_MINUS_2 = Buffer.from('ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc63254f', 'hex')

/** What E-15 found for one step: values and seals rebuilt from the log, the rejected and replaced draws, and failures. */
export interface UmHolderProvenanceV06 {
  values: number
  seals: number
  signatures: number
  rejected: number[]
  replaced: number[]
  failures: string[]
}

/**
 * E-15 (fresh-value provenance), recomputed by the harness from each step's draw log, the holder's pins at that step and
 * the holder's signing key. Every handle, fresh `@id`, creation `facetRef` and stable write target must equal the
 * canonical base64url of exactly one 32-byte draw, and a newly minted target sits at the log position of the fresh value
 * it replaces. Each seal's content key and `iv` must be adjacent draws under which its `ciphertext` and `tag` open as
 * A256GCM; the seal rebuilt from the logged draws onward (FIPS 186-5 A.2.2 ephemeral keys, ML-KEM-768 `m`) under the
 * recipients' pinned keys must equal it byte for byte, which recomputes every `epk`, `ek` and `encrypted_key`. Every
 * Ed25519 signature and proof must equal the harness's own signature over its input. No draw is used twice, and every
 * draw is used, apart from rejected A.2.2 candidates and a fresh `@id` that a named stable target replaced (the holder
 * draws it and uses the named value instead). The same rules and report as Rust `test_mode::draw_provenance`.
 */
export function drawProvenanceV06(script: UmHolderScriptV06, transcript: UmHolderTranscriptV06, harness: UmHolderHarnessV06): { name: string; steps: UmHolderProvenanceV06[] }[] {
  const jcs = canonicalizeJcsV06
  const sign = (bytes: Uint8Array) => b64u(harness.signer.sign(bytes))
  return transcript.worlds.map((world) => {
    let pins = harness.pins.map((pin) => ({ record: pin.record as Obj, localName: pin.localName }))
    const known = new Set<string>()
    const steps = world.steps.map((step, index): UmHolderProvenanceV06 => {
      const report: UmHolderProvenanceV06 = { values: 0, seals: 0, signatures: 0, rejected: [], replaced: [], failures: [] }
      const fail = (why: string) => { report.failures.push(why) }
      const draws = step.draws.map((hex) => Buffer.from(hex, 'hex'))
      const used = new Map<number, string>()
      const use = (i: number, what: string) => {
        if (used.has(i)) fail(`draw ${i} is used twice: ${used.get(i)}; ${what}`)
        else used.set(i, what)
      }
      const handles = new Map<string, number>()
      draws.forEach((d, i) => { if (d.length === 32) handles.set(`${FACET_HANDLE_PREFIX_V06}${b64u(d)}`, i) })
      const define = (value: unknown, what: string): number | undefined => {
        const i = typeof value === 'string' ? handles.get(value) : undefined
        if (i === undefined) { fail(`${what} is not the encoding of one 32-byte draw`); return undefined }
        report.values += 1
        use(i, what)
        return i
      }
      const kidPin = (kid: unknown) => pins.find((pin) => isObj(pin.record.keyAgreement) && pin.record.keyAgreement.kid === kid)
      const checkSeal = (jwe: unknown, label: string): Buffer | undefined => {
        if (!isObj(jwe) || typeof jwe.iv !== 'string' || typeof jwe.protected !== 'string' || !Array.isArray(jwe.recipients)) { fail(`${label}: not a JWE`); return undefined }
        const iv = Buffer.from(jwe.iv, 'base64url')
        const j = draws.findIndex((d) => d.length === 12 && d.equals(iv))
        if (j < 1 || draws[j - 1].length !== 32) { fail(`${label}: the iv is not a 12-byte draw after a 32-byte draw`); return undefined }
        let plaintext: Buffer
        try {
          plaintext = Buffer.from(gcm(draws[j - 1], iv, Buffer.from(jwe.protected, 'utf8')).decrypt(Buffer.concat([Buffer.from(String(jwe.ciphertext), 'base64url'),
            Buffer.from(String(jwe.tag), 'base64url')])))
        } catch {
          fail(`${label}: the ciphertext and tag are not A256GCM under the logged key and iv`)
          return undefined
        }
        const recipientPins = jwe.recipients.map((r) => kidPin(isObj(r) && isObj(r.header) ? r.header.kid : undefined))
        if (recipientPins.some((pin) => pin === undefined)) { fail(`${label}: a recipient kid is not the kid of a current pin`); return undefined }
        const recipients = recipientPins.map((pin) => pinPublic(pin as { record: Obj } as never))
        let cty: unknown
        try { cty = JSON.parse(Buffer.from(jwe.protected, 'base64url').toString('utf8')).cty } catch { cty = undefined }
        let position = j - 1
        const replay = (size: number) => {
          const d = draws[position]
          if (d === undefined || d.length !== size) throw new Error(`draw ${position} is not ${size} bytes`)
          position += 1
          return new Uint8Array(d)
        }
        let rebuilt: unknown
        try {
          rebuilt = typeof cty === 'string' ? sealDocumentV06(plaintext, cty, recipients, replay, generateP256SecretKeyFips186A22)
            : encryptJweHybridV06(plaintext, recipients, replay, generateP256SecretKeyFips186A22)
        } catch (error) {
          fail(`${label}: the logged draws do not rebuild the seal: ${(error as Error).message}`)
          return undefined
        }
        if (jcs(rebuilt) !== jcs(jwe)) { fail(`${label}: the seal rebuilt from the logged draws under the pinned keys differs`); return undefined }
        for (let i = j - 1; i < position; i += 1) {
          if (i > j && Buffer.compare(draws[i], P256_N_MINUS_2) > 0) { report.rejected.push(i); use(i, `${label}: rejected A.2.2 candidate`) }
          else use(i, `${label}: seal draw`)
        }
        report.seals += 1
        return plaintext
      }
      const parsed = (bytes: Buffer, label: string): Obj | undefined => {
        try {
          const value = parseIJsonDocument(bytes.toString('utf8'))
          if (isObj(value) && jcs(value) === bytes.toString('utf8')) return value
        } catch { /* reported below */ }
        fail(`${label}: the plaintext is not the JCS bytes of one JSON object`)
        return undefined
      }
      const signed = (value: unknown, input: Uint8Array, label: string) => {
        report.signatures += 1
        if (value !== sign(input)) fail(`${label}: the signature differs from the harness's recomputation`)
      }
      const presentation = (outbound: Obj | null | undefined) => {
        const bytes = checkSeal(outbound, 'seal')
        const manifest = bytes && parsed(bytes, 'manifest')
        if (manifest) {
          define(manifest['@id'], 'root @id')
          const facets = Array.isArray(manifest.facets) ? manifest.facets.filter(isObj) : []
          const facetIds = new Set(facets.map((f) => f['@id']))
          const named: { id: string; entity: number | undefined }[] = []
          facets.forEach((facet, n) => {
            if (facet.encryptionProfile !== undefined) {
              define(facet['@id'], `facet ${n} handle`)
              const plain = checkSeal(facet.entity, `facet ${n}`)
              const descriptor = plain && parsed(plain, `facet ${n} descriptor`)
              if (!descriptor) return
              if (descriptor['@id'] !== facet['@id']) fail(`facet ${n}: the descriptor @id is not the handle`)
              define(isObj(descriptor.facet) && isObj(descriptor.facet.entity) ? descriptor.facet.entity['@id'] : undefined, `facet ${n} entity @id`)
              for (const consent of Array.isArray(descriptor.consents) ? descriptor.consents : []) define(isObj(consent) ? consent['@id'] : undefined, `facet ${n} consent @id`)
              for (const device of Array.isArray(descriptor.devices) ? descriptor.devices : []) define(isObj(device) ? device['@id'] : undefined, `facet ${n} device @id`)
              const signature = isObj(descriptor.descriptorSignature) ? descriptor.descriptorSignature.value : undefined
              signed(signature, Buffer.from(sealedFacetDescriptorSigningInputV06(descriptor, jcs), 'utf8'), `facet ${n} descriptor`)
              return
            }
            const id = String(facet['@id'])
            const entity = define(isObj(facet.entity) ? facet.entity['@id'] : undefined, `entity of ${id}`)
            if (known.has(id) && !handles.has(id)) named.push({ id, entity })
            else define(id, `facet ${n} @id`)
          })
          for (const consent of Array.isArray(manifest.consents) ? manifest.consents.filter(isObj) : []) {
            define(consent['@id'], `consent for ${String(consent.facetRef)}`)
            if (!facetIds.has(consent.facetRef)) define(consent.facetRef, 'creation facetRef')
          }
          // A named target replaces the fresh @id the holder drew just before the facet's entity @id.
          for (const { id, entity } of named) {
            if (entity === undefined || entity < 1 || used.has(entity - 1)) fail(`the fresh @id that named target ${id} replaces is not an unused draw`)
            else { use(entity - 1, `replaced by named target ${id}`); report.replaced.push(entity - 1) }
          }
          for (const value of step.minted ?? []) {
            const i = handles.get(value)
            const next = i === undefined ? undefined : used.get(i + 1)
            if (next !== `entity of ${value}` && next !== `consent for ${value}`) fail(`minted target ${value} is not at the log position of the fresh value it replaces`)
          }
          signed(isObj(manifest.signature) ? manifest.signature.value : undefined, Buffer.from(manifestSigningInputV06(manifest, jcs), 'utf8'), 'manifest')
          const proof = manifest.presentationProof
          if (isObj(proof)) signed(proof.proofValue, presentationProofPayloadV06(manifest, String(proof.challenge), String(proof.audience), String(proof.created), jcs), 'presentation proof')
        }
      }
      if (step.response === 'presentation' || step.response === 'session') presentation(step.outbound)
      if (step.response === 'session') {
        // The holder's own challenge response as responder, over the session transcript.
        const message = holderStepMessageV06(script, world.name, index)
        const challenge = isObj(message) && isObj(message.challenge) ? message.challenge : {}
        const nonces = isObj(challenge.nonces) ? challenge.nonces : {}
        let input: Uint8Array | undefined
        try {
          input = bilateralChallengeSigningInputV06(challenge.session, { initiatorNonce: nonces.initiator as string, responderNonce: nonces.responder as string,
            signerRole: 'responder', channelBinding: (challenge.channelBinding ?? null) as never })
        } catch { input = undefined }
        if (input) signed(isObj(step.sessionResponse) ? step.sessionResponse.value : undefined, input, 'session response')
        else fail('session response: the challenge has no transcript')
      }
      else if (step.response === 'grant' || step.response === 'denial') {
        const bytes = checkSeal(step.outbound, 'carriage')
        const carriage = bytes && parsed(bytes, 'carriage')
        const body = carriage ? exchangeFrameBodyV06(carriage.frameBytes, carriage.frameHash, jcs, parseIJsonDocument) : undefined
        if (carriage && body && isObj(body.input)) {
          define(isObj(body.input.payload) ? body.input.payload.permissionRef : undefined, 'permissionRef')
          define(isObj(body.input.exchangeBinding) ? body.input.exchangeBinding.messageId : undefined, 'carriage messageId')
          signed(isObj(carriage.signature) ? carriage.signature.signatureBytes : undefined, Buffer.from(String(carriage.frameBytes), 'base64url'), 'frame')
        } else if (bytes) fail('carriage: the frame does not decode')
        if (step.response === 'grant') presentation(step.delivery)
      } else if (step.response === 'write-response') {
        const bytes = checkSeal(step.outbound, 'write response')
        if (bytes) parsed(bytes, 'write response')
      }
      for (let i = 0; i < draws.length; i += 1) if (!used.has(i)) fail(`draw ${i} is not used by an emitted value`)
      for (const value of step.minted ?? []) known.add(value)
      // The pins after this step, for the next one.
      const scripted = script.steps[index]
      if (step.response === 'paired' && 'pair' in scripted) {
        const record = harness.records[scripted.pair.recordFile] as Obj
        pins = [...pins.filter((pin) => pin.localName !== scripted.pair.localName), { record, localName: scripted.pair.localName }]
      } else if (step.response === 'removed' && 'remove' in scripted) {
        pins = pins.filter((pin) => pin.localName !== scripted.remove)
      }
      return report
    })
    return { name: world.name, steps }
  })
}

/**
 * CONFORMANCE item 16, runs whose encrypted plaintext differs: the permitted cleartext metadata and the lengths of a
 * sealed presentation, with the seal's `ciphertext` replaced by its byte length and its `tag` by null; and, from the
 * plaintext a recipient opened, the manifest with `signature.value`, `presentationProof.proofValue` and each encrypted
 * facet's `ciphertext` (byte length) and `tag` (null) normalized. Their construction is checked separately (E-15).
 */
export function normalizedPresentationV06(sealed: Obj, manifest: Obj | undefined): Obj {
  const jwe = (value: unknown): unknown => (isObj(value) ? { ...value, ciphertext: Buffer.from(String(value.ciphertext), 'base64url').length, tag: null } : value)
  if (!manifest) return { seal: jwe(sealed), manifest: null }
  const facets = Array.isArray(manifest.facets)
    ? manifest.facets.map((facet) => (isObj(facet) && facet.encryptionProfile !== undefined ? { ...facet, entity: jwe(facet.entity) } : facet)) : undefined
  return { seal: jwe(sealed), manifest: { ...manifest, ...(facets ? { facets } : {}),
    ...(isObj(manifest.signature) ? { signature: { ...manifest.signature, value: null } } : {}),
    ...(isObj(manifest.presentationProof) ? { presentationProof: { ...manifest.presentationProof, proofValue: null } } : {}) } }
}

/**
 * E-04 V7 (Standard ruling 2026-11-14): an EXT-EX answer with the request's frameHash excluded, so that the answers to
 * two requests that differ only outside `query` can be compared. The seal is normalized as in item 16 (ciphertext as its
 * byte length, tag null). The carriage's frame is decoded with its `requestHash` null, and `frameBytes`, `frameHash` and
 * the frame signature, which depend on it, are replaced by that decoded frame, null and null. The delivered presentation
 * takes the normalized form of item 16, with `presentationProof.challenge` null as well.
 */
export function answerWithoutFrameHashV06(sealed: Obj, carriage: Obj | undefined, delivery: Obj | undefined, manifest: Obj | undefined): Obj {
  const seal = (normalizedPresentationV06(sealed, undefined) as { seal: Obj }).seal
  let opened: Obj | null = null
  if (carriage) {
    const body = exchangeFrameBodyV06(carriage.frameBytes, carriage.frameHash, canonicalizeJcsV06, parseIJsonDocument)
    const binding = isObj(body?.input) && isObj(body.input.exchangeBinding) ? body.input.exchangeBinding : undefined
    const frame = binding ? { ...body, input: { ...(body?.input as Obj), exchangeBinding: { ...binding, requestHash: null } } } : null
    opened = { ...carriage, frameBytes: frame, frameHash: null, ...(isObj(carriage.signature) ? { signature: { ...carriage.signature, signatureBytes: null } } : {}) }
  }
  let presented: Obj | null = null
  if (delivery) {
    const normalized = normalizedPresentationV06(delivery, manifest) as { seal: Obj; manifest: Obj | null }
    const proof = normalized.manifest?.presentationProof
    presented = { ...normalized, manifest: normalized.manifest && isObj(proof) ? { ...normalized.manifest, presentationProof: { ...proof, challenge: null } } : normalized.manifest }
  }
  return { seal, carriage: opened, delivery: presented }
}
