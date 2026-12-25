// v0.6 holder side for target presentations (Base Sections 2.6 and 3.1.3.1, CONFORMANCE item 15).
//
// The holder accepts a request only under a current pin for the requester, builds one target presentation for it and
// seals it to that pin, gives every unpaired sender one fixed refusal, writes creation consents, mints stable write
// targets, and decides every request and write that names a recorded value through one decision function (D2-F).
// The route that carries requests and writes is the deployment's (`UmHolderConfigV06.route`), with no default: a holder
// without one answers every inbound message with the `no-route` step, which draws nothing, seals nothing and sends
// nothing. The route names the rule that computes a request's hash (`UmHolderRequestHashV06`). User approvals are
// inputs to each call; this module shows nothing and asks no one. A write inside an EXT-OPT Section O4 session commits
// only when it verifies under the counterpart's current pin; a counterpart that no current pin identifies gets the one
// fixed refusal. The write signing input is the deployment's (`UmHolderConfigV06.writeInput`), with no default: a
// holder without one refuses every write. Every random draw goes through the `random` source that the caller supplies.
// With a deployment length-class set, the holder pads each target presentation and sealed-facet descriptor (Base
// Section 2.5); a sealed-facet descriptor carries the item's liveness and device evidence when the facet has a floor
// (Section 2.3.1). The same rules, draw order and bytes as Rust `holder.rs`.
//
// One source, two builds (CONFORMANCE item 16: the test mode is not available outside a test build).
// `holder-v06.source.ts` is the only hand-edited holder source, and `scripts/build-holder-variants.mjs` writes both
// builds from it by removal only. The production holder, `holder-v06.ts`, leaves out every test-only region; it
// refuses a route that carries a test name (`TEST_NAME_PREFIX`), in the one production-only region.
/*<test*/
// The test variant, `holder-test-mode.holder.ts`, leaves out the production-only region. Only the holder test mode
// imports it, and the npm package leaves it out. It keeps the test interface's state view (`HOLDER_INSPECT_V06`) and
// the extension points: protected methods that the test mode's subclass overrides to install the test write route and
// to plant the named leaks of the WO-0774 design E-14. Each extension point gets the production behaviour as `core`, a
// function that computes it at the call site, and by default returns `core()`.
/*test>*/

import { createHash } from 'node:crypto'
import { assertExchangeCarriageV06, encryptJweHybridV06, generateP256SecretKeyFips186A22, sealDocumentV06, SEALED_CTY_EXCHANGE_V06, SEALED_CTY_MANIFEST_V06,
  type JweEntropySource, type JweRecipientPublicHybridV06 } from './jwe.js'
import * as Pinned from './pinned-v06.js'
// Used only inside calls, never while modules load, so the cycle with the index is safe.
import { bilateralChallengeSigningInputV06, verifyBilateralChallengeResponseV06, type UmResolvedDidKeyV06 } from './index.js'

type Obj = Record<string, unknown>
type Jcs = (value: unknown) => string

const V06_CONTEXT = 'https://universalmanifest.net/ns/v0.6'
const WHOLE_SECONDS = /^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$/
const DIGEST = /^[A-Za-z0-9_-]{43}$/
/** A signature or proof value at its fixed final length: 64 bytes (Ed25519, or ES256 raw R || S) are 86 characters. */
const SIGNATURE_PLACEHOLDER = 'A'.repeat(86)

/**
 * The deployment's route (Base Sections 2.6 and 3.1.3.1): the signing domains, message types and fixed responses that
 * carry requests and writes, the rule that computes a request's hash, and the values of the holder's EXT-EX sender
 * authority record. This version fixes none of them. The write signing input is not among them: the deployment supplies it as `UmHolderConfigV06.writeInput`.
 */
export interface UmHolderRouteV06 {
  /** A request is signed under this domain: the domain, one LF, then the JCS bytes of the request without `signature`. */
  requestDomain: string
  requestType: string
  /** The rule that computes the request hash of a request on this route, which a target presentation's `presentationProof.challenge` carries. */
  requestHash: UmHolderRequestHashV06
  /** A request or a write inside an EXT-OPT Section O4 bilateral session: the challenge with the initiator's response. */
  sessionType: string
  /** A fetch of a stored manifest instance, signed under the fetch domain; unsigned when the requester is anonymous. */
  fetchDomain: string
  fetchType: string
  writeType: string
  /** The one fixed refusal (Base Section 2.6): every message from an unpaired party, and a refused request. */
  refusal: Obj
  /** The fixed write refusal (Base Section 3.1.3.1, "Writes"), sealed to the sender's pin. */
  writeRefused: Obj
  /** The write response when a write commits, sealed to the sender's pin. */
  writeCommitted: Obj
  /** The EXT-EX values of the holder's sender authority record (EXT-EX EX.2 and EX.5). */
  exchange: UmHolderExchangeRouteV06
}

/**
 * A rule that computes the request hash of a request on the deployment's route (Base Section 3.1.3.1, "Binding to the
 * request"), by name, as Rust `HolderRequestHash`. A recipient computes the same hash to check a target presentation's
 * `presentationProof.challenge`. The EXT-EX route does not use it: there the request hash is the frame's `frameHash`.
 * `jcs-sha256`: canonical unpadded base64url of SHA-256 of the JCS bytes of the signed request, `signature` included.
 */
export type UmHolderRequestHashV06 = 'jcs-sha256'

/** The rule of each request-hash name. */
const REQUEST_HASH_RULES: Record<UmHolderRequestHashV06, (request: Obj, jcs: Jcs) => string> = {
  'jcs-sha256': (request, jcs) => b64u(sha256(Buffer.from(jcs(request), 'utf8'))),
}

/**
 * The deployment values of the holder's EXT-EX sender authority record (Base Section 3.1.3.1, Requested items and
 * Delivery after an EXT-EX request; EXT-EX EX.2 and EX.5). A grant or denial is a frame signed by the holder under its
 * signing key, with one sender authority record built from these values, sealed to the requester's pin.
 */
export interface UmHolderExchangeRouteV06 {
  authorizationMethod: { id: string; version: string; parametersDigest: string }
  trustPolicy: { ref: string; version: string; digest: string }
  relationship: string
  currentness: { sourceRef: string; lineageRef: string; version: string }
}

/** The EXT-EX signature profile and key encoding for each signing algorithm (EXT-EX EX.1). */
const EXCHANGE_SIGNATURE_PROFILES = {
  Ed25519: { id: 'um:exchange-signature:ed25519', version: 1, algorithm: 'Ed25519', inputMapping: 'plain-Ed25519(frameBytes)', keyEncoding: 'raw-Ed25519-32' },
  ES256: { id: 'um:exchange-signature:es256', version: 1, algorithm: 'ES256', inputMapping: 'ECDSA-P256-SHA256(frameBytes)', keyEncoding: 'SEC1-uncompressed-P256-65' },
} as const

/** Holder check ids, reported per step. One list, the same in Rust. */
export const HOLDER_CHECKS_V06 = {
  unpairedResponse: 'core/2.6/unpaired-response',
  acceptUnderPin: 'core/3.1.3.1/accept-under-pin',
  presentationBuild: 'core/3.1.3.1/target-presentation-build',
  sealUnderPin: 'core/2.5/seal-under-pin',
  notProvided: 'core/3.1.3.1/not-provided-uniform',
  encryptedFacetReader: 'core/3.1.3.1/encrypted-facet-reader',
  creationConsent: 'core/3.1.3.1/creation-consent',
  stableTarget: 'core/3.1.3.1/stable-write-target',
  writeDecision: 'core/3.1.3.1/write-decision',
  rotation: 'core/2.6/rotation',
  pinRemoval: 'core/2.6/pin-removal',
  lengthClass: 'core/2.5/length-class-padding',
  descriptorEvidence: 'core/2.3.1/holder-descriptor-evidence',
  exchangeSender: 'core/2.6/exchange-sender-pin',
  exchangeItems: 'core/3.1.3.1/exex-requested-items',
  exchangeDelivery: 'core/3.1.3.1/exex-delivery',
  permission: 'ext-exchange/EX.2/uniform-permission',
  sessionCounterpart: 'ext-opt/O4.1/session-counterpart-pin',
  storeServing: 'core/2.5/store-serving',
} as const

/** The holder's signing key, held by the caller. `sign` returns the raw signature (Ed25519, or ES256 raw R || S). */
export interface UmHolderSignerV06 {
  algorithm: 'Ed25519' | 'ES256'
  publicKeySpkiB64: string
  keyRef: string
  sign(message: Uint8Array): Uint8Array
}

/** A source-container item. `facet` holds the facet's members without `@id`; its `entity` carries no `@id`. */
export interface UmHolderItemV06 {
  kind: string
  facet: Obj
  withheld?: boolean
  /** The holder's own consent for the item ends here (RFC 3339 UTC, whole seconds). */
  consentExpiresAt?: string
  /** False when a floor the holder enforces is not met for this item. */
  floorMet?: boolean
  /**
   * Evidence for the facet's own floors (test evidence only): a sealed-facet descriptor carries it when the facet has
   * `requiredLiveness` or `requiredAssuranceClass`. Each device gets a fresh `@id` in each descriptor.
   */
  evidence?: { livenessAttestation?: Obj; devices?: Obj[] }
}

/** The holder's policy for one paired party, by local name: item kinds it may read, update and create. */
export interface UmHolderPartyPolicyV06 {
  read: string[]
  write: string[]
  create: string[]
}

export interface UmHolderConfigV06 {
  subject: string
  signer: UmHolderSignerV06
  /** `expiresAt` minus `issuedAt`, which depends only on the request type (one type here). */
  lifetimeSeconds: number
  /** The runtime's declared label table: item kind to display label. */
  labelTable: Record<string, string>
  /** `partial`: a presentation with the items provided. `deny`: the fixed refusal when any item is not answered. */
  notProvided: 'partial' | 'deny'
  parties: Record<string, UmHolderPartyPolicyV06>
  container: UmHolderItemV06[]
  /** The deployment's length classes in bytes (Base Section 2.5). Absent: no padding. */
  lengthClasses?: number[]
  /** Stored manifest instances that are not target presentations, by name (Base Section 2.5, Storage and serving). */
  store?: Record<string, Obj>
  /** Opens a sealed document sealed to the holder's own key-agreement keys; held by the caller. Absent: no EXT-EX route. */
  opener?: (sealed: Obj) => { cty: string; payload: Uint8Array } | undefined
  /**
   * The host's DID resolver for the `authentication` check of an EXT-OPT Section O4.1 DID-route counterpart for which the
   * holder holds no current pin. It only tells DID authentication from a refused response: such a counterpart is unpaired
   * either way (Base Section 2.6), and no key it returns authenticates a request or a write. Absent: no DID resolution.
   */
  resolveDidKey?: (did: string, keyRef: string) => UmResolvedDidKeyV06 | undefined
  /**
   * The deployment's route (Base Sections 2.6 and 3.1.3.1). Absent or not usable: no default, and every inbound message
   * gets the `no-route` step.
   */
  route?: UmHolderRouteV06
  /** The deployment's write signing input (Base Section 3.1.3.1, "Writes"). Absent: no default, and every write is refused. */
  writeInput?: UmHolderWriteInputV06
}

/**
 * The deployment's write signing input (Base Section 3.1.3.1, "Writes"): this version fixes neither the input nor its
 * domain. Exactly one of `domain` and `input`. With `domain`, the input is the domain, one LF, then the JCS bytes of the
 * complete write without `signature`; a reserved signing domain gives no input. With `input`, it is the deployment's own
 * builder, undefined when a write has none. `members` are the members every write carries for its context (at least the
 * target `@id`, the operation, the purpose, the per-write nonce, the content and the addressed holder): a write that
 * lacks one does not verify.
 */
export interface UmHolderWriteInputV06 {
  domain?: string
  input?: (write: Obj) => Uint8Array | undefined
  members: readonly string[]
}

/**
 * The user's decisions for one message. `request` is approved unless it is false. `stableTargets` is approved only when it is
 * true (Base Section 3.1.3.1, "Approval": the holder gets the user's approval before it mints or includes a stable target):
 * without an answer the holder returns the question in `prompts` and uses a fresh `@id`.
 */
export interface UmHolderApprovalsV06 {
  request?: boolean
  stableTargets?: boolean
}

/**
 * One step's result. `no-route`: the holder has no usable route, so it has no refusal document of its own; it answered
 * nothing, drew nothing and sealed nothing, and `outbound` is null. It is the same for every message and every sender.
 */
export interface UmHolderStepV06 {
  response: 'refusal' | 'presentation' | 'session' | 'grant' | 'denial' | 'stored' | 'write-response' | 'paired' | 'pair-refused' | 'removed' | 'withheld' | 'deleted'
    | 'none' | 'no-route'
  outbound: Obj | null
  /** After an EXT-EX grant: the target presentation, delivered as a sealed manifest instance beside the grant. */
  delivery?: Obj
  /** In an EXT-OPT Section O4 session: the holder's own challenge response as responder. */
  sessionResponse?: Obj
  prompts: Obj[]
  checks: string[]
  /** Test-interface detail: whether a write committed, and the values minted at this step. */
  written?: boolean
  minted?: string[]
  /** Test-interface detail, for a write inside an EXT-OPT Section O4 session: the counterpart's participant result. */
  counterpart?: string
}

/*<test*/
/** The key of the test interface's state view; only the test-mode entry point imports it. */
export const HOLDER_INSPECT_V06 = Symbol('um.holder-v06.inspect')

/*test>*//**
 * How the holder checks a write's signature (Base Section 3.1.3.1, "Writes"). `input` gives a write's signing input, or
 * undefined when it has none. `verifies` says whether the write verifies, over its complete contents and context, under
 * the pin whose record digest is `recordDigest`. `checks` are the check ids that each write step under the route reports.
 */
export interface UmHolderWriteRouteV06 {
  input(write: Obj): Uint8Array | undefined
  verifies(write: Obj, recordDigest: string, pins: readonly Pinned.UmPinV06[]): boolean
  checks: readonly string[]
}

/** The route of a holder with no deployment write input: no write has a signing input, so the holder refuses every write. */
const NO_WRITE_ROUTE: UmHolderWriteRouteV06 = { input: () => undefined, verifies: () => false, checks: [] }

/**
 * The write route of the deployment's write input. A write verifies only when it carries every member of `members` and
 * its signature verifies over the input under the pin recorded with the value. No write input, both forms or neither,
 * no members, or a reserved or empty domain: no route, and every write is refused. The same rule as Rust
 * `WriteRoute::of`.
 */
function deploymentWriteRoute(write: UmHolderWriteInputV06 | undefined, jcs: Jcs): UmHolderWriteRouteV06 {
  if (!write || !Array.isArray(write.members) || write.members.length === 0) return NO_WRITE_ROUTE
  const { domain, input, members } = write
  if (domain !== undefined && input === undefined) {
    if (!text(domain) || (Pinned.RESERVED_SIGNING_DOMAINS_V06 as readonly string[]).includes(domain)) return NO_WRITE_ROUTE
    return { input: (w) => Pinned.receivedSigningInputV06(domain, w, jcs),
      verifies: (w, recordDigest, pins) => Pinned.pinnedWriteVerifiesV06(w, domain, members, recordDigest, pins, jcs), checks: [] }
  }
  if (input === undefined || domain !== undefined) return NO_WRITE_ROUTE
  return { input, checks: [], verifies: (w, recordDigest, pins) => {
    if (!members.every((member) => Object.hasOwn(w, member))) return false
    const bytes = input(w)
    return bytes !== undefined && Pinned.pinnedSignatureVerifiesV06(w.signature, bytes, recordDigest, pins, jcs)
  } }
}

const textMembers = (value: unknown, members: readonly string[]) => isObj(value) && members.every((m) => text(value[m]))

/*<production*/
/** The prefix of test names (CONFORMANCE item 16): a build that is not a test build refuses a route that carries one. */
const TEST_NAME_PREFIX = 'um:test'

/** Whether any string in `value`, at any depth, starts with the test-name prefix. */
const testNamed = (value: unknown): boolean => typeof value === 'string' ? value.startsWith(TEST_NAME_PREFIX)
  : Array.isArray(value) ? value.some(testNamed) : isObj(value) && Object.values(value).some(testNamed)

/*production>*/
/**
 * The deployment's route, copied, or undefined when it is not usable: absent; a member that is not a non-empty string
 * (a response that is not a JSON object); a request-hash name that is not a known rule; a reserved signing domain
 * (`RESERVED_SIGNING_DOMAINS_V06`); the request and fetch domains equal; or two of the four message types equal, so that
 * dispatch by type is ambiguous. The production holder also refuses any string of the route that starts with the
 * test-name prefix (a signing domain, a message type, an EXT-EX value, or a string at any depth of a fixed response,
 * such as its `responseType`), and a write-input domain that does; the test variant, which runs only the test route,
 * does not. The same rule as Rust `HolderRoute::usable` and `Holder::with_write_input`.
 */
function deploymentRoute(route: UmHolderRouteV06 | undefined, writeInput: UmHolderWriteInputV06 | undefined): UmHolderRouteV06 | undefined {
  if (!isObj(route)) return undefined
  const domains = [route.requestDomain, route.fetchDomain]
  const types = [route.requestType, route.sessionType, route.fetchType, route.writeType]
  const x = route.exchange
  const usable = [...domains, ...types].every(text) && Object.hasOwn(REQUEST_HASH_RULES, route.requestHash)
    && domains.every((d) => !(Pinned.RESERVED_SIGNING_DOMAINS_V06 as readonly string[]).includes(d)) && new Set(domains).size === 2
    && new Set(types).size === 4 && isObj(route.refusal) && isObj(route.writeRefused) && isObj(route.writeCommitted)
    && isObj(x) && textMembers(x.authorizationMethod, ['id', 'version', 'parametersDigest']) && textMembers(x.trustPolicy, ['ref', 'version', 'digest'])
    && text(x.relationship) && textMembers(x.currentness, ['sourceRef', 'lineageRef', 'version'])
    /*<production*/&& !(testNamed(route) || (isObj(writeInput) && testNamed(writeInput.domain)))/*production>*/
  return usable ? structuredClone(route) : undefined
}

/** One recorded value of the mint table. */
export interface Mint {
  value: string
  stable: boolean
  kind: 'facet' | 'creation'
  itemKind: string
  mapsTo: string | null
  written: boolean
  pinDigest: string
  consent: { scope: string[]; purpose: string; grantedAt: string; expiresAt: string }
}

/** A source-container item with its local id. */
export interface Item extends UmHolderItemV06 { id: string; createdBy?: string }

/** One request item, decided before any draw. */
export interface Decision {
  item: Obj
  ops: string[]
  kind: string
  modeS: boolean
  readerPin: Pinned.UmPinV06 | undefined
  approved: boolean
  source: Item | undefined
  named: Mint | undefined
  creation: boolean
}

/** An accepted request with every item decided: what the build reads. */
interface Plan { purpose: string; challenge: string; pin: Pinned.UmPinV06; digest: string; decisions: Decision[]; groupPins: Pinned.UmPinV06[] | undefined }

/** What one build makes: the sealed presentation, the table changes it commits, and its own checks. */
interface Built { outbound: Obj; mints: Mint[]; renewed: { mint: Mint; consent: Mint['consent'] }[]; checks: string[] }

/**
 * The most containers one inside another that `handle` reads in a message, the message included. It is this package's own
 * bound, not a rule of the specification: far above any real message, and far below the depth at which JCS or
 * `structuredClone` exhausts the stack, so a write that commits can also be stored and presented.
 */
const MAX_MESSAGE_DEPTH = 1000

const jcs2 = (value: unknown, jcs: Jcs) => (value === undefined ? undefined : jcs(value))
const isObj = (value: unknown): value is Obj => value !== null && typeof value === 'object' && !Array.isArray(value)
const text = (value: unknown): value is string => typeof value === 'string' && value.length > 0
const b64u = (bytes: Uint8Array) => Buffer.from(bytes).toString('base64url')
const sha256 = (bytes: Uint8Array) => createHash('sha256').update(bytes).digest()

/** RFC 3339 UTC with whole seconds plus `seconds`. */
function addSeconds(timestamp: string, seconds: number): string {
  return new Date(Date.parse(timestamp) + seconds * 1000).toISOString().replace(/\.000Z$/, 'Z')
}

/** Base Section 1.6.3: JCS of the manifest without `signature`, `presentationProof` and `postQuantumSignature`. */
export function manifestSigningInputV06(manifest: Obj, jcs: Jcs): string {
  const { signature: _s, presentationProof: _p, postQuantumSignature: _q, ...unsigned } = manifest
  return jcs(unsigned)
}

/** The bytes a `did-auth` presentation proof signs: SHA-256 of the manifest signing input, then challenge, audience, created. */
export function presentationProofPayloadV06(manifest: Obj, challenge: string, audience: string, created: string, jcs: Jcs): Buffer {
  return Buffer.concat([sha256(Buffer.from(manifestSigningInputV06(manifest, jcs), 'utf8')), Buffer.from(challenge), Buffer.from(audience),
    Buffer.from(created)])
}

/** The recipient keys of a pin: its `kid`, P-256 key and ML-KEM-768 key, and nothing resolved (Base Section 2.5). */
export function pinPublic(pin: Pick<Pinned.UmPinV06, 'record'>): JweRecipientPublicHybridV06 {
  const agreement = pin.record.keyAgreement
  return { kid: agreement.kid, publicKey: Buffer.from(agreement.p256, 'base64url'), mlkemPublicKey: Buffer.from(agreement.mlkem768, 'base64url') }
}

/**
 * A holder for target presentations. Every random value comes from `random`; production code reaches this class only
 * through {@link createHolderV06}, whose source is the platform generator. The holder test mode builds its holders from
 * the test variant of this class, with a source that the harness supplies.
 */
export class UmHolderV06 {
  private pinList: Pinned.UmPinV06[] = []
  protected readonly items: Item[]
  protected readonly mints: Mint[] = []
  private readonly nonces = new Set<string>()
  private nextItem = 0
  /** The write route of the deployment's write input, or no route. */
  private readonly deploymentRoute: UmHolderWriteRouteV06
  /** The deployment's route, or undefined: then every inbound message gets the `no-route` step. */
  private readonly route: UmHolderRouteV06 | undefined

  constructor(protected readonly config: UmHolderConfigV06, protected random: JweEntropySource, protected readonly jcs: Jcs,
    private readonly parse: (text: string) => unknown) {
    this.items = config.container.map((item) => this.addItem(item))
    this.deploymentRoute = deploymentWriteRoute(config.writeInput, jcs)
    this.route = deploymentRoute(config.route, config.writeInput)
  }

  /** The deployment's route. Only `handle` reaches the message paths, and it answers `no-route` first when there is none. */
  protected get deployment(): UmHolderRouteV06 {
    if (!this.route) throw new Error('the holder has no route')
    return this.route
  }

  private addItem(item: UmHolderItemV06 & { createdBy?: string }): Item {
    this.nextItem += 1
    return { ...structuredClone(item), id: `item-${this.nextItem}` }
  }

  protected currentPins(): Pinned.UmPinV06[] {
    return Pinned.currentPinsV06(this.pinList)
  }

  protected digestOf(pin: Pinned.UmPinV06): string {
    return Pinned.pinnedKeyRecordDigestV06(pin.record, this.jcs)
  }

  private pinByDigest(digest: unknown): Pinned.UmPinV06 | undefined {
    return typeof digest === 'string' ? this.currentPins().find((pin) => this.digestOf(pin) === digest) : undefined
  }

  private draw(size: number): Uint8Array {
    const bytes = this.random(size)
    if (!(bytes instanceof Uint8Array) || bytes.length !== size) throw new Error(`the random source did not return ${size} bytes`)
    return bytes
  }

  protected freshHandle(): string {
    return `${Pinned.FACET_HANDLE_PREFIX_V06}${b64u(this.draw(32))}`
  }

  private seal(plaintext: Obj, pins: Pinned.UmPinV06[], cty?: string): Obj {
    return this.sealTo(plaintext, pins.map(pinPublic), cty)
  }

  private sealTo(plaintext: Obj, recipients: JweRecipientPublicHybridV06[], cty?: string): Obj {
    const bytes = Buffer.from(this.jcs(plaintext), 'utf8')
    return (cty ? sealDocumentV06(bytes, cty, recipients, this.random, generateP256SecretKeyFips186A22)
      : encryptJweHybridV06(bytes, recipients, this.random, generateP256SecretKeyFips186A22)) as unknown as Obj
  }

  protected refusal(checks: string[]): UmHolderStepV06 {
    return { response: 'refusal', outbound: structuredClone(this.deployment.refusal), prompts: [], checks }
  }

  /** The first current pin, in pairing order, whose signing key verifies the message under `domain`. */
  private authenticate(message: Obj, domain: string): Pinned.UmPinV06 | undefined {
    return this.authenticateInput(message, Pinned.receivedSigningInputV06(domain, message, this.jcs), this.currentPins())
  }

  /** The first of `pins`, in order, whose signing key verifies the message's signature over `input`. */
  private authenticateInput(message: Obj, input: Uint8Array | undefined, pins: Pinned.UmPinV06[]): Pinned.UmPinV06 | undefined {
    const signature = message.signature
    if (!input || !isObj(signature) || Object.keys(signature).sort().join(',') !== 'algorithm,value' || !text(signature.value)) return undefined
    return pins.find((pin) => pin.record.signingKey.algorithm === signature.algorithm
      && Pinned.profileSignatureVerifiesV06(pin.record.signingKey.algorithm, pin.record.signingKey.publicKeySpkiB64, input, signature.value))
  }

  /** The item a party may read under the holder's policy and its own consent and floors, at `expiresAt`. */
  protected providable(item: Item | undefined, party: UmHolderPartyPolicyV06, digest: string, expiresAt: string): Item | undefined {
    if (!item || item.withheld || item.floorMet === false) return undefined
    if (item.consentExpiresAt !== undefined && item.consentExpiresAt < expiresAt) return undefined
    return party.read.includes(item.kind) || item.createdBy === digest ? item : undefined
  }

  // -------------------------------------------------------------------------
  // Pins (Base Section 2.6)
  // -------------------------------------------------------------------------

  /** Pair a record whose digest the pairing channel delivered, under the local name the user gave. */
  pair(record: string | unknown, pairingDigest: string, localName: string): UmHolderStepV06 {
    const old = this.currentPins().find((pin) => pin.localName === localName)
    const result = Pinned.pairPinnedKeyRecordV06(record, /*<test*/this.pairingDigest(record, () => /*test>*/pairingDigest/*<test*/)/*test>*/,
      this.currentPins(), localName, this.jcs, this.parse)
    const prompts = [{ prompt: 'pair', localName, digest: pairingDigest }]
    if (result.outcome !== 'pinned') return { response: 'pair-refused', outbound: null, prompts, checks: [] }
    /*<test*/if (old) this.replacingPin(old, result.pin)/*test>*/
    this.pinList = [...this.currentPins(), result.pin]
    return { response: 'paired', outbound: null, prompts, checks: old ? [HOLDER_CHECKS_V06.rotation] : [] }
  }

  /** The user removes the pin under `localName`. */
  removePin(localName: string): UmHolderStepV06 {
    this.pinList = this.currentPins().filter((pin) => pin.localName !== localName)
    return { response: 'removed', outbound: null, prompts: [], checks: [HOLDER_CHECKS_V06.pinRemoval] }
  }

  /** The holder's policy starts withholding every item of `kind`. */
  withhold(kind: string): UmHolderStepV06 {
    for (const item of this.items) if (item.kind === kind) item.withheld = true
    return { response: 'withheld', outbound: null, prompts: [], checks: [] }
  }

  /** Every item of `kind` leaves the source container. */
  deleteKind(kind: string): UmHolderStepV06 {
    for (let i = this.items.length - 1; i >= 0; i -= 1) if (this.items[i].kind === kind) this.items.splice(i, 1)
    return { response: 'deleted', outbound: null, prompts: [], checks: [] }
  }

  // -------------------------------------------------------------------------
  // Messages
  // -------------------------------------------------------------------------

  /** Answer one inbound message at `now` (RFC 3339 UTC, whole seconds) under the user's decisions. */
  handle(message: unknown, now: string, approvals: UmHolderApprovalsV06 = {}): UmHolderStepV06 {
    if (!WHOLE_SECONDS.test(now)) throw new Error('now is RFC 3339 UTC with whole seconds')
    // No route: no refusal document of the holder's own, so it answers nothing, draws nothing and seals nothing.
    if (!this.route) return { response: 'no-route', outbound: null, prompts: [], checks: [] }
    const deployment = this.route
    // Before any route reads it: a message nested past the bound gets the one fixed refusal, never a throw.
    if (Pinned.nestsDeeperThanV06(message, MAX_MESSAGE_DEPTH)) return this.refusal([HOLDER_CHECKS_V06.unpairedResponse])
    if (isObj(message) && message.messageType === deployment.requestType) return this.handleRequest(message, now, approvals)
    if (isObj(message) && message.messageType === deployment.writeType) return this.handleWrite(message, now)
    if (isObj(message) && typeof message.protected === 'string' && Array.isArray(message.recipients)) return this.handleExchange(message, now, approvals)
    if (isObj(message) && message.messageType === deployment.sessionType) return this.handleSession(message, now, approvals)
    if (isObj(message) && message.messageType === deployment.fetchType) return this.handleFetch(message)
    return this.refusal([HOLDER_CHECKS_V06.unpairedResponse])
  }

  /**
   * A fetch of a stored manifest instance (Base Section 2.5, Storage and serving). A target presentation is never stored,
   * so it is never served from storage. A stored instance that contains an encrypted facet is served only to a requester
   * whose fetch verifies under a current pin; any other fetch of it gets the one fixed refusal. A stored instance is
   * served as stored, so every requester gets the same bytes.
   */
  private handleFetch(fetch: Obj): UmHolderStepV06 {
    const C = HOLDER_CHECKS_V06
    const name = fetch.document
    const stored = typeof name === 'string' && this.config.store && Object.hasOwn(this.config.store, name) ? this.config.store[name] : undefined
    const sealedFacet = Array.isArray(stored?.facets) && stored.facets.some((facet) => isObj(facet) && facet.encryptionProfile !== undefined)
    const authenticated = fetch.holder === this.config.subject && this.authenticate(fetch, this.deployment.fetchDomain) !== undefined
    if (!stored || (sealedFacet && !authenticated)) return this.refusal([C.unpairedResponse, C.storeServing])
    return { response: 'stored', outbound: structuredClone(stored), prompts: [], checks: [C.storeServing] }
  }

  /**
   * A request or a write inside an EXT-OPT Section O4 bilateral session (Base Sections 2.6 and 3.1.3.1, EXT-OPT Section
   * O4.1). The holder verifies the initiator's challenge response under its pins, and through the host's DID resolver
   * only on the DID route without a pin: only a pin-identified counterpart is a paired party, and for any other, including
   * one that DID authentication alone identifies, the holder performs no protected operation and gives the one fixed
   * refusal. A request in the session must verify under that same pin. The holder answers it with its own response as
   * responder and the target presentation as its manifest in the session, sealed to the counterpart's pin, whose proof
   * binds the request hash. A write in the session is the counterpart's: it commits only when it verifies under the
   * counterpart's current pin, and every other write gets the counterpart's never-minted response.
   */
  private handleSession(message: Obj, now: string, approvals: UmHolderApprovalsV06): UmHolderStepV06 {
    const C = HOLDER_CHECKS_V06
    const challenge = isObj(message.challenge) ? message.challenge : {}
    const nonces = isObj(challenge.nonces) ? challenge.nonces : {}
    const input = { initiatorNonce: nonces.initiator as string, responderNonce: nonces.responder as string,
      channelBinding: (challenge.channelBinding ?? null) as never }
    let counterpart: Pinned.UmPinV06 | undefined
    let result = 'refused'
    try {
      const responses = isObj(challenge.responses) ? challenge.responses : {}
      const verdict = verifyBilateralChallengeResponseV06(challenge.session, input, 'initiator', responses.initiator as never,
        { pins: this.currentPins(), ...(this.config.resolveDidKey ? { resolveDidKey: this.config.resolveDidKey } : {}) })
      result = verdict.result
      counterpart = verdict.result === 'pin-identified' ? this.currentPins().find((pin) => pin.localName === verdict.pinLocalName) : undefined
    } catch {
      counterpart = undefined
    }
    if (message.write !== undefined) {
      const write = message.write
      if (!counterpart || message.request !== undefined || !isObj(write) || write.messageType !== this.deployment.writeType)
        return { ...this.refusal([C.unpairedResponse, C.sessionCounterpart]), counterpart: result }
      const answered = this.handleWrite(write, now, counterpart)
      return { ...answered, checks: [...new Set([...answered.checks, C.sessionCounterpart])], counterpart: result }
    }
    const request = isObj(message.request) && message.request.messageType === this.deployment.requestType ? message.request : undefined
    const pin = request ? this.authenticate(request, this.deployment.requestDomain) : undefined
    if (!counterpart || !request || pin?.localName !== counterpart.localName) return this.refusal([C.unpairedResponse, C.sessionCounterpart])
    const answered = this.handleRequest(request, now, approvals)
    if (answered.response !== 'presentation') return { ...answered, checks: [...new Set([...answered.checks, C.sessionCounterpart])] }
    const signer = this.config.signer
    const value = signer.sign(bilateralChallengeSigningInputV06(challenge.session, { ...input, signerRole: 'responder' }))
    return { ...answered, response: 'session', sessionResponse: { signerRole: 'responder', algorithm: signer.algorithm, value: b64u(value) },
      checks: [...new Set([...answered.checks, C.sessionCounterpart])] }
  }

  /**
   * An EXT-EX request (EXT-EX EX.1, EX.2 and EX.5; Base Sections 2.6 and 3.1.3.1). The holder opens the sealed exchange
   * transport document with its own keys and relies on the contribution only when the key of the sender's authority
   * record equals the signing key of a current pin and the frame signature verifies under it; every other sender is
   * unpaired and gets the one fixed refusal. Only `query` names items. A refusal is one denial and an accepted request one
   * grant, each signed by the holder with a fresh `permissionRef` and sealed to the requester's pin; after a grant the
   * target presentation, bound to the request's `frameHash`, is delivered beside it as a sealed manifest instance.
   */
  private handleExchange(sealed: Obj, now: string, approvals: UmHolderApprovalsV06): UmHolderStepV06 {
    const C = HOLDER_CHECKS_V06
    let carriage: Obj | undefined
    try {
      const opened = this.config.opener?.(sealed)
      if (opened?.cty === SEALED_CTY_EXCHANGE_V06) {
        assertExchangeCarriageV06(opened.payload)
        carriage = this.parse(Buffer.from(opened.payload).toString('utf8')) as Obj
      }
    } catch {
      carriage = undefined
    }
    const pin = carriage && this.currentPins().find((p) => Pinned.exchangeSenderMatchesPinV06(carriage, p))
    const signature = carriage && isObj(carriage.signature) ? carriage.signature : undefined
    const verified = pin && carriage && signature && Pinned.profileSignatureVerifiesV06(pin.record.signingKey.algorithm, pin.record.signingKey.publicKeySpkiB64,
      Buffer.from(String(carriage.frameBytes), 'base64url'), signature.signatureBytes)
    const decoded = verified ? Pinned.exchangeFrameBodyV06(carriage?.frameBytes, carriage?.frameHash, this.jcs, this.parse) : undefined
    // EXT-EX EX.0 and EX.1: a frame whose body is not a closed `exchangeBody` is no request, and gets the one fixed refusal.
    const body = Pinned.exchangeBodyShapeHolds(decoded) ? decoded : undefined
    // The sender is paired and the request is malformed: the same outward refusal, with its own local reason.
    if (verified && !body) return this.refusal([C.exchangeSender, C.acceptUnderPin])
    const input = body && isObj(body.input) ? body.input : undefined
    const binding = input && isObj(input.exchangeBinding) ? input.exchangeBinding : undefined
    const tuple = input && isObj(input.permissionTuple) ? input.permissionTuple : undefined
    if (!pin || !carriage || !input || !binding || !tuple) return this.refusal([C.unpairedResponse])
    const checks = [C.exchangeSender, C.exchangeItems]
    const payload = isObj(input.payload) ? input.payload : undefined
    const query = payload?.query
    const party = this.config.parties[pin.localName]
    const requestOk = binding.kind === 'request' && payload?.kind === 'request' && binding.audience === this.config.subject
      && isObj(tuple.resource) && tuple.resource.controllerRef === this.config.subject && text(tuple.purpose)
      && Array.isArray(query) && query.length > 0 && query.every(text) && isObj(body?.signatureProfile)
      && jcs2(body.signatureProfile, this.jcs) === jcs2(signature?.signatureProfile, this.jcs)
    const request = { frameHash: carriage.frameHash as string, binding, tuple }
    const answer = (kind: 'grant' | 'denial', stepChecks: string[], prompts: Obj[], plan?: Plan): UmHolderStepV06 => {
      const outbound = this.permission(kind, request, pin, now)
      if (!outbound) return this.refusal([...new Set([...stepChecks, C.lengthClass])])
      const all = [...stepChecks, C.permission, C.sealUnderPin, ...(this.config.lengthClasses !== undefined ? [C.lengthClass] : [])]
      if (!plan) return { response: kind, outbound, prompts, checks: [...new Set(all)] }
      const built = this.commit(plan, now)
      return { response: kind, outbound, delivery: built.outbound, prompts,
        checks: [...new Set([...all, C.presentationBuild, C.exchangeDelivery, ...built.checks])] }
    }
    if (!requestOk || !party) return answer('denial', [...checks, C.acceptUnderPin], [])
    // Only `query` names items; `optionalRequestRefs` and `resourceMappingRef` name none (Base Section 3.1.3.1).
    const list = (query as string[]).map((kind) => ({ kind, operations: ['read'] }))
    const decided = this.decide({ pin, party, list, group: undefined, purpose: tuple.purpose as string, challenge: request.frameHash }, now, approvals)
    if (!decided.plan) return answer('denial', [...checks, ...decided.checks], decided.prompts)
    return answer('grant', [...checks, ...decided.checks], decided.prompts, decided.plan)
  }

  /**
   * A grant or denial for an EXT-EX request (EXT-EX EX.2 and EX.5): the same members and value forms whatever the reason,
   * a fresh `permissionRef` and `messageId`, the holder's sender authority record, the frame signed under the holder's
   * key, padded to a length class when a set is configured, and sealed to the requester's pin. Undefined when the
   * carriage is longer than the largest class.
   */
  private permission(kind: 'grant' | 'denial', request: { frameHash: string; binding: Obj; tuple: Obj }, pin: Pinned.UmPinV06, now: string): Obj | undefined {
    const X = this.deployment.exchange
    const signer = this.config.signer
    const profile = EXCHANGE_SIGNATURE_PROFILES[signer.algorithm]
    const { binding, tuple } = request
    const subject = this.config.subject
    const permissionRef = this.freshHandle()
    const messageId = this.freshHandle()
    const issuedAt = now.replace(/Z$/, '.000Z')
    const expiresAt = addSeconds(now, this.config.lifetimeSeconds).replace(/Z$/, '.000Z')
    const key = Pinned.signingKeyBytesV06(signer.algorithm, signer.publicKeySpkiB64) ?? Buffer.alloc(0)
    const record = { recordType: 'um:exchange-authority-record', recordVersion: 1, role: 'sender', actorRef: subject, route: 'did', actorIdentifier: subject,
      keyRef: signer.keyRef, keyMaterial: { encodingProfile: profile.keyEncoding, encodingVersion: '1', bytes: b64u(key) },
      authorizationMethod: { id: X.authorizationMethod.id, version: X.authorizationMethod.version, parametersDigest: X.authorizationMethod.parametersDigest },
      trustPolicy: { ref: X.trustPolicy.ref, version: X.trustPolicy.version, digest: X.trustPolicy.digest }, authorityRef: subject, relationship: X.relationship,
      useContext: { method: binding.method, version: binding.version, sessionId: binding.sessionId, exchangeId: binding.exchangeId,
        counterpartRef: tuple.recipient, audienceRef: tuple.recipient, permissionTuple: tuple },
      roleSubjectRef: null, validity: { notBefore: issuedAt, expiresAt },
      currentness: { sourceRef: X.currentness.sourceRef, lineageRef: X.currentness.lineageRef, version: X.currentness.version }, basisEvidence: [] }
    const bindingDigest = b64u(sha256(Buffer.from(this.jcs(record), 'utf8')))
    const body = { revision: 1, input: { format: 'um:exchange-contribution', formatVersion: 1,
      exchangeBinding: { method: binding.method, version: binding.version, kind, sender: subject, audience: tuple.recipient, sessionId: binding.sessionId,
        exchangeId: binding.exchangeId, messageId, requestHash: request.frameHash },
      permissionTuple: tuple, payload: { kind, requestRef: binding.messageId, permissionRef, grantor: subject, decision: kind === 'grant' ? 'granted' : 'denied' },
      issuedAt, expiresAt },
      signatureProfile: profile, authorityBindingDigests: [{ role: 'sender', actorRef: subject, keyRef: signer.keyRef, bindingDigest }], requiredEvidenceDigests: [] }
    const frame = Pinned.exchangeFrameBytesV06(body, this.jcs)
    const carriage: Obj = { carriageType: 'um:exchange-carriage', carriageVersion: 1, format: 'um:exchange-contribution', formatVersion: 1,
      frameBytes: b64u(frame), frameHash: b64u(sha256(frame)),
      signature: { signatureProfile: profile, signatureBytes: SIGNATURE_PLACEHOLDER, signerBindingDigest: bindingDigest }, authorityRecords: [record], evidence: [] }
    if (this.config.lengthClasses !== undefined) {
      const padding = this.padding(carriage)
      if (padding === undefined) return undefined
      carriage.padding = padding
    }
    carriage.signature = { signatureProfile: profile, signatureBytes: b64u(signer.sign(frame)), signerBindingDigest: bindingDigest }
    return this.sealTo(carriage, [/*<test*/this.permissionRecipient(pin, () => /*test>*/pinPublic(pin)/*<test*/)/*test>*/], SEALED_CTY_EXCHANGE_V06)
  }

  private handleRequest(request: Obj, now: string, approvals: UmHolderApprovalsV06): UmHolderStepV06 {
    const C = HOLDER_CHECKS_V06
    const pin = /*<test*/this.requestSender(request, () => /*test>*/this.authenticate(request, this.deployment.requestDomain)/*<test*/)/*test>*/
    if (!pin) return /*<test*/this.unpairedRequest(request, () => /*test>*/this.refusal([C.unpairedResponse])/*<test*/)/*test>*/
    const digest = this.digestOf(pin)
    const items = request.items
    const group = request.group
    const shapeOk = request.holder === this.config.subject && text(request.purpose) && Array.isArray(items) && items.length > 0
      && items.every((item) => isObj(item) && text(item.kind) && Array.isArray(item.operations) && item.operations.length > 0
        && item.operations.every(text) && new Set(item.operations).size === item.operations.length
        && (item.stableTarget === undefined || text(item.stableTarget)) && (item.reader === undefined || (typeof item.reader === 'string' && DIGEST.test(item.reader))))
      && (group === undefined || (Array.isArray(group) && group.length >= 2 && group.every((d) => typeof d === 'string' && DIGEST.test(d))))
    const party = this.config.parties[pin.localName]
    if (!shapeOk || !party) return this.refusal([C.acceptUnderPin])
    const decided = this.decide({ pin, party, list: items as Obj[], group, purpose: request.purpose as string,
      challenge: REQUEST_HASH_RULES[this.deployment.requestHash](request, this.jcs) }, now, approvals)
    if (!decided.plan) return { ...this.refusal(decided.checks), prompts: decided.prompts }
    const built = this.commit(decided.plan, now)
    return { response: 'presentation', outbound: built.outbound, prompts: decided.prompts,
      checks: [...new Set([...decided.checks, C.presentationBuild, C.sealUnderPin, ...built.checks])],
      minted: built.mints.filter((m) => m.stable).map((m) => m.value) }
  }

  /**
   * Every route's phase before acceptance and its acceptance (Base Section 3.1.3.1): the checks that depend only on the
   * request, the pins and the policy for the party; the user's approval; then every item decided before any draw. With a
   * length-class set, a dry run under a zero source measures every padded object first, so an object longer than the
   * largest class is refused before any draw (Base Section 2.5); lengths do not depend on drawn values. No plan: refused.
   */
  private decide(input: { pin: Pinned.UmPinV06; party: UmHolderPartyPolicyV06; list: Obj[]; group: unknown; purpose: string; challenge: string },
    now: string, approvals: UmHolderApprovalsV06): { plan?: Plan; checks: string[]; prompts: Obj[] } {
    const C = HOLDER_CHECKS_V06
    const { pin, party, list, group } = input
    const digest = this.digestOf(pin)
    const groupPins = Array.isArray(group) ? group.map((d) => this.pinByDigest(d)) : undefined
    const readers = list.filter((item) => item.reader !== undefined).map((item) => item.reader as string)
    const checks: string[] = [C.acceptUnderPin]
    if (readers.length > 0) checks.push(C.encryptedFacetReader)
    // Before acceptance: these depend only on the request, the pins and the policy for this party.
    if (groupPins?.some((p) => p === undefined) || new Set(readers).size !== readers.length) return { checks, prompts: [] }
    const label = (kind: unknown) => (typeof kind === 'string' && Object.hasOwn(this.config.labelTable, kind) ? this.config.labelTable[kind] : null)
    const prompts: Obj[] = [{ prompt: 'approve-request', party: pin.localName,
      items: list.map((item) => ({ label: label(item.kind), ...(item.reader !== undefined ? { reader: this.pinByDigest(item.reader)?.localName ?? 'unknown' } : {}) })),
      ...(groupPins ? { group: groupPins.map((p) => (p as Pinned.UmPinV06).localName) } : {}) }]
    if (approvals.request === false) return { checks, prompts }

    // Accepted. Decide every item before any draw, from the request, the pins, the policy and the user's decisions.
    const expiresAt = addSeconds(now, this.config.lifetimeSeconds)
    const decisions = list.map((item): Decision => {
      const ops = item.operations as string[]
      const kind = item.kind as string
      const modeS = item.reader !== undefined
      const readerPin = modeS ? this.pinByDigest(item.reader) : undefined
      const targetAsked = item.stableTarget !== undefined && !modeS
      let approved = false
      if (targetAsked) {
        checks.push(C.stableTarget)
        if (label(kind) !== null/*<test*/ && this.offersStableTarget(item.stableTarget as string, digest, kind)/*test>*/) {
          prompts.push({ prompt: 'approve-stable-target', party: pin.localName, label: label(kind), links: true })
          approved = approvals.stableTargets === true
        }
      }
      let source: Item | undefined
      let named: Mint | undefined
      if (ops.includes('read') && (!modeS || readerPin)) {
        if (targetAsked && item.stableTarget !== 'new') {
          named = this.d2fRequest(item.stableTarget as string, digest, kind)
          source = named ? this.providable(this.items.find((i) => i.id === named?.mapsTo), party, digest, expiresAt) : undefined
          if (!source) {
            named = undefined
            /*<test*/source = this.unrecordedTargetSource(item, party, digest, expiresAt)/*test>*/
          }
        } else {
          source = this.providable(this.items.find((i) => i.kind === kind), party, digest, expiresAt)
        }
      }
      const creation = !source && ops.includes('write.create') && party.create.includes(kind)/*<test*/ && this.offersCreation(kind)/*test>*/
      if (ops.includes('read') && !source) checks.push(C.notProvided)
      if (creation) checks.push(C.creationConsent)
      return { item, ops, kind, modeS, readerPin, approved, source, named, creation }
    })
    const uniqueChecks = [...new Set(checks)]
    if (this.config.notProvided === 'deny' && decisions.some((d) => !d.source && !d.creation)) return { checks: uniqueChecks, prompts }
    const plan: Plan = { purpose: input.purpose, challenge: input.challenge, pin, digest, decisions, groupPins: groupPins as Pinned.UmPinV06[] | undefined }
    if (this.config.lengthClasses !== undefined) {
      const real = this.random
      this.random = (size) => new Uint8Array(size)
      let fits: boolean
      try {
        fits = this.build(plan, now) !== undefined
      } finally {
        this.random = real
      }
      if (!fits) return { checks: [...uniqueChecks, C.lengthClass], prompts }
    }
    return { plan, checks: uniqueChecks, prompts }
  }

  /** Build an accepted plan's presentation and commit its mint-table changes. */
  private commit(plan: Plan, now: string): Built {
    const built = this.build(plan, now) as Built
    this.mints.push(...built.mints)
    for (const { mint, consent } of built.renewed) mint.consent = consent
    return built
  }

  /** Base Section 2.5: the U+0020 run that brings `sized` to the smallest class not below its JCS length with `padding` empty. */
  private padding(sized: Obj): string | undefined {
    const length = Buffer.byteLength(this.jcs({ ...sized, padding: '' }), 'utf8')
    const target = [...(this.config.lengthClasses ?? [])].sort((a, b) => a - b).find((c) => c >= length)
    return target === undefined ? undefined : ' '.repeat(target - length)
  }

  /**
   * Build the presentation for an accepted plan at `issuedAt`. Draw order: the root @id, then per item in request order
   * its draws, then the seal. Undefined when a padded object is longer than the largest length class.
   */
  private build(plan: Plan, issuedAt: string): Built | undefined {
    const C = HOLDER_CHECKS_V06
    const { purpose, challenge, pin, digest, decisions, groupPins } = plan
    const expiresAt = addSeconds(issuedAt, this.config.lifetimeSeconds)
    const classes = this.config.lengthClasses !== undefined
    const checks: string[] = []
    const signer = this.config.signer
    const rootId = this.freshHandle()
    const facets: Obj[] = []
    const consents: Obj[] = []
    const mints: Mint[] = []
    const renewed: { mint: Mint; consent: Mint['consent'] }[] = []
    const consentFor = (facetRef: string, id: string, scope: string[]) =>
      ({ '@id': id, '@type': 'um:Consent', facetRef, scope, purpose, grantedAt: issuedAt, expiresAt })
    const entityOf = (source: Item, id: string) => ({ ...(isObj(source.facet.entity) ? source.facet.entity : {}), '@id': id })
    for (const d of decisions) {
      if (d.source && !d.modeS) {
        const drawn = this.freshHandle()
        const scope = ['read', ...(d.ops.includes('write.update') && d.source && (this.config.parties[pin.localName].write.includes(d.source.kind)
          || d.source.createdBy === digest) ? ['write.update'] : [])]
        const grant = { scope, purpose, grantedAt: issuedAt, expiresAt }
        let id = drawn
        if (d.named && d.approved) {
          id = d.named.value
          renewed.push({ mint: d.named, consent: grant })
        } else {
          const source = d.source
          const mint: Mint = /*<test*/this.facetMint(d, source, drawn, digest, grant, () => (/*test>*/{ value: drawn, stable: d.item.stableTarget === 'new' && d.approved,
            kind: 'facet', itemKind: source.kind, mapsTo: source.id, written: false, pinDigest: digest, consent: grant }/*<test*/))/*test>*/
          id = mint.value
          mints.push(mint)
        }
        const entityId = this.freshHandle()
        const consentId = this.freshHandle()
        facets.push({ ...d.source.facet, '@id': id, entity: entityOf(d.source, entityId) })
        consents.push(consentFor(id, consentId, scope))
      } else if (d.source && d.modeS && d.readerPin) {
        const readerPin = d.readerPin
        const facetHandle = /*<test*/this.sealedFacetHandle(() => /*test>*/this.freshHandle()/*<test*/)/*test>*/
        const entityId = this.freshHandle()
        const consentId = this.freshHandle()
        const descriptor: Obj = { '@id': facetHandle, '@type': ['um:Entity', 'um:SealedFacetDescriptor'], boundTo: rootId, subject: this.config.subject,
          issuedAt, expiresAt, facet: { ...d.source.facet, entity: entityOf(d.source, entityId) }, consents: [consentFor(facetHandle, consentId, ['read'])],
          audience: d.readerPin.record.keyAgreement.kid }
        // Evidence for the facet's own floors only (Base Section 2.3.1), each device under a fresh @id.
        const floored = d.source.facet.requiredLiveness !== undefined || d.source.facet.requiredAssuranceClass !== undefined
        const evidence = floored ? d.source.evidence : undefined
        if (evidence?.livenessAttestation !== undefined) descriptor.livenessAttestation = structuredClone(evidence.livenessAttestation)
        if (evidence?.devices !== undefined) descriptor.devices = evidence.devices.map((device) => ({ ...structuredClone(device), '@id': this.freshHandle() }))
        if (descriptor.livenessAttestation !== undefined || descriptor.devices !== undefined) checks.push(C.descriptorEvidence)
        const signatureFields = { algorithm: signer.algorithm, canonicalization: 'JCS-RFC8785', keyRef: signer.keyRef, created: issuedAt }
        if (classes) {
          const padding = this.padding({ ...descriptor, descriptorSignature: { ...signatureFields, value: SIGNATURE_PLACEHOLDER } })
          if (padding === undefined) return undefined
          descriptor.padding = padding
          checks.push(C.lengthClass)
        }
        const value = signer.sign(Buffer.from(Pinned.sealedFacetDescriptorSigningInputV06(descriptor, this.jcs), 'utf8'))
        descriptor.descriptorSignature = { ...signatureFields, value: b64u(value) }
        const entity = /*<test*/this.sealDescriptor(descriptor, readerPin, () => /*test>*/this.seal(descriptor, [readerPin])/*<test*/)/*test>*/
        facets.push({ '@id': facetHandle, '@type': 'um:Facet', encryptionProfile: Pinned.SEALED_FACET_PROFILE_V06, entity })
      } else if (d.creation) {
        const ref = this.freshHandle()
        const consentId = this.freshHandle()
        const grant = { scope: ['write.create'], purpose, grantedAt: issuedAt, expiresAt }
        mints.push({ value: ref, stable: d.item.stableTarget === 'new' && d.approved, kind: 'creation', itemKind: d.kind, mapsTo: null, written: false,
          pinDigest: digest, consent: grant })
        consents.push(consentFor(ref, consentId, ['write.create']))
      }/*<test*/ else {
        mints.push(...this.unprovidedMints(d, digest, { scope: ['read'], purpose, grantedAt: issuedAt, expiresAt }))
      }/*test>*/
    }
    const root: Obj = { '@context': V06_CONTEXT, '@id': rootId, '@type': groupPins ? ['um:Manifest'] : ['um:Manifest', 'um:TargetPresentation'],
      manifestVersion: '0.6', subject: this.config.subject, issuedAt, expiresAt, ...(facets.length > 0 ? { facets } : {}), ...(consents.length > 0 ? { consents } : {}) }
    const signature = { algorithm: signer.algorithm, canonicalization: 'JCS-RFC8785', keyRef: signer.keyRef, created: issuedAt, publicKeySpkiB64: signer.publicKeySpkiB64 }
    const audience = pin.record.keyAgreement.kid
    // Only a target presentation pads its root; a group presentation is not one (Base Section 2.5).
    if (classes && !groupPins) {
      const padding = this.padding({ ...root, signature: { ...signature, value: SIGNATURE_PLACEHOLDER },
        presentationProof: { proofType: 'did-auth', challenge, audience, created: issuedAt, proofValue: SIGNATURE_PLACEHOLDER } })
      if (padding === undefined) return undefined
      root.padding = padding
      checks.push(C.lengthClass)
    }
    let manifest: Obj = { ...root, signature: { ...signature, value: b64u(signer.sign(Buffer.from(manifestSigningInputV06(root, this.jcs), 'utf8'))) } }
    if (!groupPins) {
      const proofValue = b64u(signer.sign(presentationProofPayloadV06(manifest, challenge, audience, issuedAt, this.jcs)))
      manifest = { ...manifest, presentationProof: { proofType: 'did-auth', challenge, audience, created: issuedAt, proofValue } }
    }
    const recipients = groupPins ?? [pin]
    const outbound = this.sealTo(manifest, /*<test*/this.presentationRecipients(recipients, groupPins !== undefined, () => /*test>*/recipients.map(pinPublic)/*<test*/)/*test>*/,
      SEALED_CTY_MANIFEST_V06)
    return { outbound, mints, renewed, checks: [...new Set(checks)] }
  }

  /**
   * D2-F for a request that names a stable write target: the target is stable, bound to the requester's current pin,
   * of the requested kind, and maps to an item in the container. Whether the holder provides that item is decided next.
   */
  protected d2fRequest(value: string, digest: string, kind: string): Mint | undefined {
    const mint = this.mints.find((m) => m.value === value)
    if (!mint || !mint.stable || mint.kind !== 'facet' || mint.pinDigest !== digest || mint.itemKind !== kind || mint.mapsTo === null) return undefined
    return mint
  }

  /**
   * D2-F for a write (Base Section 3.1.3.1, "Writes"): the value was recorded with the sender's current pin; the write
   * verifies under that pin over its complete contents, under the write route; the governing consent is satisfied at
   * `now`; the nonce is new; and the value maps to a creation not yet written (`write.create`) or to an item the holder
   * holds and still authorizes for that pin and operation (`write.update`). Every other case gets the never-minted
   * response. Inside an O4 session, `session` is the counterpart's pin: the counterpart is the sender, only its pin may
   * verify the write, and arrival in the session authenticates nothing.
   */
  private handleWrite(write: Obj, now: string, session?: Pinned.UmPinV06): UmHolderStepV06 {
    const C = HOLDER_CHECKS_V06
    const deployment = this.deployment
    const route = /*<test*/this.writeRoute(() => /*test>*/this.deploymentRoute/*<test*/)/*test>*/
    const signer = this.authenticateInput(write, route.input(write), session ? [session] : this.currentPins())
    const pin = session ?? signer
    if (!pin) return this.refusal([C.unpairedResponse, ...route.checks])
    const digest = this.digestOf(pin)
    const party = this.config.parties[pin.localName]
    const mint = this.mints.find((m) => m.value === write.target)
    const nonceKey = `${digest} ${String(write.nonce)}`
    let commit: (() => void) | undefined
    let status: string | undefined
    const bound = signer !== undefined && mint !== undefined
      && (/*<test*/this.writeBound(write, mint, digest, () => /*test>*/mint.pinDigest === digest && route.verifies(write, mint.pinDigest, this.currentPins())/*<test*/)/*test>*/)
    if (party && mint && bound && write.holder === this.config.subject && text(write.operation) && text(write.purpose) && text(write.nonce) && isObj(write.content)
        && mint.consent.scope.includes(write.operation) && mint.consent.purpose === write.purpose
        && mint.consent.grantedAt <= now && now < mint.consent.expiresAt && !this.nonces.has(nonceKey)) {
      const content = write.content as Obj
      if (write.operation === 'write.create' && mint.kind === 'creation' && !mint.written) {
        /*<test*/status = this.creationStatus(mint)/*test>*/
        if (status === undefined) commit = () => {
          const { '@id': _id, ...entity } = content
          const item = this.addItem({ kind: mint.itemKind, facet: { '@type': 'um:Facet', entity: { ...entity, '@type': 'um:Entity' } }, createdBy: digest })
          this.items.push(item)
          mint.written = true
          mint.kind = 'facet'
          mint.mapsTo = item.id
        }
      } else if (write.operation === 'write.update' && mint.kind === 'facet') {
        const item = this.items.find((i) => i.id === mint.mapsTo)
        /*<test*/status = item ? this.updateStatus(item) : undefined/*test>*/
        if (status === undefined && item && !item.withheld
          && (/*<test*/this.updateAuthorized(item, party, digest, () => /*test>*/party.write.includes(item.kind) || item.createdBy === digest/*<test*/)/*test>*/)) {
          commit = () => {
            const { '@id': _id, ...entity } = content
            item.facet = { ...item.facet, entity: { ...entity, '@type': 'um:Entity' } }
          }
        }
      }
    }
    if (commit) {
      this.nonces.add(nonceKey)
      commit()
    }
    const response = commit ? deployment.writeCommitted : status !== undefined ? { ...deployment.writeRefused, status } : deployment.writeRefused
    const outbound = this.seal(structuredClone(response), [pin])
    return { response: 'write-response', outbound, prompts: [], checks: [C.writeDecision, C.sealUnderPin, ...route.checks], written: commit !== undefined }
  }

  /*<test*/
  // -------------------------------------------------------------------------
  // Extension points (test variant only). Each gets the production behaviour as `core`, computed at the call site, and
  // returns `core()`, or the neutral value that production uses. Only the test mode's own subclass overrides them.
  // -------------------------------------------------------------------------

  /** Extension point: the digest that a pairing checks the record against, which is the pairing channel's. */
  protected pairingDigest(_record: unknown, core: () => string): string {
    return core()
  }

  /** Extension point: called when a pairing replaces the pin `old` with `next`, before the pin list changes. Does nothing. */
  protected replacingPin(_old: Pinned.UmPinV06, _next: Pinned.UmPinV06): void {}

  /** Extension point: the current pin whose signing key verifies a request under the request domain. */
  protected requestSender(_request: Obj, core: () => Pinned.UmPinV06 | undefined): Pinned.UmPinV06 | undefined {
    return core()
  }

  /** Extension point: the answer to a request that no current pin authenticates, which is the one fixed refusal. */
  protected unpairedRequest(_request: Obj, core: () => UmHolderStepV06): UmHolderStepV06 {
    return core()
  }

  /** Extension point: whether the holder asks the user to approve a requested stable write target. Always. */
  protected offersStableTarget(_value: string, _digest: string, _kind: string): boolean {
    return true
  }

  /** Extension point: the item for a named stable write target that no recorded value maps to. None. */
  protected unrecordedTargetSource(_item: Obj, _party: UmHolderPartyPolicyV06, _digest: string, _expiresAt: string): Item | undefined {
    return undefined
  }

  /** Extension point: whether a request may get a creation consent for `kind` that policy allows. Always. */
  protected offersCreation(_kind: string): boolean {
    return true
  }

  /** Extension point: the mint-table entry for a provided facet whose `@id` is the fresh draw `drawn`. */
  protected facetMint(_d: Decision, _source: Item, _drawn: string, _digest: string, _consent: Mint['consent'], core: () => Mint): Mint {
    return core()
  }

  /** Extension point: mint-table entries for a request item that the presentation neither provides nor offers to create. None. */
  protected unprovidedMints(_d: Decision, _digest: string, _consent: Mint['consent']): Mint[] {
    return []
  }

  /** Extension point: the `@id` of a sealed-facet descriptor, a fresh handle. */
  protected sealedFacetHandle(core: () => string): string {
    return core()
  }

  /** Extension point: a sealed-facet descriptor sealed to its reader's pin. */
  protected sealDescriptor(_descriptor: Obj, _readerPin: Pinned.UmPinV06, core: () => Obj): Obj {
    return core()
  }

  /** Extension point: the recipients of a presentation, the keys of each pin and nothing resolved. */
  protected presentationRecipients(_pins: Pinned.UmPinV06[], _group: boolean, core: () => JweRecipientPublicHybridV06[]): JweRecipientPublicHybridV06[] {
    return core()
  }

  /** Extension point: the recipient of an EXT-EX grant or denial, the keys of the requester's pin. */
  protected permissionRecipient(_pin: Pinned.UmPinV06, core: () => JweRecipientPublicHybridV06): JweRecipientPublicHybridV06 {
    return core()
  }

  /** Extension point: the write route, which is the one built from the deployment's write input. */
  protected writeRoute(core: () => UmHolderWriteRouteV06): UmHolderWriteRouteV06 {
    return core()
  }

  /** Extension point: whether a write is bound to the recorded value: recorded with the sender's pin and verified under it. */
  protected writeBound(_write: Obj, _mint: Mint, _digest: string, core: () => boolean): boolean {
    return core()
  }

  /** Extension point: a refusal status for a creation write that would otherwise commit. None. */
  protected creationStatus(_mint: Mint): string | undefined {
    return undefined
  }

  /** Extension point: a refusal status for an update write to `item`. None. */
  protected updateStatus(_item: Item): string | undefined {
    return undefined
  }

  /** Extension point: whether the sender's policy, or its creation of the item, allows an update to `item`. */
  protected updateAuthorized(_item: Item, _party: UmHolderPartyPolicyV06, _digest: string, core: () => boolean): boolean {
    return core()
  }

  /** Test interface: the pins, the mint table and the container, in a fixed form. Not reachable from the package index. */
  [HOLDER_INSPECT_V06](): Obj {
    return {
      pins: this.currentPins().map((pin) => ({ localName: pin.localName, digest: this.digestOf(pin) })),
      mints: this.mints.map((m) => ({ value: m.value, stable: m.stable, kind: m.kind, itemKind: m.itemKind, mapsTo: m.mapsTo, written: m.written,
        pinDigest: m.pinDigest })),
      container: this.items.map((item) => ({ id: item.id, kind: item.kind, withheld: item.withheld === true, ...(item.createdBy ? { createdBy: item.createdBy } : {}),
        facet: item.facet })),
    }
  }
  /*test>*/
}
