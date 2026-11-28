// The canonical stack: di-sd-primitives with the P14 comparator changes in canonicalize and group.
export * from '../../node_modules/@digitalbazaar/di-sd-primitives/lib/index.js';
export {canonicalize,canonizeProof,hashCanonizedProof,labelReplacementCanonicalizeJsonLd,labelReplacementCanonicalizeNQuads} from './canonicalize.mjs';
export {canonicalizeAndGroup} from './group.mjs';
