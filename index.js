// Public SDK surface. Anything under src/ that is not re-exported here is internal and may change.

/** Build a service-side verifier: `check(req, body, { action, recipient })` allows or denies one request and receipts the decision. */
export { createVerifier } from './src/verifier.js';

/** Check a parsed receipt array offline: signatures and hash chain. Returns `{ ok, count, brokenAt?, reason? }`. */
export { verifyChain } from './src/receipts.js';

/** Call a Writ service with a signed mandate and agent key. Returns `{ status, json }`. */
export { signedFetch } from './src/client.js';

/** Build the Writ headers for one request, for use with any HTTP client. */
export { signHeaders } from './src/client.js';

/** Sign a mandate object with the user's Ed25519 private key. Returns `{ mandate, sig }`. */
export { signMandate } from './src/mandate.js';

/** Check a mandate against the closed schema (fields, types, 24h lifetime). Returns `{ ok, reason? }`. */
export { validateMandate } from './src/mandate.js';

/** SHA-256 digest of a signed mandate, as carried in the `writ-mandate-digest` header. */
export { mandateDigest } from './src/mandate.js';

/** Generate an Ed25519 key pair as KeyObjects (`{ publicKey, privateKey }`). */
export { generate } from './src/keys.js';

/** Encode a public KeyObject as the 32-byte base64url string used in keyids and the trusted-key fields. */
export { rawPublic } from './src/keys.js';
