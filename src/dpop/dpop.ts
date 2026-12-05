/**
 * DPoP (RFC 9449) client implementation.
 *
 * This module owns the per-tab proof keypair used for sender-constrained
 * tokens, plus the proof-JWT builder used for token-endpoint and protected
 * resource requests.
 *
 * Design choices:
 *   - Keys are non-exportable CryptoKey objects (`extractable: false`).
 *     XSS can use them to sign but cannot exfiltrate the private bytes.
 *   - Every authorization gets a new key. A full redirect stages only its
 *     opaque CryptoKey handles in IndexedDB until the matching callback
 *     consumes them; iframe grants keep the key in memory.
 *   - ML-DSA-87 uses native WebCrypto. Explicit ES256 uses the same
 *     private-key custody for legacy issuers.
 *
 * A null manager means WebCrypto could not generate the requested key.
 */

import { bytesToBase64Url, stringToBase64Url } from "../crypto/base64url"
import { calculateJwkThumbprint, importJWK, type JWK } from "jose"

/** Optional per-proof inputs (RFC 9449 resource access + server nonce). */
export interface DPoPProofOptions {
  /**
   * Access token being presented. When set, the proof carries an `ath`
   * claim (base64url(SHA-256(accessToken))) binding the proof to that
   * token, as required for DPoP-authenticated resource-server requests
   * (RFC 9449 §4.3 / §7). Omit at the token endpoint.
   */
  accessToken?: string
  /**
   * Server-issued nonce (RFC 9449 §8). When the AS/RS rejects a proof
   * with `use_dpop_nonce` + a `DPoP-Nonce` header, re-sign with that
   * nonce and retry.
   */
  nonce?: string
}

/** The RFC 9964 ML-DSA-87 algorithm identifier. */
export const ML_DSA_87 = "ML-DSA-87"

/** Check native public-key import before starting a strict authorization. */
export async function assertMLDSA87VerificationSupport(): Promise<void> {
  if (typeof globalThis.crypto?.subtle?.verify !== "function") {
    throw new Error("WebCrypto ML-DSA-87 verification is unavailable")
  }
  try {
    // This synthetic public encoding probes the same import path as a JWKS key.
    // It is discarded and never used to verify a token.
    await importJWK(
      { kty: "AKP", alg: ML_DSA_87, pub: "A".repeat(3456), key_ops: ["verify"] },
      ML_DSA_87,
    )
  } catch {
    throw new Error("WebCrypto ML-DSA-87 verification is unavailable")
  }
}

/** Proof signature algorithms available through the browser's WebCrypto implementation. */
export type DPoPAlgorithm = "ES256" | typeof ML_DSA_87

export interface DPoPPublicJWK extends JsonWebKey {
  /** RFC 9964 public-key byte string (base64url), present for AKP. */
  pub?: string
}

export interface DPoPKeyManager {
  /** Sign a proof for a specific (method, url) pair, plus optional ath/nonce. */
  signProof(method: string, url: string, options?: DPoPProofOptions): Promise<string>
  /** Public JWK -- used by the server to compute `cnf.jkt`. */
  publicJWK(): Promise<DPoPPublicJWK>
  /** RFC 7638 SHA-256 thumbprint expected in a bound token's `cnf.jkt`. */
  thumbprint(): Promise<string>
}

const managerKeys = new WeakMap<DPoPKeyManager, CryptoKeyPair>()
const MAX_DPOP_PROOF_BYTES = 24 << 10
const P256_COORDINATE = /^[A-Za-z0-9_-]{43}$/
const ML_DSA_87_PUBLIC_KEY = /^[A-Za-z0-9_-]{3456}$/

function canonicalPublicJWK(
  exported: DPoPPublicJWK,
  algorithm: DPoPAlgorithm,
): DPoPPublicJWK {
  if (algorithm === ML_DSA_87) {
    if (
      exported.kty !== "AKP" ||
      exported.alg !== algorithm ||
      typeof exported.pub !== "string" ||
      exported.pub.length !== 3456 ||
      !ML_DSA_87_PUBLIC_KEY.test(exported.pub) ||
      "priv" in exported
    ) {
      throw new Error("DPoP: exported ML-DSA-87 public key is invalid")
    }
    return { kty: "AKP", alg: algorithm, pub: exported.pub }
  }
  if (
    exported.kty !== "EC" ||
    exported.crv !== "P-256" ||
    typeof exported.x !== "string" ||
    !P256_COORDINATE.test(exported.x) ||
    typeof exported.y !== "string" ||
    !P256_COORDINATE.test(exported.y) ||
    typeof exported.d === "string"
  ) {
    throw new Error("DPoP: exported public key is invalid")
  }
  return {
    crv: "P-256",
    kty: "EC",
    x: exported.x,
    y: exported.y,
  }
}

function proofAlgorithm(keyPair: CryptoKeyPair): DPoPAlgorithm | null {
  const { publicKey, privateKey } = keyPair
  if (
    privateKey.type !== "private" ||
    privateKey.extractable !== false ||
    privateKey.usages.length !== 1 ||
    privateKey.usages[0] !== "sign" ||
    publicKey.type !== "public"
  ) {
    return null
  }
  const privateAlgorithm = privateKey.algorithm as EcKeyAlgorithm
  const publicAlgorithm = publicKey.algorithm as EcKeyAlgorithm
  if (
    privateAlgorithm.name === ML_DSA_87 &&
    publicAlgorithm.name === ML_DSA_87
  ) {
    return ML_DSA_87
  }
  if (
    privateAlgorithm.name === "ECDSA" &&
    privateAlgorithm.namedCurve === "P-256" &&
    publicAlgorithm.name === "ECDSA" &&
    publicAlgorithm.namedCurve === "P-256"
  ) {
    return "ES256"
  }
  return null
}

/**
 * Rebuild a manager around a structured-cloned, non-exportable key pair.
 *
 * This is package-internal authorization-navigation plumbing. It is not
 * exported from the package root: callers should never receive raw private
 * key handles.
 */
export function restoreDPoPKeyManager(keyPair: CryptoKeyPair): DPoPKeyManager {
  const restoredAlgorithm = proofAlgorithm(keyPair)
  if (!restoredAlgorithm) {
    throw new Error("DPoP: stored authorization key is invalid")
  }
  const algorithm = restoredAlgorithm

  // Cache only the canonical public members. WebCrypto exports metadata such
  // as `key_ops: []` for a signing-only key pair; that metadata is not part of
  // the public verification key and must not enter a DPoP proof header.
  let cachedJWK: DPoPPublicJWK | null = null
  let cachedThumbprint: string | null = null
  async function pubJWK(): Promise<DPoPPublicJWK> {
    if (!cachedJWK) {
      cachedJWK = canonicalPublicJWK(
        await crypto.subtle.exportKey("jwk", keyPair.publicKey),
        algorithm,
      )
    }
    return { ...cachedJWK }
  }

  const manager: DPoPKeyManager = {
    async publicJWK() {
      return pubJWK()
    },
    async thumbprint() {
      if (!cachedThumbprint) {
        cachedThumbprint = await calculateJwkThumbprint(
          (await pubJWK()) as JWK,
          "sha256",
        )
      }
      return cachedThumbprint
    },
    async signProof(
      method: string,
      url: string,
      options?: DPoPProofOptions,
    ): Promise<string> {
      const jwk = await pubJWK()
      const header = {
        typ: "dpop+jwt",
        alg: algorithm,
        jwk,
      }
      const payload: Record<string, unknown> = {
        jti: newJTI(),
        htm: method.toUpperCase(),
        htu: canonicalizeURL(url),
        iat: Math.floor(Date.now() / 1000),
      }
      if (options?.accessToken) {
        payload.ath = await accessTokenHash(options.accessToken)
      }
      if (options?.nonce) {
        payload.nonce = options.nonce
      }
      const headerB64 = stringToBase64Url(JSON.stringify(header))
      const payloadB64 = stringToBase64Url(JSON.stringify(payload))
      const signingInput = `${headerB64}.${payloadB64}`

      const sigRaw = await crypto.subtle.sign(
        algorithm === "ES256" ? { name: "ECDSA", hash: "SHA-256" } : algorithm,
        keyPair.privateKey,
        new TextEncoder().encode(signingInput),
      )
      const sigB64 = bytesToBase64Url(new Uint8Array(sigRaw))
      const proof = `${signingInput}.${sigB64}`
      if (proof.length > MAX_DPOP_PROOF_BYTES) {
        throw new Error("DPoP: proof exceeds size limit")
      }
      return proof
    },
  }
  managerKeys.set(manager, keyPair)
  return manager
}

/** Return the opaque key handles for package-internal navigation storage. */
export function dpopKeyPair(manager: DPoPKeyManager): CryptoKeyPair {
  const keyPair = managerKeys.get(manager)
  if (!keyPair) {
    throw new Error("DPoP: key manager was not created by this SDK")
  }
  return keyPair
}

/** Reject a missing or non-current proof key before signing in strict mode. */
export function assertMLDSA87DPoPKey(keyPair: CryptoKeyPair | null): void {
  if (!keyPair || proofAlgorithm(keyPair) !== ML_DSA_87) {
    throw new Error("DPoP: ML-DSA-87 is required for the authorization key")
  }
}

/**
 * Create a per-tab DPoP key manager. Returns null when WebCrypto is not
 * available for the requested algorithm. The browser auth client treats
 * creation failure as fatal under its default ML-DSA-87 policy.
 */
export async function createDPoPKeyManager(
  algorithm: DPoPAlgorithm = ML_DSA_87,
): Promise<DPoPKeyManager | null> {
  if (typeof crypto === "undefined" || typeof crypto.subtle === "undefined") {
    return null
  }
  let keyPair: CryptoKey | CryptoKeyPair
  try {
    keyPair = algorithm === ML_DSA_87
      ? await crypto.subtle.generateKey(algorithm, false, ["sign", "verify"])
      : await crypto.subtle.generateKey(
          { name: "ECDSA", namedCurve: "P-256" },
          false,
          ["sign"],
        )
  } catch {
    return null
  }
  if (!("privateKey" in keyPair) || proofAlgorithm(keyPair) !== algorithm) {
    throw new Error("DPoP: WebCrypto returned an unexpected proof key")
  }
  return restoreDPoPKeyManager(keyPair)
}

/** RFC 9449 §4.2 htu canonicalization: scheme + authority + path, no query/fragment. */
function canonicalizeURL(raw: string): string {
  let u: URL
  try {
    u = new URL(raw)
  } catch {
    // A non-canonical htu (query/fragment still attached, or a relative
    // URL) is rejected by the server. Fail loud here rather than ship a
    // malformed proof that produces a confusing 400 at the endpoint.
    throw new Error(`DPoP: cannot canonicalize htu, invalid URL: ${raw}`)
  }
  u.search = ""
  u.hash = ""
  return u.toString()
}

/** base64url(SHA-256(accessToken)) for the RFC 9449 `ath` claim. */
async function accessTokenHash(accessToken: string): Promise<string> {
  const digest = await crypto.subtle.digest(
    "SHA-256",
    new TextEncoder().encode(accessToken),
  )
  return bytesToBase64Url(new Uint8Array(digest))
}

/** A reasonably unique jti. The server's replay cache does the enforcement. */
function newJTI(): string {
  if (typeof crypto.randomUUID === "function") {
    return crypto.randomUUID()
  }
  const bytes = new Uint8Array(16)
  crypto.getRandomValues(bytes)
  return bytesToBase64Url(bytes)
}
