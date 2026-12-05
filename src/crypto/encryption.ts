/**
 * Zero-knowledge encryption primitives.
 *
 * The KEK (Key Encryption Key) is delivered via URL fragment by the Atol
 * authorize endpoint. The wrapped DEK (Data Encryption Key) arrives as
 * an ID token claim. The client unwraps the DEK locally and hands the
 * KEK to the vault (see `./kek-vault.ts`) so silent-auth refreshes can
 * rehydrate the DEK without a password prompt.
 *
 * This module stays intentionally small: fragment parsing, byte
 * conversion helpers, and the one-shot unwrap. DEK persistence is the
 * vault's job, not this module's.
 */

import { base64ToBytes } from './base64url'

/**
 * Extract the KEK from the URL fragment and clean up immediately.
 * The fragment is set by the Atol authorize endpoint: `#atol_enc_key=base64(kek)`.
 * Returns null when not present.
 */
export function extractKEKFromFragment(): string | null {
  const hash = window.location.hash
  if (!hash) return null

  const params = new URLSearchParams(hash.substring(1))
  const kek = params.get('atol_enc_key')

  // Treat an empty value (`#atol_enc_key=`) as "not present" so callers
  // can rely on the non-null return shape. Without this guard callers
  // would later crash at atob/base64 decode.
  if (!kek) return null

  params.delete('atol_enc_key')
  const remaining = params.toString()
  const newHash = remaining ? '#' + remaining : ''
  window.history.replaceState(
    {},
    document.title,
    window.location.pathname + window.location.search + newHash,
  )

  return kek
}

/**
 * Decode a base64 / base64url string into raw bytes. Accepts either
 * the "+/" standard alphabet or the "-_" URL-safe alphabet, with or
 * without padding. The Atol authorize endpoint emits base64url without
 * padding; older servers may emit padded base64.
 *
 * Thin alias over the shared decoder in `./base64url` -- kept exported
 * under this name because it is part of the public API.
 */
export function kekBase64ToBytes(b64: string): Uint8Array {
  return base64ToBytes(b64)
}

/**
 * Unwrap a DEK using the KEK via AES-256-GCM (Web Crypto API). The
 * v2 wire format is `v2.base64url(nonce || ciphertext || tag)`.
 * Historical unversioned blobs retain their original decoding path.
 *
 * Kept as a public utility so callers that prefer to own DEK lifetime
 * themselves (e.g. tests, or frontends that intentionally avoid
 * persisting the DEK across reloads) can unwrap without pulling in the
 * vault machinery.
 */
export async function unwrapDEK(
  kekBase64: string,
  wrappedDEKBase64: string,
): Promise<Uint8Array> {
  const kek = kekBase64ToBytes(kekBase64)
  try {
    return await unwrapDEKWithKEK(kek, wrappedDEKBase64)
  } finally {
    kek.fill(0)
  }
}

/** Internal unwrap shared by the public helper and the device KEK vault. */
export async function unwrapDEKWithKEK(
  kek: Uint8Array,
  formatted: string,
): Promise<Uint8Array> {
  const isV2 = formatted.startsWith('v2.')
  const encoded = isV2 ? formatted.slice(3) : formatted
  if (isV2) {
    // A v2 envelope contains 12 bytes of nonce, 32 of ciphertext, and
    // 16 of tag. Require the exact unpadded base64url representation.
    if (kek.length !== 32 || encoded.length !== 80 || /[^A-Za-z0-9_-]/.test(encoded)) {
      throw new Error('unwrapDEK: invalid v2 wrapped DEK or KEK length')
    }
  } else if (kek.length !== 16 && kek.length !== 24 && kek.length !== 32) {
    throw new Error(`unwrapDEK: KEK must be 16/24/32 bytes, got ${kek.length}`)
  }
  const wrapped = base64ToBytes(encoded)
  if (wrapped.length < 12 + 16) {
    throw new Error('unwrapDEK: wrapped DEK shorter than nonce+tag')
  }

  const nonce = wrapped.slice(0, 12)
  const key = await crypto.subtle.importKey(
    'raw',
    kek as BufferSource,
    { name: 'AES-GCM' },
    false,
    ['decrypt'],
  )
  const params: AesGcmParams = { name: 'AES-GCM', iv: nonce.buffer as ArrayBuffer }
  if (isV2) params.additionalData = new TextEncoder().encode('atol.dek.wrap.v2')
  const plaintext = await crypto.subtle.decrypt(params, key, wrapped.slice(12))
  return new Uint8Array(plaintext)
}
