import { base64ToBytes, bytesToBase64Url } from '../crypto/base64url'
import type { OrdinaryAuthorizationRecord } from './ordinary-authorization-model'

/** Recognizes the predecessor's stored proof envelope for retirement only. */
export function legacyOrdinaryAuthorizationProofDeadline(
  value: unknown,
  kind: 1 | 2,
): bigint | null {
  if (typeof value !== 'string' || value.length !== 78) return null
  try {
    const raw = base64ToBytes(value)
    if (raw.length !== 58 || bytesToBase64Url(raw) !== value || raw[0] !== 1 || raw[1] !== kind) return null
    let deadline = 0n
    for (let index = 18; index < 26; index++) {
      deadline = (deadline << 8n) | BigInt(raw[index])
    }
    return deadline > 0n ? deadline : null
  } catch {
    return null
  }
}

export function isLegacyOrdinaryAuthorizationRecord(record: OrdinaryAuthorizationRecord): boolean {
  const attempt = new URLSearchParams(record.form).get('atol_attempt_capability')
  return legacyOrdinaryAuthorizationProofDeadline(attempt, 2) !== null
}
