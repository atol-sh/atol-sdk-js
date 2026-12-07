import { base64ToBytes, bytesToBase64Url } from '../crypto/base64url'
import {
  RESPONSE_VAULT_TERMINAL_PROOF_BYTES as TERMINAL_PROOF_BYTES,
  RESPONSE_VAULT_TERMINAL_PROOF_LENGTH as TERMINAL_PROOF_LENGTH,
} from './response-vault-model'

export function validResponseVaultTerminalProof(
  value: unknown,
): value is string {
  if (typeof value !== 'string' || value.length !== TERMINAL_PROOF_LENGTH) {
    return false
  }
  try {
    const raw = base64ToBytes(value)
    return (
      raw.length === TERMINAL_PROOF_BYTES && bytesToBase64Url(raw) === value
    )
  } catch {
    return false
  }
}

/** Recognizes the predecessor's stored proof envelope for retirement only. */
export function legacyTerminalProofDeadline(
  value: unknown,
  kind: 1 | 2 | 3,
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

