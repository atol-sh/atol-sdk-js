import { bytesToBase64Url } from '../crypto/base64url'
import {
  HISTORICAL_ORDINARY_AUTHORIZATION_RECORD_VERSION,
  ORDINARY_AUTHORIZATION_RECORD_VERSION,
  OrdinaryAuthorizationPendingError,
  type OrdinaryAuthorizationRecord,
} from './ordinary-authorization-model'

export interface HeldOrdinaryAuthorizationLock {
  release(): Promise<void>
}

export async function acquireOrdinaryAuthorizationCallbackLock(
  record: Pick<OrdinaryAuthorizationRecord, 'slotKey' | 'version'>,
): Promise<HeldOrdinaryAuthorizationLock> {
  if (
    typeof navigator === 'undefined' ||
    !navigator.locks ||
    typeof navigator.locks.request !== 'function'
  ) {
    throw new Error(
      'ordinary browser authorization: Web Locks is required',
    )
  }
  if (
    record.version !== HISTORICAL_ORDINARY_AUTHORIZATION_RECORD_VERSION &&
    record.version !== ORDINARY_AUTHORIZATION_RECORD_VERSION
  ) {
    throw new Error('ordinary browser authorization: unsupported lock format')
  }
  // A historical record keeps the exact lock name used by a predecessor tab.
  const historical = record.version === HISTORICAL_ORDINARY_AUTHORIZATION_RECORD_VERSION
  const digest = await crypto.subtle.digest(
    historical ? 'SHA-256' : 'SHA-384',
    new TextEncoder().encode(record.slotKey),
  )
  const namespace = historical ? 'atol:ordinary-callback:' : 'atol:ordinary-callback:v3:'
  const name = namespace + bytesToBase64Url(new Uint8Array(digest))
  let releaseHold!: () => void
  const hold = new Promise<void>((resolve) => {
    releaseHold = resolve
  })
  let resolveAcquired!: () => void
  let rejectAcquired!: (error: unknown) => void
  const acquired = new Promise<void>((resolve, reject) => {
    resolveAcquired = resolve
    rejectAcquired = reject
  })
  let acquisitionSettled = false
  const request = navigator.locks.request(
    name,
    { mode: 'exclusive', ifAvailable: true },
    async (lock) => {
      if (!lock) {
        acquisitionSettled = true
        rejectAcquired(new OrdinaryAuthorizationPendingError())
        return
      }
      acquisitionSettled = true
      resolveAcquired()
      await hold
    },
  )
  void request.catch((error) => {
    if (!acquisitionSettled) rejectAcquired(error)
  })
  try {
    await acquired
  } catch (error) {
    releaseHold()
    try {
      await request
    } catch (requestError) {
      throw requestError
    }
    throw error
  }
  let released = false
  return {
    release: async () => {
      if (released) return
      released = true
      releaseHold()
      await request
    },
  }
}
