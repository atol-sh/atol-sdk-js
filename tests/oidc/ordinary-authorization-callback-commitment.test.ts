/**
 * @vitest-environment jsdom
 * @vitest-environment-options {"url":"https://app.test/"}
 */

import 'fake-indexeddb/auto'
import { createHash, webcrypto as nodeWebCrypto } from 'node:crypto'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import {
  authorizationCodeCommitment,
  HISTORICAL_ORDINARY_AUTHORIZATION_RECORD_VERSION,
  OrdinaryAuthorizationPendingError,
  type OrdinaryAuthorizationRecord,
} from '../../src/oidc/ordinary-authorization-model'
import { readAuthorizationCodeResponseState } from '../../src/oidc/oidc'
import { claimOrdinaryAuthorizationRecord, markOrdinaryAuthorizationCodeIssued } from '../../src/oidc/ordinary-authorization-storage'
import {
  ORDINARY_ISSUER,
  ORDINARY_REDIRECT_URI,
  installOrdinaryAuthorizationLocks,
  installOrdinaryTransport,
  ordinaryAdmittedResponse,
  ordinaryAttemptChallenge,
  ordinaryParCalls,
  ordinarySettlementCalls,
  ordinaryHarness,
  ordinaryStart,
  putOrdinaryAuthorizationRecord,
  readOrdinaryAuthorizationRecords,
  resetOrdinaryAuthorizationDatabase,
} from './ordinary-authorization-test-support'

const now = 1_800_000_000_000
const code = 'auth-code'
const oldCommitment = createHash('sha256').update(code).digest('base64url')

async function admittedCallback(settlement: Array<Response | Error> = []) {
  const transport = installOrdinaryTransport([
    ordinaryAttemptChallenge(now + 800_000),
    ordinaryAdmittedResponse(now + 800_000),
  ], undefined, settlement)
  const flow = ordinaryHarness()
  await flow.authorization.begin(ordinaryStart(flow.generation))
  const form = new URLSearchParams(String(ordinaryParCalls(transport)[0][1].body))
  const callback = await readAuthorizationCodeResponseState(
    flow.manager,
    `${ORDINARY_REDIRECT_URI}?code=${code}&state=${form.get('state')}`,
  )
  const [record] = await readOrdinaryAuthorizationRecords()
  return { flow, callback, transport, record }
}

beforeEach(async () => {
  vi.stubGlobal('crypto', nodeWebCrypto)
  vi.spyOn(Date, 'now').mockReturnValue(now)
  localStorage.clear()
  sessionStorage.clear()
  installOrdinaryAuthorizationLocks()
  await resetOrdinaryAuthorizationDatabase()
})

afterEach(async () => {
  vi.restoreAllMocks()
  vi.unstubAllGlobals()
  await resetOrdinaryAuthorizationDatabase()
})

describe('ordinary callback code commitment', () => {
  it('persists the full domain-separated SHA-384 commitment on a new claim', async () => {
    const { flow, callback } = await admittedCallback()
    const custody = await flow.authorization.claimCallback(callback, flow.generation)
    try {
      const expected = createHash('sha384')
        .update(`atol.ordinary-authorization.callback-code.v2\0${code}`)
        .digest('base64url')
      expect(expected).toHaveLength(64)
      expect(await authorizationCodeCommitment(code)).toBe(expected)
      expect(await readOrdinaryAuthorizationRecords()).toMatchObject([
        { callbackCode: code, callbackCodeHash: expected },
      ])
    } finally {
      await custody.release()
    }
  })

  it.each([false, true])('retires old callback custody without redemption (issued = %s)', async (compensationRequired) => {
    const { flow, callback, transport, record } = await admittedCallback([new TypeError('lost settlement')])
    const legacy = {
      ...record,
      version: HISTORICAL_ORDINARY_AUTHORIZATION_RECORD_VERSION,
      callbackCode: code,
      callbackCodeHash: oldCommitment,
      compensationRequired,
    }
    await putOrdinaryAuthorizationRecord(legacy)

    await expect(flow.authorization.claimCallback({ ...callback, code: 'changed-code' }, flow.generation))
      .rejects.toThrow(/obsolete callback code mismatch/)
    expect(await readOrdinaryAuthorizationRecords()).toEqual([legacy])
    expect(ordinarySettlementCalls(transport)).toHaveLength(0)

    await expect(flow.authorization.claimCallback(callback, flow.generation))
      .rejects.toBeInstanceOf(OrdinaryAuthorizationPendingError)
    expect(await readOrdinaryAuthorizationRecords()).toMatchObject([
      { callbackCodeHash: oldCommitment, compensationRequired, rejectionRequired: true },
    ])
    expect(await flow.authorization.claimPendingCallback(flow.generation)).toBeNull()
    const calls = ordinarySettlementCalls(transport)
    expect(calls).toHaveLength(2)
    expect(calls[1][1].body).toBe(calls[0][1].body)
    expect(JSON.parse(String(calls[0][1].body))).toMatchObject({
      mode: 'reject', request_uri: record.requestUri, cancellation_secret: record.cancellationSecret,
    })
    expect(transport.mock.calls.some(([url]) => String(url) === `${ORDINARY_ISSUER}/auth/token`)).toBe(false)
    expect(await readOrdinaryAuthorizationRecords()).toEqual([])
  })

  it('refuses a substituted historical commitment without any settlement request', async () => {
    const { flow, transport, record } = await admittedCallback()
    await putOrdinaryAuthorizationRecord({ ...record, version: HISTORICAL_ORDINARY_AUTHORIZATION_RECORD_VERSION, callbackCode: 'changed-code', callbackCodeHash: oldCommitment })
    await expect(flow.authorization.claimPendingCallback(flow.generation))
      .rejects.toThrow(/stored callback code commitment mismatch/)
    expect(ordinarySettlementCalls(transport)).toHaveLength(0)
  })

  it('prevents old code commitments from authorizing durable claim or issuance writes', async () => {
    const { record } = await admittedCallback()
    const legacy = {
      ...record,
      version: HISTORICAL_ORDINARY_AUTHORIZATION_RECORD_VERSION,
      callbackCode: code,
      callbackCodeHash: oldCommitment,
      callbackClaimId: oldCommitment,
      callbackClaimExpiresAtMs: now + 1000,
    } as unknown as OrdinaryAuthorizationRecord
    await putOrdinaryAuthorizationRecord({ ...legacy })
    await expect(claimOrdinaryAuthorizationRecord(legacy, code, oldCommitment))
      .rejects.toThrow(/callback code is invalid/)
    await expect(markOrdinaryAuthorizationCodeIssued(legacy))
      .rejects.toThrow(/code issuance was superseded/)
    expect(await readOrdinaryAuthorizationRecords()).toEqual([legacy])
  })

  it('settles an old pending record before staging a fresh sign-in', async () => {
    const { flow, record } = await admittedCallback()
    await putOrdinaryAuthorizationRecord({ ...record, version: HISTORICAL_ORDINARY_AUTHORIZATION_RECORD_VERSION, callbackCode: code, callbackCodeHash: oldCommitment })
    const transport = installOrdinaryTransport([
      ordinaryAttemptChallenge(now + 800_000),
      ordinaryAdmittedResponse(now + 800_000),
    ])
    await flow.authorization.begin(ordinaryStart(flow.generation))
    expect(ordinarySettlementCalls(transport)).toHaveLength(1)
    expect(ordinaryParCalls(transport)).toHaveLength(2)
    const routes = transport.mock.calls.map(([url]) => String(url))
    expect(routes.indexOf(`${ORDINARY_ISSUER}/auth/par/settlement`))
      .toBeLessThan(routes.indexOf(`${ORDINARY_ISSUER}/auth/par`))
    expect(await readOrdinaryAuthorizationRecords()).toMatchObject([
      { callbackCode: null, callbackCodeHash: null },
    ])
  })

  it.each([
    { version: 3, algorithm: 'sha384', prefix: 'atol:ordinary-callback:v3:' },
    { version: 2, algorithm: 'sha256', prefix: 'atol:ordinary-callback:' },
  ] as const)('coordinates callback claims on the exact lock for record version $version', async ({ version, algorithm, prefix }) => {
    const { flow, callback, record: fresh, transport } = await admittedCallback()
    expect(fresh.version).toBe(3)
    const record = { ...fresh, version }
    if (version === 2) await putOrdinaryAuthorizationRecord(record)
    const digest = createHash(algorithm).update(String(fresh.slotKey)).digest('base64url')
    const name = prefix + digest
    let unlock!: () => void
    const hold = new Promise<void>((resolve) => { unlock = resolve })
    const concurrentTab = navigator.locks.request(name, { mode: 'exclusive', ifAvailable: true }, async (lock) => {
      expect(lock).not.toBeNull()
      await hold
    })
    try {
      await expect(flow.authorization.claimCallback(callback, flow.generation))
        .rejects.toBeInstanceOf(OrdinaryAuthorizationPendingError)
      expect(await readOrdinaryAuthorizationRecords()).toEqual([record])
    } finally {
      unlock()
      await concurrentTab
    }
    if (version === 2) {
      await expect(claimOrdinaryAuthorizationRecord(
        record as unknown as OrdinaryAuthorizationRecord, code, await authorizationCodeCommitment(code),
      )).rejects.toBeInstanceOf(OrdinaryAuthorizationPendingError)
      await expect(flow.authorization.claimCallback(callback, flow.generation))
        .rejects.toThrow(/obsolete callback was settled/)
      expect(ordinarySettlementCalls(transport)).toHaveLength(1)
      expect(await readOrdinaryAuthorizationRecords()).toEqual([])
    } else {
      const custody = await flow.authorization.claimCallback(callback, flow.generation)
      try {
        expect(await readOrdinaryAuthorizationRecords()).toMatchObject([{ version }])
      } finally {
        await custody.release()
      }
    }
  })

  it('does not accept a historical callback digest in current custody', async () => {
    const { flow, record, transport } = await admittedCallback()
    await putOrdinaryAuthorizationRecord({ ...record, callbackCode: code, callbackCodeHash: oldCommitment })
    await expect(flow.authorization.claimPendingCallback(flow.generation))
      .rejects.toThrow(/custody form mismatch/)
    expect(ordinarySettlementCalls(transport)).toHaveLength(0)
  })

  it('waits for a predecessor tab that still holds the historical Web Lock', async () => {
    const { flow, transport, record } = await admittedCallback()
    const legacy = { ...record, version: HISTORICAL_ORDINARY_AUTHORIZATION_RECORD_VERSION, callbackCode: code, callbackCodeHash: oldCommitment }
    await putOrdinaryAuthorizationRecord(legacy)
    const name = `atol:ordinary-callback:${createHash('sha256').update(String(record.slotKey)).digest('base64url')}`
    let unlock!: () => void
    const hold = new Promise<void>((resolve) => { unlock = resolve })
    const prior = navigator.locks.request(name, { mode: 'exclusive', ifAvailable: true }, async (lock) => {
      expect(lock).not.toBeNull()
      await hold
    })
    try {
      await expect(flow.authorization.claimPendingCallback(flow.generation))
        .rejects.toBeInstanceOf(OrdinaryAuthorizationPendingError)
      expect(await readOrdinaryAuthorizationRecords()).toEqual([legacy])
      expect(ordinarySettlementCalls(transport)).toHaveLength(0)
    } finally {
      unlock()
      await prior
    }
    expect(await flow.authorization.claimPendingCallback(flow.generation)).toBeNull()
    expect(ordinarySettlementCalls(transport)).toHaveLength(1)
  })
})
