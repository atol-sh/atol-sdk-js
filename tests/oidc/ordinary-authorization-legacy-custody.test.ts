/**
 * @vitest-environment jsdom
 * @vitest-environment-options {"url":"https://app.test/"}
 */

import 'fake-indexeddb/auto'
import { createHash, webcrypto } from 'node:crypto'
import { exportJWK, generateKeyPair, SignJWT } from 'jose'
import { readFileSync } from 'node:fs'
import { URL as FileURL } from 'node:url'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { createAtolBrowserAuth } from '../../src/client/browser-auth'
import {
  currentCredentialAuthority,
  logoutGenerationStorageKey,
  rotateLogoutGeneration,
} from '../../src/oidc/credential-generation'
import { OrdinaryBrowserAuthorization } from '../../src/oidc/ordinary-authorization'
import {
  OrdinaryAuthorizationPendingError,
  ordinaryAuthorizationPointerKey,
  type OrdinaryAuthorizationRecord,
} from '../../src/oidc/ordinary-authorization-model'
import { createUserManager, readAuthorizationCodeResponseState } from '../../src/oidc/oidc'
import {
  installOrdinaryAuthorizationLocks,
  installOrdinaryTransport,
  ordinaryAdmittedResponse,
  ordinaryAttemptChallenge,
  ordinaryDiscovery,
  ordinaryParCalls,
  ordinaryHarness,
  ordinaryPreNavigationCalls,
  ordinarySettlementCalls,
  ordinaryStart,
  putOrdinaryAuthorizationRecord,
  readOrdinaryAuthorizationRecords,
  resetOrdinaryAuthorizationDatabase,
} from './ordinary-authorization-test-support'

// These are captured from the predecessor SDK HEAD 235597f. Its test-only
// issuer, proofs, authorization code and random bytes are all synthetic.
const predecessor = JSON.parse(readFileSync(new FileURL(
  './fixtures/ordinary-authorization-predecessor-custody.json', import.meta.url,
), 'utf8')) as Record<'admitted' | 'issued' | 'submitted' | 'submittedWithoutAttempt', OrdinaryAuthorizationRecord>

function authenticatedResponse(status: 204 | 409 | 410, signal = true): Response {
  const headers = new Headers({
    'Access-Control-Allow-Origin': 'https://app.test',
    'Access-Control-Expose-Headers': 'Atol-Browser-Authorization',
    'Cache-Control': 'no-store',
  })
  if (signal) headers.set('Atol-Browser-Authorization', 'v2')
  if (status === 204) return new Response(null, { status, headers })
  headers.set('Content-Type', 'application/json')
  return new Response(JSON.stringify({ error: status === 410 ? 'authorization_terminal' : 'authorization_nonterminal' }),
    { status, headers })
}

async function seed(record: OrdinaryAuthorizationRecord) {
  const { issuer, clientId, redirectUri, scope, credentialGeneration: generation } = record
  const binding = { issuer, clientId, redirectUri, scope }
  localStorage.setItem(logoutGenerationStorageKey(binding), JSON.stringify({
    version: 1, generation: generation.logout, status: 'active',
  }))
  const ownerKey = `atol:browser-auth:v1:tab-owner:${encodeURIComponent(JSON.stringify([new URL(issuer).href, clientId, redirectUri]))}`
  sessionStorage.setItem(ownerKey, generation.tabOwner)
  sessionStorage.setItem(ordinaryAuthorizationPointerKey(binding), JSON.stringify({
    version: 1, stateId: record.stateId, tabOwnerGeneration: generation.tabOwner,
  }))
  const manager = createUserManager(issuer, clientId, redirectUri, scope)
  await manager.settings.stateStore.set(record.stateId, record.stateStorage)
  await putOrdinaryAuthorizationRecord({ ...record })
  const navigate = vi.fn()
  return { controller: new OrdinaryBrowserAuthorization(manager, binding, navigate), generation, manager, navigate, ownerKey }
}

beforeEach(async () => {
  vi.stubGlobal('crypto', webcrypto)
  vi.useFakeTimers({ toFake: ['Date'] })
  vi.setSystemTime(1_800_000_000_000)
  localStorage.clear()
  sessionStorage.clear()
  window.history.replaceState({}, '', '/')
  installOrdinaryAuthorizationLocks()
  await resetOrdinaryAuthorizationDatabase()
})

afterEach(async () => {
  vi.useRealTimers()
  vi.restoreAllMocks()
  vi.unstubAllGlobals()
  await resetOrdinaryAuthorizationDatabase()
})

describe('ordinary authorization predecessor proof retirement', () => {
  it('retains a nonterminal issued code, then settles its exact proof without redeeming the callback', async () => {
    const record = predecessor.issued
    const { controller, generation, manager } = await seed(record)
    const transport = installOrdinaryTransport([], undefined, [authenticatedResponse(409), authenticatedResponse(410)])
    const callback = await readAuthorizationCodeResponseState(manager,
      `${record.redirectUri}?code=${record.callbackCode}&state=${record.stateId}`)
    await expect(controller.claimCallback(callback, generation)).rejects.toBeInstanceOf(OrdinaryAuthorizationPendingError)
    expect(await readOrdinaryAuthorizationRecords()).toEqual([record])
    await expect(controller.claimCallback(callback, generation)).rejects.toThrow(/obsolete callback was settled/)
    const calls = ordinarySettlementCalls(transport)
    expect(calls).toHaveLength(2)
    expect(calls[0][1].body).toBe(calls[1][1].body)
    expect(JSON.parse(String(calls[1][1].body))).toEqual({
      version: 2, mode: 'terminal_only', client_id: record.clientId,
      request_uri: record.requestUri, cancellation_secret: record.cancellationSecret, terminal_proof: record.terminalProof,
    })
    expect(transport.mock.calls).toHaveLength(2)
    expect(await readOrdinaryAuthorizationRecords()).toEqual([])
    expect(sessionStorage.getItem(ordinaryAuthorizationPointerKey(record))).toBeNull()
    expect(await manager.settings.stateStore.get(record.stateId)).toBeNull()
  })

  it('requires authenticated issuer evidence even after the local deadline', async () => {
    const record = predecessor.admitted
    const { controller, generation } = await seed(record)
    vi.setSystemTime(record.provisionalExpiresAt + 60_000)
    const transport = installOrdinaryTransport([], undefined, [
      new TypeError('network ambiguity'), authenticatedResponse(410, false), authenticatedResponse(410),
    ])
    for (let attempt = 0; attempt < 2; attempt++) {
      await expect(controller.claimPendingCallback(generation)).rejects.toBeInstanceOf(OrdinaryAuthorizationPendingError)
      expect(await readOrdinaryAuthorizationRecords()).toEqual([record])
    }
    await expect(controller.claimPendingCallback(generation)).resolves.toBeNull()
    expect(await readOrdinaryAuthorizationRecords()).toEqual([])
    expect(transport.mock.calls).toHaveLength(3)
  })

  it('uses the pre-navigation endpoint for a submitted attempt with no terminal proof', async () => {
    const record = predecessor.submitted
    const { controller, generation, navigate } = await seed(record)
    const transport = installOrdinaryTransport([], undefined, [], [authenticatedResponse(409), authenticatedResponse(204)])
    await expect(controller.begin(ordinaryStart(generation))).rejects.toBeInstanceOf(OrdinaryAuthorizationPendingError)
    expect(await readOrdinaryAuthorizationRecords()).toEqual([record])
    expect(navigate).not.toHaveBeenCalled()
    await expect(controller.claimPendingCallback(generation)).resolves.toBeNull()
    expect(await readOrdinaryAuthorizationRecords()).toEqual([])
    const calls = ordinaryPreNavigationCalls(transport)
    expect(calls).toHaveLength(2)
    expect(transport.mock.calls).toHaveLength(2)
    expect(calls[0][1].body).toBe(calls[1][1].body)
    const sent = new URLSearchParams(String(calls[0][1].body))
    expect(sent.get('atol_attempt_capability')).toBe(new URLSearchParams(record.form).get('atol_attempt_capability'))
    expect(sent.get('atol_cancellation_secret')).toBe(record.cancellationSecret)
  })

  it('preserves an indeterminate old owner while a separate tab signs in', async () => {
    const record = predecessor.submitted
    const original = await seed(record)
    const transport = installOrdinaryTransport([
      ordinaryAttemptChallenge(1_800_000_800_000), ordinaryAdmittedResponse(1_800_000_800_000),
    ], undefined, [], [authenticatedResponse(409)])
    await expect(original.controller.begin(ordinaryStart(original.generation))).rejects.toBeInstanceOf(OrdinaryAuthorizationPendingError)
    expect(original.navigate).not.toHaveBeenCalled()
    expect(ordinaryParCalls(transport)).toHaveLength(0)

    // A new tab has separate sessionStorage and the same origin's IndexedDB.
    sessionStorage.clear()
    const fresh = ordinaryHarness()
    expect(fresh.generation.tabOwner).not.toBe(original.generation.tabOwner)
    await fresh.authorization.begin(ordinaryStart(fresh.generation))
    expect(fresh.navigations).toHaveLength(1)
    expect(ordinaryParCalls(transport)).toHaveLength(2)
    expect(await readOrdinaryAuthorizationRecords()).toEqual(expect.arrayContaining([record]))
  })

  it('starts a separate public client signed out and finishes a fresh login without consuming the old owner', async () => {
    const record = predecessor.submitted
    await seed(record)
    const logoutGeneration = rotateLogoutGeneration(record)
    sessionStorage.clear()

    const audience = 'https://api.atol.test'
    const key = await generateKeyPair('ML-DSA-87')
    const jwksUri = `${record.issuer}/jwks`
    const jwk = { ...(await exportJWK(key.publicKey)), kid: 'test-pq', alg: 'ML-DSA-87', use: 'sig' }
    const protocol = installOrdinaryTransport([
      ordinaryAttemptChallenge(1_800_000_800_000), ordinaryAdmittedResponse(1_800_000_800_000),
    ], ordinaryDiscovery({ jwks_uri: jwksUri }), [], [authenticatedResponse(409)])
    const exchanges: string[] = []
    const transport = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      if (String(input) === jwksUri) return Response.json({ keys: [jwk] })
      if (String(input) === `${record.issuer}/auth/token`) {
        const form = new URLSearchParams(String(init?.body))
        exchanges.push(form.get('code') ?? '')
        const request = new URLSearchParams(String(ordinaryParCalls(protocol).at(-1)?.[1].body))
        const buildToken = (typ: string, recipient: string, claims: Record<string, string>) =>
          new SignJWT(claims).setProtectedHeader({ alg: 'ML-DSA-87', kid: 'test-pq', typ })
            .setIssuer(record.issuer).setAudience(recipient).setSubject('fresh-user')
            .setIssuedAt().setExpirationTime('5m').sign(key.privateKey)
        return Response.json({
          access_token: await buildToken('at+jwt', audience, {}),
          id_token: await buildToken('JWT', record.clientId, { nonce: request.get('nonce') ?? '' }),
          expires_in: 300,
          token_type: 'Bearer',
        })
      }
      return protocol(input, init)
    })
    vi.stubGlobal('fetch', transport)
    const client = createAtolBrowserAuth({
      issuer: record.issuer, clientId: record.clientId, redirectUri: record.redirectUri,
      audience, requireMLDSA87: true,
    })
    try {
      await expect(client.init()).resolves.toMatchObject({ isAuthenticated: false })
      expect(currentCredentialAuthority(record)).toEqual({ generation: logoutGeneration, signedOut: true })
      expect(exchanges).toEqual([])
      expect(ordinaryParCalls(protocol)).toHaveLength(0)
      expect(await readOrdinaryAuthorizationRecords()).toEqual([record])

      await client.beginLogin()
      expect(currentCredentialAuthority(record).signedOut).toBe(false)
      const parCalls = ordinaryParCalls(protocol)
      expect(parCalls).toHaveLength(2)
      const request = new URLSearchParams(String(parCalls[1][1].body))
      // jsdom does not follow the issuer redirect. Deliver its callback after
      // the real SDK stages the new OIDC transaction.
      window.history.replaceState({}, '', `/cb?code=fresh-code&state=${request.get('state')}`)
      await expect(client.completeLogin()).resolves.toMatchObject({
        isAuthenticated: true,
        user: { id: 'fresh-user' },
      })
      expect(exchanges).toEqual(['fresh-code'])
      expect(await readOrdinaryAuthorizationRecords()).toEqual([record])
    } finally {
      client.destroy()
    }
  })

  it('reconciles later records even when another owner must retain predecessor custody', async () => {
    // The fixture owner for this admitted authorization sorts before the
    // submitted owner's key in the durable inventory.
    const record = predecessor.admitted
    await seed(record)
    await putOrdinaryAuthorizationRecord({ ...predecessor.submitted })
    rotateLogoutGeneration(record)
    sessionStorage.clear()
    const transport = installOrdinaryTransport([], undefined, [authenticatedResponse(409)], [authenticatedResponse(204)])
    const client = createAtolBrowserAuth({ requireMLDSA87: false, issuer: record.issuer, clientId: record.clientId, redirectUri: record.redirectUri })
    try {
      await expect(client.init()).resolves.toMatchObject({ isAuthenticated: false })
      expect(transport.mock.calls.map(([url]) => String(url))).toEqual([
        record.settlementEndpoint, predecessor.submitted.preNavigationCancellationEndpoint,
      ])
      expect(await readOrdinaryAuthorizationRecords()).toEqual([record])
      expect(currentCredentialAuthority(record).signedOut).toBe(true)
    } finally {
      client.destroy()
    }
  })

  it('still blocks a public client whose own predecessor custody is indeterminate', async () => {
    const record = predecessor.submitted
    await seed(record)
    const logoutGeneration = rotateLogoutGeneration(record)
    const transport = installOrdinaryTransport([], undefined, [], [authenticatedResponse(409)])
    const client = createAtolBrowserAuth({ requireMLDSA87: false, issuer: record.issuer, clientId: record.clientId, redirectUri: record.redirectUri })
    try {
      await expect(client.init()).rejects.toBeInstanceOf(OrdinaryAuthorizationPendingError)
      expect(currentCredentialAuthority(record)).toEqual({ generation: logoutGeneration, signedOut: true })
      expect(await readOrdinaryAuthorizationRecords()).toEqual([record])
      expect(ordinaryPreNavigationCalls(transport)).toHaveLength(1)
      expect(ordinaryParCalls(transport)).toHaveLength(0)
    } finally {
      client.destroy()
    }
  })

  it('settles the old submitted attempt before starting a fresh version 3 flow', async () => {
    const old = predecessor.submittedWithoutAttempt
    const { controller, generation, navigate } = await seed(old)
    const transport = installOrdinaryTransport([
      ordinaryAttemptChallenge(1_800_000_800_000),
      ordinaryAttemptChallenge(1_800_000_800_000),
      ordinaryAdmittedResponse(1_800_000_800_000),
    ], undefined, [], [authenticatedResponse(204)])
    await controller.begin(ordinaryStart(generation, { dpopEnabled: false, dpopRequired: false }))
    const calls = ordinaryParCalls(transport)
    expect(calls).toHaveLength(3)
    const attempts = calls.map(([, request]) => new URLSearchParams(String(request.body)))
    expect(attempts[0].get('state')).toBe(old.stateId)
    expect(attempts[0].has('atol_attempt_capability')).toBe(false)
    expect(attempts[1].get('state')).not.toBe(old.stateId)
    expect(attempts[1].get('code_challenge')).not.toBe(attempts[0].get('code_challenge'))
    expect(attempts[2].get('state')).toBe(attempts[1].get('state'))
    expect(attempts[2].get('atol_attempt_capability')).toHaveLength(99)
    expect(ordinaryPreNavigationCalls(transport)).toHaveLength(1)
    expect(await readOrdinaryAuthorizationRecords()).toMatchObject([
      { version: 3, stateId: attempts[1].get('state') },
    ])
    expect(navigate).toHaveBeenCalledTimes(1)
  })

  it('requires the original owner and honors the predecessor lock', async () => {
    const record = predecessor.admitted
    const { controller, generation, ownerKey } = await seed(record)
    const transport = installOrdinaryTransport([], undefined, [authenticatedResponse(410)])
    sessionStorage.setItem(ownerKey, 'A'.repeat(43))
    await expect(controller.claimPendingCallback(generation)).rejects.toThrow(/tab owner was superseded/)
    sessionStorage.setItem(ownerKey, generation.tabOwner)
    const lockName = `atol:ordinary-callback:${createHash('sha256').update(record.slotKey).digest('base64url')}`
    let release!: () => void
    const hold = new Promise<void>((resolve) => { release = resolve })
    const olderTab = navigator.locks.request(lockName, { mode: 'exclusive', ifAvailable: true }, () => hold)
    try {
      await expect(controller.claimPendingCallback(generation)).rejects.toBeInstanceOf(OrdinaryAuthorizationPendingError)
      expect(await readOrdinaryAuthorizationRecords()).toEqual([record])
      expect(transport.mock.calls).toHaveLength(0)
    } finally {
      release()
      await olderTab
    }
    await expect(controller.claimPendingCallback(generation)).resolves.toBeNull()
    expect(transport.mock.calls).toHaveLength(1)
  })
})
