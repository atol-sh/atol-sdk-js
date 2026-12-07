/**
 * @vitest-environment jsdom
 * @vitest-environment-options {"url":"https://app.example.com/callback"}
 */
import { describe, it, expect, vi } from 'vitest'
import type { ResponseVaultRecord } from '../../src/oidc/response-vault-model'
import { bytesToBase64Url } from '../../src/crypto/base64url'
import { credentialGenerationForLogin, rotateLogoutGeneration, rotateTabOwnerGeneration } from '../../src/oidc/credential-generation'
import { releaseResponseVaultExecution } from '../../src/oidc/response-vault-storage'
import { materializeCancellationRecord, validStoredRecord } from '../../src/oidc/response-vault-storage-validation'
import { BINDING, mutateDatabase, start } from './response-vault-expiry-test-support'
import {
  installFetchRouter, installResponseVaultRegressionHooks, jsonResponse, newVault,
  protocolStartResponse, readAuthorizationRecord, readAuthorizationSlots,
} from './response-vault-regression-helpers'

installResponseVaultRegressionHooks()

function legacyProof(kind: number, deadline: number) {
  const bytes = new Uint8Array(58)
  bytes[0] = 1
  bytes[1] = kind
  new DataView(bytes.buffer).setBigUint64(18, BigInt(deadline) * 1000000n)
  return bytesToBase64Url(bytes)
}

async function storedPredecessor() {
  installFetchRouter(req => {
    const response = protocolStartResponse(req)
    if (!response) throw new Error('unexpected request')
    return response
  })
  const owner = await start(newVault())
  await releaseResponseVaultExecution(owner)
  const record = await readAuthorizationRecord(owner.reference.id) as unknown as ResponseVaultRecord
  const legacy = {
    ...record,
    bootstrapAttemptCapability: legacyProof(3, owner.expiresAt),
    terminalProof: legacyProof(2, owner.expiresAt),
  }
  await mutateDatabase('authorizations', tx => tx.objectStore('authorizations').put(legacy))
  vi.spyOn(Date, 'now').mockReturnValue(owner.expiresAt + 1)
  rotateLogoutGeneration(BINDING)
  credentialGenerationForLogin(BINDING)
  rotateTabOwnerGeneration(BINDING)
  return {owner, legacy}
}

describe('stored v1 transaction retirement', () => {
  it('retires expired detached publication without acquiring a peer grant', async () => {
    const { owner, legacy } = await storedPredecessor()
    const detached = materializeCancellationRecord(legacy, 'published', legacy.revision + 1, false)
    await mutateDatabase(['authorizations', 'authorization-slots'], tx => {
      tx.objectStore('authorization-slots').clear()
      tx.objectStore('authorizations').put(detached)
    })
    const requests = installFetchRouter(req => {
      if (req.url.endsWith('/reject') && req.body.mode === 'terminal_only') {
        return jsonResponse({ error: 'authorization_terminal' }, 410)
      }
      const response = protocolStartResponse(req)
      if (!response) throw new Error('unexpected request')
      return response
    })
    const replacement = await start(newVault())
    expect(requests[0].body.terminal_proof).toBe(legacy.terminalProof)
    await expect(readAuthorizationRecord(owner.reference.id)).resolves.toBeUndefined()
    await releaseResponseVaultExecution(replacement)
  })

  it.each(['terminal', 'nonterminal', 'invalid', 'concurrent revision'] as const)(
    'settles only on exact verified terminal evidence: %s', async outcome => {
      const {owner, legacy} = await storedPredecessor()
      expect(validStoredRecord(legacy, Date.now(), true)).toBe(false)
      const requests = installFetchRouter(async req => {
        if (req.url.endsWith('/reject')) {
          expect(req.body).toEqual({
            version: 1, mode: 'terminal_only', client_id: BINDING.clientId,
            transaction_id: owner.transactionId, tab_secret: owner.tabSecret,
            cancellation_secret: owner.cancellationSecret, terminal_proof: legacy.terminalProof,
          })
          if (outcome === 'invalid') return jsonResponse({ error: 'invalid_request' }, 400)
          if (outcome === 'nonterminal') return jsonResponse({ error: 'authorization_nonterminal' }, 409)
          if (outcome === 'concurrent revision') await mutateDatabase('authorizations', tx =>
            tx.objectStore('authorizations').put({...legacy, revision: Number(legacy.revision) + 1}))
          return jsonResponse({error:'authorization_terminal'},410)
        }
        const response = protocolStartResponse(req)
        if (!response) throw new Error('unexpected request')
        return response
      })
      if (outcome === 'terminal') {
        const replacement = await start(newVault())
        expect(replacement.reference.id).not.toBe(owner.reference.id)
        await expect(readAuthorizationRecord(owner.reference.id)).resolves.toBeUndefined()
        await releaseResponseVaultExecution(replacement)
      } else {
        await expect(start(newVault())).rejects.toThrow()
        await expect(readAuthorizationRecord(owner.reference.id)).resolves.toHaveProperty('terminalProof',legacy.terminalProof)
        await expect(readAuthorizationSlots()).resolves.toEqual([expect.objectContaining({referenceId:owner.reference.id})])
      }
      expect(requests[0].url).toMatch(/\/reject$/)
    },
  )
})
