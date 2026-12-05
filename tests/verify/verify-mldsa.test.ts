// @vitest-environment node
import { afterEach, expect, it, vi } from 'vitest'
import { exportJWK, generateKeyPair, SignJWT } from 'jose'
import { verifyAccessToken, verifyIdToken, _resetDiscoveryCache } from '../../src/verify/verify'

const issuer = 'https://issuer.example.com'
const clientId = 'browser-client'
const audience = 'https://api.example.com'

afterEach(() => {
  vi.unstubAllGlobals()
  _resetDiscoveryCache()
})

it('verifies compact RFC 9964 ID and access tokens and rejects an otherwise valid classical token in strict mode', async () => {
  const pq = await generateKeyPair('ML-DSA-87')
  const ec = await generateKeyPair('ES256')
  const keys = [
    { ...(await exportJWK(pq.publicKey)), kid: 'pq', alg: 'ML-DSA-87', use: 'sig' },
    { ...(await exportJWK(ec.publicKey)), kid: 'ec', alg: 'ES256', use: 'sig' },
  ]
  expect(keys[0]).toEqual(expect.objectContaining({ kty: 'AKP', pub: expect.any(String) }))
  vi.stubGlobal('fetch', vi.fn(async (url: URL | string) => {
    if (String(url) === `${issuer}/.well-known/openid-configuration`) {
      return Response.json({ issuer, jwks_uri: `${issuer}/jwks` })
    }
    if (String(url) === `${issuer}/jwks`) return Response.json({ keys })
    return new Response(null, { status: 404 })
  }))

  const buildToken = (typ: string, recipient: string, alg: string, kid: string) =>
    new SignJWT({ nonce: 'expected-nonce' })
      .setProtectedHeader({ alg, typ, kid })
      .setIssuer(issuer)
      .setAudience(recipient)
      .setSubject('subject')
      .setIssuedAt()
      .setExpirationTime('5m')

  const id = await buildToken('JWT', clientId, 'ML-DSA-87', 'pq').sign(pq.privateKey)
  const access = await buildToken('at+jwt', audience, 'ML-DSA-87', 'pq').sign(pq.privateKey)
  await expect(verifyIdToken(id, {
    authority: issuer,
    clientId,
    nonce: 'expected-nonce',
  })).resolves.toMatchObject({ sub: 'subject' })
  await expect(verifyAccessToken(access, {
    authority: issuer,
    audience,
  })).resolves.toMatchObject({ sub: 'subject' })

  const ecSigned = await buildToken('at+jwt', audience, 'ES256', 'ec').sign(ec.privateKey)
  await expect(verifyAccessToken(ecSigned, {
    authority: issuer,
    audience,
  })).rejects.toThrow(/alg/i)
  await expect(verifyAccessToken(ecSigned, {
    authority: issuer,
    audience,
    requireMLDSA87: false,
  })).resolves.toMatchObject({ sub: 'subject' })
  const legacyID = await buildToken('JWT', clientId, 'ES256', 'ec').sign(ec.privateKey)
  await expect(verifyIdToken(legacyID, { authority: issuer, clientId })).rejects.toThrow(/alg/i)
  await expect(verifyIdToken(legacyID, {
    authority: issuer,
    clientId,
    requireMLDSA87: false,
  })).resolves.toMatchObject({ sub: 'subject' })

  const signatureAt = access.lastIndexOf('.') + 1
  const corrupted = access.slice(0, signatureAt) + (access[signatureAt] === 'A' ? 'B' : 'A') +
    access.slice(signatureAt + 1)
  await expect(verifyAccessToken(corrupted, {
    authority: issuer,
    audience,
    requireMLDSA87: true,
  })).rejects.toThrow(/signature verification failed/i)
  await expect(verifyAccessToken('x'.repeat(24 * 1024 + 1), {
    authority: issuer,
    audience,
    requireMLDSA87: true,
  })).rejects.toThrow(/size limit/i)
})

it('stops before discovery when native verification is unavailable', async () => {
  const getIssuer = vi.fn()
  const importKey = vi.fn().mockRejectedValue(new DOMException('unsupported', 'NotSupportedError'))
  vi.stubGlobal('fetch', getIssuer)
  vi.stubGlobal('crypto', { subtle: { importKey, verify: vi.fn() } })
  await expect(verifyIdToken('a.b.c', { authority: issuer, clientId }))
    .rejects.toThrow('WebCrypto ML-DSA-87 verification is unavailable')
  await expect(verifyAccessToken('a.b.c', { authority: issuer, audience }))
    .rejects.toThrow('WebCrypto ML-DSA-87 verification is unavailable')
  expect(importKey).toHaveBeenCalledTimes(2)
  expect(getIssuer).not.toHaveBeenCalled()
})
