// @vitest-environment node
import { afterEach, expect, it, vi } from 'vitest'
import { compactVerify, importJWK } from 'jose'
import { createDPoPKeyManager, dpopKeyPair, restoreDPoPKeyManager } from '../../src/dpop/dpop'

afterEach(() => vi.unstubAllGlobals())

it('creates non-exportable ML-DSA-87 proof authority and retains it across structured clone', async () => {
  const manager = await createDPoPKeyManager()
  if (!manager) throw new Error('test runtime does not support ML-DSA-87 WebCrypto')
  const keyPair = dpopKeyPair(manager)
  expect(keyPair.privateKey.extractable).toBe(false)
  await expect(crypto.subtle.exportKey('jwk', keyPair.privateKey)).rejects.toThrow()
  const restored = restoreDPoPKeyManager(structuredClone(keyPair))
  const proof = await restored.signProof('get', 'https://api.example.com/items?q=1', {
    accessToken: 'example-token',
    nonce: 'example-nonce',
  })
  const jwk = await restored.publicJWK()
  expect(Object.keys(jwk).sort()).toEqual(['alg', 'kty', 'pub'])
  expect(jwk).toMatchObject({ alg: 'ML-DSA-87', kty: 'AKP' })
  expect(jwk.pub).toHaveLength(3456)
  expect(await restored.thumbprint()).toBe(await manager.thumbprint())
  const { protectedHeader, payload } = await compactVerify(proof, await importJWK(jwk))
  expect(protectedHeader).toEqual({ typ: 'dpop+jwt', alg: 'ML-DSA-87', jwk })
  expect(JSON.parse(new TextDecoder().decode(payload))).toEqual(expect.objectContaining({
    htm: 'GET',
    htu: 'https://api.example.com/items',
    nonce: 'example-nonce',
    ath: expect.any(String),
  }))
})

it('does not substitute classical crypto when the requested ML-DSA-87 provider is unavailable', async () => {
  const generateKey = vi.fn().mockRejectedValue(new DOMException('unsupported', 'NotSupportedError'))
  vi.stubGlobal('crypto', { subtle: { generateKey } })
  await expect(createDPoPKeyManager()).resolves.toBeNull()
  expect(generateKey).toHaveBeenCalledExactlyOnceWith('ML-DSA-87', false, ['sign', 'verify'])
})

it.each([
  { kty: 'EC' },
  { alg: 'ML-DSA-65' },
  { pub: undefined },
  { pub: 'too-short' },
  { pub: 'A'.repeat(3455) + '!' },
  { priv: 'must-not-appear-in-a-proof' },
])('rejects an invalid WebCrypto public JWK representation %#', async (override) => {
  const manager = await createDPoPKeyManager('ML-DSA-87')
  if (!manager) throw new Error('test runtime does not support ML-DSA-87 WebCrypto')
  const publicJWK = await crypto.subtle.exportKey('jwk', dpopKeyPair(manager).publicKey)
  const exportKey = vi.fn().mockResolvedValue({ ...publicJWK, ...override })
  vi.stubGlobal('crypto', { subtle: { exportKey } })
  await expect(manager.publicJWK()).rejects.toThrow('exported ML-DSA-87 public key is invalid')
})

it('rejects wrong key algorithms and oversized proof data', async () => {
  const classical = await createDPoPKeyManager('ES256')
  if (!classical) throw new Error('test runtime does not support ECDSA WebCrypto')
  const generateKey = vi.fn().mockResolvedValue(dpopKeyPair(classical))
  vi.stubGlobal('crypto', { subtle: { generateKey } })
  await expect(createDPoPKeyManager('ML-DSA-87')).rejects.toThrow('unexpected proof key')
  vi.unstubAllGlobals()

  const strict = await createDPoPKeyManager('ML-DSA-87')
  if (!strict) throw new Error('test runtime does not support ML-DSA-87 WebCrypto')
  await expect(strict.signProof('GET', 'https://api.example.com/item', {
    nonce: 'x'.repeat(24 * 1024),
  })).rejects.toThrow('proof exceeds size limit')
})
