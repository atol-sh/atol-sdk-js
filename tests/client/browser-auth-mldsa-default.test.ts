/**
 * @vitest-environment jsdom
 * @vitest-environment-options {"url":"https://app.example.com/"}
 */

import { webcrypto } from 'node:crypto'
import { afterEach, beforeEach, expect, it, vi } from 'vitest'
import { createAtolBrowserAuth } from '../../src/client/browser-auth'
import { makeAccessToken, makeIDToken } from '../helpers'

const config = {
  issuer: 'https://issuer.example.com',
  clientId: 'example-browser',
  redirectUri: 'https://app.example.com/callback',
  postLogoutRedirectUri: 'https://app.example.com/logout',
  audience: 'https://api.example.com',
}

beforeEach(() => {
  sessionStorage.clear()
  history.replaceState({}, '', '/')
})

afterEach(() => {
  vi.restoreAllMocks()
  vi.unstubAllGlobals()
})

it.each([
  { dpop: false },
  { dpop: true },
  { responseVault: true },
])('fails before browser authorization when native verification is unavailable (%j)', async (options) => {
  const importKey = vi.fn().mockRejectedValue(new DOMException('unsupported', 'NotSupportedError'))
  const generateKey = vi.fn()
  const request = vi.fn()
  vi.stubGlobal('crypto', { subtle: { verify: vi.fn(), importKey, generateKey } })
  vi.stubGlobal('fetch', request)
  const auth = createAtolBrowserAuth({ ...config, ...options })

  await expect(auth.init()).rejects.toThrow('ML-DSA-87 verification is unavailable')
  await expect(auth.beginLogin()).rejects.toThrow('ML-DSA-87 verification is unavailable')
  expect(importKey).toHaveBeenCalledTimes(1)
  expect(generateKey).not.toHaveBeenCalled()
  expect(request).not.toHaveBeenCalled()
  expect(localStorage.length).toBe(0)
  expect(sessionStorage.length).toBe(0)
  expect(auth.getIdToken()).toBeUndefined()
})

it('leaves an unprocessed callback intact when strict verification is unavailable', async () => {
  vi.stubGlobal('crypto', { subtle: {} })
  const request = vi.fn()
  vi.stubGlobal('fetch', request)
  history.replaceState({}, '', '/callback?code=example&state=example')
  const auth = createAtolBrowserAuth({ ...config, dpop: false })
  await expect(auth.completeLogin()).rejects.toThrow('ML-DSA-87 verification is unavailable')
  expect(location.search).toBe('?code=example&state=example')
  expect(localStorage.length).toBe(0)
  expect(sessionStorage.length).toBe(0)
  expect(request).not.toHaveBeenCalled()
})

it.each([{ dpop: true }, { responseVault: true }])(
  'does not start authorization or custody when native proof key generation fails (%j)',
  async (options) => {
    vi.stubGlobal('crypto', webcrypto)
    const generateKey = vi.spyOn(webcrypto.subtle, 'generateKey')
      .mockRejectedValue(new DOMException('unsupported', 'NotSupportedError'))
    const request = vi.fn()
    vi.stubGlobal('fetch', request)
    const auth = createAtolBrowserAuth({ ...config, ...options })

    await expect(auth.beginLogin()).rejects.toThrow('DPoP is required')
    expect(generateKey).toHaveBeenCalledExactlyOnceWith('ML-DSA-87', false, ['sign', 'verify'])
    expect(request).not.toHaveBeenCalled()
    expect(localStorage.length).toBe(0)
    expect(sessionStorage.length).toBe(0)
  },
)

it('requires an explicit legacy choice for synthetic sessions and for browsers without ML-DSA-87', async () => {
  vi.stubGlobal('crypto', webcrypto)
  const importKey = vi.spyOn(webcrypto.subtle, 'importKey')
    .mockRejectedValue(new DOMException('unsupported', 'NotSupportedError'))
  const request = vi.fn().mockRejectedValue(new Error('synthetic discovery failure'))
  vi.stubGlobal('fetch', request)

  expect(() => createAtolBrowserAuth({ ...config, allowTestSessions: true }))
    .toThrow('requires verified credentials')
  vi.spyOn(console, 'warn').mockImplementation(() => undefined)
  const auth = createAtolBrowserAuth({
    ...config,
    requireMLDSA87: false,
    dpop: false,
    allowTestSessions: true,
    initialTestSession: {
      access_token: makeAccessToken(),
      id_token: makeIDToken(),
      token_type: 'Bearer',
      expires_in: 3600,
    },
  })
  await expect(auth.init()).resolves.toMatchObject({ isAuthenticated: true })
  expect(importKey).not.toHaveBeenCalled()
  expect(request).not.toHaveBeenCalled()
  expect(auth.isDPoPActive()).toBe(false)
  auth.destroy()
})
