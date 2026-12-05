# @atol-sh/js

[![npm version](https://img.shields.io/npm/v/@atol-sh/js.svg)](https://www.npmjs.com/package/@atol-sh/js)
[![CI](https://github.com/atol-sh/atol-sdk-js/actions/workflows/ci.yml/badge.svg)](https://github.com/atol-sh/atol-sdk-js/actions/workflows/ci.yml)
[![license](https://img.shields.io/npm/l/@atol-sh/js.svg)](./LICENSE)

Framework-agnostic browser security core for [Atol](https://atol.sh): a
single config-driven client for OIDC authentication (Authorization Code +
PKCE), DPoP sender-constrained tokens (RFC 9449), silent renewal, cross-tab
coordination, and permission loading. `@atol-sh/react` is the React
binding, built as a thin wrapper over this same core.

Building a React app? Use [`@atol-sh/react`](https://github.com/atol-sh/atol-sdk-react)
instead, the React binding over this core. Either way you'll need a
publishable key id (`atol_kid_...`) -- get one from [console.atol.sh](https://console.atol.sh).

## Install

```bash
npm install @atol-sh/js
```

## Quickstart

The keystone export is `createAtolBrowserAuth`. Everything else in the
package is a lower-level primitive it is built from.

```ts
import { createAtolBrowserAuth } from '@atol-sh/js'

const auth = createAtolBrowserAuth({
  issuer: 'https://id.atol.sh',        // OIDC issuer URL
  clientId: 'atol_kid_abc123',         // publishable key id, safe for the browser
  audience: 'https://api.example.com', // optional API audience
  scopes: 'openid profile email',      // optional; used verbatim (no offline_access by default)
  redirectUri: 'https://app.example.com/callback',
  postLogoutRedirectUri: 'https://app.example.com/logout',
  dpop: true,                          // optional RFC 9449 sender-constrained tokens
  useRefreshTokens: false,             // default (same-site); REQUIRED true for cross-site apps
  storage: 'memory',                   // tokens are always memory-only
})

const unsubscribe = auth.onSessionChange(({ isAuthenticated, user, organizationId }) => {
  render(isAuthenticated, user, organizationId)
})

// On startup: handles a redirect callback, or silently restores a session
// from the IdP session cookie.
await auth.init()

// Start a login. returnTo is transaction-bound application state; it never
// changes the registered redirect URI. After verified credentials commit,
// the SDK restores it with same-origin history navigation.
await auth.beginLogin({ returnTo: '/dashboard' })

// On the redirect URI page: exchange the code for tokens. init() calls
// this automatically, so most apps never call it directly.
await auth.completeLogin()

// Switch the credential context after the user chooses an organization.
// This mints a new access/ID-token pair; it is not a generic token refresh.
await auth.selectOrganization('01KV4BNVVNZ4TNY0PP0CVXPZWP')

// Get a token for an API call (DPoP-aware: pass the request you're about
// to make so the proof's `htm`/`htu` bind to it):
const result = await auth.getAccessToken({
  dpop: { method: 'GET', url: 'https://api.example.com/me' },
})
if (result) {
  const headers = result.proof
    ? { Authorization: `DPoP ${result.token}`, DPoP: result.proof }
    : { Authorization: `Bearer ${result.token}` }
}

// Sign out (revokes the refresh token, then RP-initiated end_session):
await auth.logout()
```

### Ordinary callback custody upgrades

Treat the ordinary browser `request_uri` as opaque. Current issuers can
return a 64-character unpadded base64url suffix derived from the full SHA-384
root identifier. The SDK also preserves canonical 43-character suffixes
from retained requests and earlier issuers throughout navigation, retry,
and terminal settlement.

New ordinary OIDC callbacks use a purpose-bound SHA-384 code commitment in
browser-local custody. After an issuer upgrade, the SDK retires a saved
predecessor proof only after an authenticated terminal response from its
original issuer. A pending or ambiguous response preserves the exact local
record for retry. If a lost authorization response leaves the old tab's
history indeterminate, start a fresh sign-in in a new tab opened independently
of the old tab. The fresh tab has separate ownership and leaves the earlier
record in place. It stays signed out until an explicit sign-in. Old and new
SDK versions use the same Web Lock coordination ID. PKCE and DPoP protocol
hashes keep their standard algorithms.

### Response-vault v1

Registered clients can opt into the public response-vault protocol when their
authorization server and same-origin relay support it:

```ts
const auth = createAtolBrowserAuth({
  issuer: 'https://id.example.com',
  clientId: 'example-spa',
  audience: 'https://api.example.com',
  scopes: 'openid profile email',
  redirectUri: 'https://app.example.com/callback',
  postLogoutRedirectUri: 'https://app.example.com/logout',
  dpop: { required: true },
  responseVault: true,
})
```

`responseVault: true` pushes authorization parameters in JSON request bodies,
navigates to a parameter-free `/auth/authorize`, and redeems the server-held
code through the same-origin client relay. Authorization codes, state, nonce,
PKCE material, request URIs, transaction IDs, and tokens never appear in a
navigation URL or `postMessage`. Every grant gets a fresh non-extractable DPoP
key, and tokens are validated before the one-use result is acknowledged.
Invalid or superseded grants are durably rejected, revoking any exact token
family relay already issued instead of leaving a server-side orphan.

The server publishes its v1 endpoints and registered binding in OIDC
discovery. A random PAR idempotency key makes an ambiguous push exactly
retryable, while a separate cancellation capability authorizes settlement
after mutable cookie and CSRF authority is cleared. Acknowledgement deletes
the delivery and enters a bounded `publishing` state; the SDK publishes
validated credentials locally, finalizes server adoption, then atomically
marks local custody `published` and releases its slot. Failure before that
last local transition rejects and revokes the exact family within the
compensation window.

Response-vault v1 requires a non-empty audience, mandatory DPoP, a clean
callback URL, and a distinct same-origin post-logout URL. It does not support
`deriveEncryptionKey`, whose URL-fragment delivery is incompatible with a
parameter-free callback. See [RESPONSE_VAULT_PROTOCOL.md](./RESPONSE_VAULT_PROTOCOL.md)
for the supported v1 contract.

Other methods on the returned client: `forceRenew()` bypasses the
freshness check and renews immediately; `stepUp()` forces re-authentication
(`prompt=login`, `max_age=0`, `acr_values=mfa` by default) for a sensitive
operation that requires a fresh auth; `selectOrganization(id)` starts a
distinct silent organization grant and exposes the selected ID on
`AtolSession.organizationId`. Pass `null` to request an unscoped grant for
the same authenticated subject on the existing client. Both tokens must
verify with the requested scope before the SDK replaces the previous pair.
`restartLogin()` explicitly settles the exact
response-vault authorization that made signed-out initialization fail, then
starts one fresh login; `canRestartLogin()` reports whether this runtime holds
the hidden exact authority required for that operation;
`signDPoPProof(method, url)` signs a
standalone RFC 9449 proof for a request to your own protected resource;
`isDPoPActive()` reports whether DPoP is in effect. In the default signature
policy, an enabled DPoP configuration requires native ML-DSA-87 support.
`destroy()` tears down timers and subscriptions. If a browser resource close
throws, the client stays destroyed, retains only that cleanup ownership, and
throws `AtolBrowserAuthCleanupError`; calling `destroy()` again retries the
incomplete step.

## Lower-level primitives

The core also exports the building blocks for consumers who assemble their
own flows:

- **DPoP** - `createDPoPKeyManager` (per-tab non-exportable ML-DSA-87 key,
  RFC 9449 proofs).
- **Verification** - `verifyIdToken` (JWKS signature + issuer + audience +
  required OIDC claims and callback nonce).
- **OIDC / PKCE** - `createUserManager`, `exchangeCode`,
  `refreshTokenGrant`, `revokeToken`. Browser authorization, including
  `prompt=none` iframe renewal, is admitted through durable ordinary PAR
  before navigation. Once `exchangeCode` dispatches the single-use code,
  transport loss or an incomplete response rejects with
  `AuthorizationCodeExchangeUncertainError` and code
  `authorization_code_exchange_uncertain`.
- **Cross-tab** - `createTokenBroadcast`, `hasBroadcastSupport`,
  `withTabLock`, `hasTabLockSupport`.
- **Permissions** - `loadPermissions`, `permissionKey`.
- **Encryption** - `KEKVault`, `unwrapDEK`, `extractKEKFromFragment`,
  `kekBase64ToBytes`, `base64ToBytes` / `bytesToBase64Url` /
  `stringToBase64Url`.
- **Claims** - `parseAtolUser`, `decodeJWTPayload`, `getTokenExpiry`.

See the published type declarations (`dist/index.d.ts`) for the full
signatures; every export carries a doc comment.

## Security

For browser deployments, TLS negotiation and certificate trust belong to
the browser and the endpoint. The SDK's fetch and navigation calls inherit
those settings. Qualify supported browsers and the deployed endpoint before
routing them to a private CNSA 2.0 listener. Transport settings are separate
from OIDC signature and browser DPoP key support.

This is a security library first. Key properties:

- **Memory-only tokens.** Access, ID, and (when opted in) refresh tokens
  live in an in-memory store and are never written to `localStorage` or
  `sessionStorage`. `sessionStorage` holds transient OIDC state/PKCE plus
  non-secret tab ownership and, in response-vault mode, one opaque active
  reference. `localStorage` holds only the non-secret credential generation
  and signed-out status. A page reload starts with an empty token store; the
  client recovers by silently renewing against the IdP session cookie unless
  durable local authority records that the application is signed out.
- **Ordinary redirect custody.** A DPoP authorization key staged before an
  ordinary full-page redirect remains in IndexedDB for the SDK's explicit
  15-minute browser-ceremony window plus the full 10-minute exchange lifetime
  of a code issued at that boundary. OIDC state cleanup and callback
  validation use the same checked 25-minute custody window; equality is
  expired. This is a fail-closed client custody policy, not authorization
  server authority. Response-vault mode instead has one server-enforced
  10-minute whole-transaction deadline and stores its key in that separate
  transaction record.
- **Ordinary authorization protocol v2.** Discovery must publish the nested v2
  PAR, pre-navigation cancellation, and settlement endpoints. The SDK sends
  one canonical credentialless form request, persists its cancellation
  capability before transport, and navigates with only `client_id` and the
  admitted `request_uri`. If it cannot durably adopt the PAR response, it
  resubmits the byte-identical form to the pre-navigation endpoint before
  removing custody. PAR responses require exact `application/json`, and
  settlement requests require exact `application/json`, both without
  media-type parameters. The SDK authenticates a cross-origin response only
  through the browser-visible `Atol-Browser-Authorization: v2` header. It does
  not use hidden CORS response headers as authority. Missing, unexposed,
  repeated, or unequal signals retain or settle custody and never authorize
  navigation or cleanup.
- **Pending ordinary sign-in.** A failed request can leave resumable
  authorization in that browser tab. `OrdinaryAuthorizationPendingError`
  indicates that the outcome is uncertain. For an interrupted login start,
  retry with the same `beginLogin()` options. If a different sign-in is still
  pending, the SDK throws `OrdinaryAuthorizationIntentConflictError` with
  `pendingMode` set to `silent` or `interactive`. Let the user explicitly
  start over by calling `cancelLogin()` on an uninitialized client in the
  same tab, then call `beginLogin()` with the new options after cancellation
  succeeds. Keep any pending callback URL available for SDK recovery until
  the authorization settles. To start a separate sign-in, open the app in
  a new browser tab without copying the previous tab's session state.
- **Response vault.** A response-vault client stores a bounded authorization
  transaction and non-extractable key handle in IndexedDB, with
  only an opaque same-tab reference in `sessionStorage`. One durable
  client-origin slot admits exactly one transaction across tabs and registered
  bindings. PAR and issuer-init use POST bodies; authorize and callback
  navigations are parameter-free. The same-origin relay supports exact
  redelivery after an ambiguous network loss. Capability acknowledgement
  deletes the delivery and opens bounded compensation, local publication
  installs validated credentials, and capability finalization confirms
  adoption. A crash that loses an acknowledged success rejects the exact
  unavailable family before obtaining one fresh silent grant; terminal errors
  retain and re-surface their exact classification. Bearer material is never
  persisted for recovery. Validation and authority failures enter an
  idempotently retryable rejection lineage that revokes and consumes the exact
  transaction, including a finalized transaction during the compensation
  window. Finalization reaches local `adopted`; `completePublication()`
  atomically changes it to `published` and releases the live origin slot.
  Ordinary crash scans compensate abandoned `adopted` custody and exclude
  clean `published` custody, while explicit logout includes both.
  Delivery-recovery routes remain private one-shot custody, and cleanup
  diagnostics retain no caught browser or transport errors. Active-custody
  recovery exposes only named binding, invalidation, busy, rejection, and
  cleanup diagnostics; unknown storage or WebCrypto values are discarded.
- **Iframe-default renewal, refresh required for cross-site.** By default
  the client renews in a hidden iframe against the IdP session cookie
  (`prompt=none`) and requests no refresh token, so there is no long-lived
  bearer credential to leak. The iframe path depends on the IdP session
  cookie being sent from a third-party context, which Safari ITP blocks
  outright and Chrome's third-party-cookie phase-out removes, so it fails
  **unconditionally** for a cross-site app -- one served on a different
  registrable domain than the IdP. Such apps therefore **must** set
  `useRefreshTokens: true`; that appends `offline_access` and renews via the
  refresh-token grant (memory-only, rotated, and DPoP-bound when `dpop` is
  on). Same-site apps (a console on a subdomain of the IdP) reach the
  first-party session cookie in the iframe and leave it `false`.
- **DPoP sender-constraint (RFC 9449).** When `dpop: true`, a per-tab,
  non-exportable ML-DSA-87 keypair is generated and a proof JWT is
  attached to every token-endpoint call and to `getAccessToken({ dpop })`
  results. A stolen access token cannot be replayed from another client
  without the private key, which never leaves the browser's WebCrypto
  keystore. Every token response is rejected unless `token_type=DPoP` and
  the access token's `cnf.jkt` matches that tab key. Key creation failure
  stops authentication under the default policy. In explicit legacy mode,
  `dpop: { required: true }` requires the ES256 key to be available.
- **PKCE + nonce + ID token verification.** Login uses OIDC Authorization
  Code with PKCE (no implicit flow, no client secret in the browser).
  Callback state and PKCE are consumed through oidc-client-ts, while the SDK
  performs the DPoP-aware code exchange and verifies the ID token against
  the issuer's JWKS, including the stored nonce when present.
- **Signal-only cross-tab coordination.** `BroadcastChannel` messages carry
  only credential-invalidation and session-ended signals. Access, ID, and
  refresh tokens never cross tabs; each receiving tab renews with its own
  DPoP key and grant.
- **Durable RP-initiated logout.** `logout()` atomically rotates the
  origin-wide credential generation into a non-secret signed-out tombstone
  before asynchronous teardown. It attempts refresh-token revocation
  (RFC 7009) and the issuer's `end_session` endpoint with a one-use callback
  state, and surfaces either failure. Reloads and tabs without
  `BroadcastChannel` remain signed out even if the IdP session cookie still
  exists. Failed attempts retain exact in-memory revocation and ID-token-hint
  custody for a same-runtime retry. Only an explicit `beginLogin()` clears
  the tombstone under a fresh generation; successful `restartLogin()` does so
  only after the abandoned authorization has been settled.
- **Exact abandoned-login cancellation.** In response-vault mode,
  `cancelLogin()` is available only before client initialization on a
  signed-out browser. It claims and rejects the exact pending interactive
  generation, releases local custody, and never navigates to the issuer or
  ends an established session. Ambiguous rejection remains durable for an
  exact retry under an `interactive_cancel` provenance. Hidden-iframe renewal
  custody and generic lifecycle rejection can never satisfy that provenance.
  Damaged local key custody remains cancellable only when the durable source
  mode still proves that the transaction was interactive. Cleanup ownership is
  latched only after that durable cancellation claim succeeds. If rejection
  releases custody before tab-owner rotation is persisted, a same-runtime
  retry must replace and reread the retained local fence before it resolves.
  `beginLogin()` and `cancelLogin()` execute in call order, and every
  concurrent cancellation caller receives the same in-flight promise even if
  logout or another precondition changes while it runs. A same-tick logout
  therefore awaits an earlier queued cancellation; later cancellation
  requests are unavailable until logout finishes. Destroy cleanup is re-armed
  only after a later explicit login successfully establishes new interactive
  custody. An initialized client with an active session rejects cancellation.
  For ordinary browser authorization, `cancelLogin()` requires an
  uninitialized client and the exact current tab generation. If a request
  was submitted, the SDK requires the issuer's authenticated cancellation
  before permitting a different sign-in. A lost initial challenge is
  recovered with the original capability-free request before cancellation.
- **Explicit closed-tab restart.** If `init()` rejects while a signed-out
  replacement tab finds response-vault custody abandoned by a closed tab,
  ordinary `cancelLogin()` remains same-tab scoped and returns a busy error
  without sending rejection. `restartLogin()` first persists and rechecks a
  new origin-wide signed-out generation owned by that restart only while the
  captured generation is still current, clears local
  session state, and then fences only the failure-time reference, binding,
  mode, full old generation, and active slot. A fresh authorization starts
  exactly once and only after `/reject` returns an empty 204 or an authenticated
  terminal-only probe returns 410. Ambiguous responses, authenticated 409,
  local cleanup failure, or a concurrently superseded logout generation retain
  the initialization failure for an exact retry and start no new PAR.
  `canRestartLogin()` is the read-only UI capability check; generic startup,
  callback, logout, successful initialization, and destroyed states return
  `false` and are never promoted into restart authority.
- **Expired verification left by another tab.** Response-vault login and
  renewal can release an expired interactive sign-in from another tab within
  the same client binding and active logout generation. The SDK holds the
  authorization Web Lock and releases the exact local slot only after the
  issuer authenticates terminal state for its bootstrap or transaction. Lost
  PAR responses require the server to check for the linked transaction. Live
  or uncertain results keep the pending authorization in custody.

Found a vulnerability? See [SECURITY.md](./SECURITY.md) for how to report
it privately.

## Device intelligence (optional subpath)

```ts
import { DeviceCollector } from '@atol-sh/js/device'

const collector = new DeviceCollector('https://api.atol.sh', publishState)
await collector.collect({
  credentialGeneration: 1,
  authorize: async ({ method, url }) => {
    const credential = await auth.getAccessToken({ dpop: { method, url } })
    if (!credential) throw new Error('No authenticated session')
    return credential.proof
      ? {
          scheme: 'DPoP',
          accessToken: credential.token,
          dpopProof: credential.proof,
        }
      : { scheme: 'Bearer', accessToken: credential.token }
  },
})
```

The `@atol-sh/js/device` subpath is split out of the core barrel and
dynamic-imports `@atol-sh/fingerprint` (an optional peer dependency) so
consumers who don't use device intelligence never pull it into their
bundle. Install `@atol-sh/fingerprint` alongside `@atol-sh/js` to use it.
The collector validates the complete identify response before publishing
device state; malformed or drifted success payloads produce a closed error
and never receive invented defaults. Its operation-scoped credential owner
acquires the access token and DPoP proof atomically for the exact identify
URL; neither value is stored by the collector. Increment the non-secret
`credentialGeneration` whenever the session credential rotates. A newer
generation immediately fences late responses from every older request. Call
`collector.invalidate()` on logout before releasing the collector; future
credentials must continue with a higher generation.

### Application data-key wrapping

The core JS SDK unwraps the issuer's v2 AES-256-GCM envelope and reads
historical unversioned wrappers. The v2 envelope adds a `v2.` prefix and
authenticates the wrapping version. A password sign-in can rewrap an
existing application key with the new KEK while preserving the DEK. If
a browser vault holds an old KEK, sign in again with the password to
refresh its custody.

## CNSA 2.0 token and proof signatures

`createAtolBrowserAuth`, `verifyIdToken` and `verifyAccessToken` require
RFC 9964 ML-DSA-87 JWT signatures by default. The core uses native WebCrypto
and the issuer's advertised AKP verification keys.
Auth still checks audience, expiry, token type, and nonce as applicable.

With DPoP enabled, the default policy also requires an ML-DSA-87 proof key.
The private key stays non-exportable when a redirect needs to stage its
opaque key handle. An unsupported runtime stops before issuer discovery
or authorization. `dpop: false` disables proofs on ordinary browser flows
and keeps the ML-DSA-87 JWT requirement. Manual DPoP callers get ML-DSA-87
from `createDPoPKeyManager()` and must handle a null result as unsupported.
RFC 9449 `ath` and RFC 7638 thumbprints keep SHA-256 as required by their
wire formats.

For an explicitly supported legacy issuer, set `requireMLDSA87: false` to
use its existing JWKS verification policy and ES256 DPoP keys. Manual
proof clients can use `createDPoPKeyManager('ES256')` for that compatibility
path. Synthetic sessions require both the existing test-only opt-in and
`requireMLDSA87: false`.

New ordinary browser authorization records use SHA-384 to identify the
callback Web Lock. Existing records keep their original lock so a refreshed
tab still coordinates with a predecessor tab. Existing attempts are
settled before starting a fresh sign-in. If cancellation is ambiguous, the
SDK retains that custody and retries settlement. Tabs on the predecessor
SDK must refresh before they can open a new-format record.

Use a browser with native ML-DSA-87 generation, JWK export and
verification, and qualify structured cloning for redirect flows. Compatible
Node runtimes can verify server-side.
Node 24.23.0 is exercised in CI for ML-DSA-87. The package requires
Node 22.12.0 or later for the ESM dependency used by its CommonJS
entry point. The strict proof and token paths cap each compact JWT at
24 KiB. Confirm the issuer, resource server, and intermediaries permit
the combined header size. Settle existing authorization transactions
before upgrading browsers or issuers to the new default.

## Browser support

Requires a browser with WebCrypto (`crypto.subtle`): all evergreen
browsers (Chrome, Firefox, Safari, Edge) on both desktop and mobile.
When WebCrypto is unavailable (for example, a non-browser or non-secure
context), DPoP key generation returns `null` and the client falls back to
plain Bearer tokens automatically -- `isDPoPActive()` reports `false` and
no proof is attached for ordinary clients. Response-vault mode never falls
back: missing WebCrypto is a fatal authorization error.

## Troubleshooting

- **Silent renew fails under Safari ITP, or any cross-site third-party-cookie
  blocking.** The default renewal model uses a hidden iframe against the
  IdP session cookie, which requires that cookie to be readable in a
  third-party context. Safari ITP blocks this outright, and Chrome's
  third-party-cookie phase-out removes it too. Fix: set
  `useRefreshTokens: true` so the client renews via the refresh-token grant
  instead.
- **"invalid redirect_uri".** The `redirectUri` you pass must be allow-listed
  for your publishable key in [console.atol.sh](https://console.atol.sh).
  Add the exact URI (scheme, host, port, path) there.
- **Authentication reports unavailable ML-DSA-87 support.** Use a browser
  with native support for the required signature operations. A server-issued
  `DPoP-Nonce` challenge is retried
  automatically with the nonce attached -- no consumer action needed.
- **Permission checks return `false` unexpectedly.** `loadPermissions`
  denies by default: a `false` means either the server-side permission
  genuinely isn't granted, or the bulk load itself failed (network error,
  shape mismatch) and the caller is expected to treat "unknown" the same as
  "denied".

## Contributing

See [CONTRIBUTING.md](./CONTRIBUTING.md) for dev setup, the test/coverage
gate, and the PR process. Please read [CODE_OF_CONDUCT.md](./CODE_OF_CONDUCT.md)
before participating.

## Changelog

See [CHANGELOG.md](./CHANGELOG.md) for release notes.

## License

Apache-2.0. See [LICENSE](./LICENSE) and [NOTICE](./NOTICE).
