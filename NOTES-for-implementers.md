# Notes for implementers

How the `sealcomms-v1` specification is split into packages, and the extension points every implementation exposes. Section numbers refer to [SPEC.md](SPEC.md).

All packages are written from this specification and the vectors only. Every package's test suite MUST load `vectors/*.json` from `sealcomms-spec` and pass all cases relevant to its role.

## 1. Packages

Dependencies between the packages (laravel → php, nuxt → js, and test suites → spec) are pinned by commit SHA until each package is published to its registry with provenance (npm provenance, signed Composer releases); tags alone are not immutable.

### `santosalan/sealcomms-php` — framework-agnostic core (PHP ≥ 8.2, ext-sodium)

- Constructions of section 6: key ids, signed messages, binding, minute keys, envelopes, BFF route signature, file blocks.
- Server procedures of section 7: carrier selection, opening, route binding with query normalization, replay registration, response sealing, segmented downloads, handshake issue/consume.
- Configuration object with the validation of 4.1, 4.4 and 4.5 (`enabled`, `configured`, state).
- Details and handshake responders, client-incident handlers (5.1–5.4).
- **PSR-15 middleware** implementing the pipeline of 7.1 on PSR-7 requests/responses (streams for uploads and downloads, temporary files cleaned on every exit path).
- **BFF signer** for PHP BFFs: nonce extraction and route signing (section 10).
- Key generation helpers (print only) and a configuration check usable from any console.
- No framework, no storage and no notification code: everything host-specific goes through the interfaces of section 2.

### `santosalan/sealcomms-laravel` — Laravel adapter

- Service provider, config file mapping the `SEALCOMMS_*` variables, route registration for the four endpoints (paths configurable).
- Middleware wrapping the core for Laravel requests, including the input re-normalization of 7.6 through the framework's own string-trimming and empty-to-null middleware with the `password_fields` exceptions.
- Nonce store on a dedicated Redis connection named `sealcomms` (not the cache, session or queue connection) with `add` / `put` / atomic `take`, `identity()` and `evictionPolicy()`.
- Trusted proxies wiring from `SEALCOMMS_TRUSTED_PROXIES`.
- Options `SEALCOMMS_REQUIRE_ROUTE_SIGNATURE` (default off, `403 route_signature_required`), `SEALCOMMS_SKEW_PROBE_MINUTES` (default 10) and `SEALCOMMS_SIGNING_PREVIOUS_PUBLIC_KEY` (rotation, 13.6).
- Session binding adapter for Sanctum personal access tokens (binding stored encrypted in a column of the token row) and a contract for other guards.
- Console commands: generate transport key, generate signing key, check configuration.
- Incident listener contract bound to Laravel events; the application decides logging, storage and notification.

### `@santosalan/sealcomms` — JavaScript (`sealcomms-js`; tweetnacl + @noble/hashes)

Exports (the client is also exported at the package root; `/sw` is an alias of `/service-worker`):

- `@santosalan/sealcomms/core` — constructions of section 6 and the block format of section 9, isomorphic (browser and Node).
- `@santosalan/sealcomms/client` — browser client: details decision and caching (8.2, 8.3), clock correction, handshake and login (8.4), sealed `fetch` wrapper with carriers (5.5), response checks, retries (8.7), session storage and state checks (8.6), incident reports (8.9), uploads (sealed in slices; a Web Worker is optional, the wire format is the same), segmented downloads. Options include `loginRoutes` and `sessionHeaders()` (4.3).
- `@santosalan/sealcomms/bff` — Node helpers: nonce extraction, route signing, header building (forwarded host/proto/IP), proxy helpers that forward sealed bodies untouched (section 10).
- `@santosalan/sealcomms/service-worker` (alias `/sw`) — the download service worker script of 9.6 plus the page-side controller.
- The core and client modules MUST also work outside browsers (Node, React Native, Electron) for non-browser clients (8.10): pinned keys and audience come from build-time configuration, and storage goes through a pluggable adapter (e.g. the platform keychain).

### `@santosalan/sealcomms-nuxt` — Nuxt module (`sealcomms-nuxt`)

- Module options: `pinnedSigningKeys` is inlined into the client bundle at build time and is **not** a `NUXT_PUBLIC_*` run-time key unless `allowRuntimePins: true` (SPEC 2.4). Other options map to runtime config: public (`apiBase`, endpoint paths, route lists) and private (`bffClientId`, `bffSecret`, `trustForwardedHeaders`, `trustedProxies`).
- `dev` mode bound to the Nuxt development build only.
- Depends on `sealcomms-js` pinned by **commit SHA** (`github:Sealcomms/sealcomms-js#<40-hex sha>`; tags can be moved) until the package is published to the registry with provenance; never a branch or tag.
- Server-side (SSR) calls follow SPEC 8.10: plain only for routes in a build-time copy of the published exclusions.
- Composable wrapping the client for `$fetch` / `useFetch`, plugin registering the download service worker under the configured scope, server middleware/utilities that sign BFF calls and proxy the details and handshake endpoints with `no-store` and the forwarded host.
- Message keys of 8.8 resolved through the application's i18n; a default English message set is shipped.

## 2. Extension points

### 2.1 Incident events (12.1)

```
interface IncidentListener { handle(IncidentEvent event): void }
```

Called synchronously, must not throw into the request path (exceptions are swallowed and logged without context). State incidents are delivered with `state = raise | clear`. The host owns aggregation, persistence, throttling and notification (12.3 is a recommendation). The event never contains secrets; the listener must not add them.

### 2.2 Session binding contract (7.7)

```
interface SessionBinding {
  resolve(request): { sessionId: string, binding: bytes, bffClient: string | null } | null   // null: no session or no usable binding
  attach(sessionId: string, binding: bytes, bffClient: string | null): void                  // after a successful handshake-route action that created the session
  confirm(request, sessionId: string): bool                         // after host authentication: the host used the same session (7.7)
  detach(sessionId: string): void                                   // logout / revocation
}
```

- Adapters store the binding encrypted at rest and treat a binding that cannot be decrypted as absent.
- Expired or revoked sessions resolve to `null`; a stored record without the `bffClient` field resolves to `null`.
- `bffClient` is the verified BFF client id of the login request, or `null` for a direct login; the core refuses later requests through another client (`client_mismatch`).
- The Sanctum adapter maps `sessionId` to the personal access token id and stores the binding beside the token; the login action obtains the binding from the request attribute set by the middleware and calls `attach`.
- On the client side the equivalent contract stores `{binding, snapshot}` with the session token (8.6). The snapshot is `{state, key_id}` only; the signing key is not part of it, so signing-key rotation never ends a session (13.6).
- Browser binding storage modes `auto` (default) / `wrapped` / `plain` (8.6.1): `wrapped` encrypts the binding at rest with a non-extractable AES-GCM key kept in IndexedDB. The binding itself cannot be a non-extractable `CryptoKey` in v1 because WebCrypto has no XSalsa20-Poly1305 or BLAKE2b.

### 2.3 Nonce store (13.4)

```
interface NonceStore {
  add(key: string, ttlSeconds: int): bool        // atomic set-if-absent; false when present
  put(key: string, value: string, ttlSeconds: int): void
  take(key: string): string | null               // atomic get-and-delete; only one concurrent caller gets the value
  isShared(): bool                               // used by the configured check
  identity(): string                             // connection identity (driver, host, port, db index/path, user) for the dedication check
  evictionPolicy(): string | null                // e.g. "noeviction"; null when the server refuses to tell
}
```

The store MUST be dedicated (13.4): the core compares `identity()` with the identities of the host's cache, session and queue stores supplied by the adapter, and in production refuses equality or an eviction policy other than `noeviction`. Every failure throws a store exception, which the core maps to `replay_store_unavailable`. Reference implementation: Redis (`SET NX EX`, `GETDEL`). An in-memory implementation exists for tests and reports `isShared() = false`.

### 2.4 Message keys (8.8)

`sealcomms.unavailable`, `sealcomms.clock`, `sealcomms.session_ended`, `sealcomms.state_changed`, `sealcomms.throttled`, `sealcomms.file`, `sealcomms.download_unsupported`, `sealcomms.generic`, `sealcomms.close`. The client calls a host-provided `notify(key)` (debounced 3 s) and a `translate(key)` hook; libraries never hard-code user-facing text except an English fallback set.

### 2.5 Route configuration

All lists use the pattern language of SPEC 4.6 (`/`-patterns for paths, others for route names; `*`, `**`, `{name}`).
- `bff_routes` (server): per BFF client, allowed browser-route → API-route mappings (SPEC 7.3.1).
- `published_exclusions` (server): browser-facing exclusions signed in the details answer (SPEC 8.5).
- `response_headers` (server): host headers sealed into responses (SPEC 7.5).

- `excludedRoutes` / `excluded_routes`: route-name or path globs outside the mechanism; must be identical on client and server.
- `handshakeRoutes` / `handshake_routes`: routes that consume a handshake (login, password reset, …). Client lists use browser-facing paths (4.3).
- `loginRoutes` (client): the handshake routes that create a session and therefore store the binding.
- Endpoint paths of 5.1–5.4 (defaults under `/sealcomms/`, each configurable).
- Reserved for the v1.1 `media-url` extension: path prefix `/sealcomms/media/`, header prefix `x-sealcomms-media-`, error codes `signed_url_*`. Do not use them in v1 code.

### 2.6 Host hooks

- `isProduction()` — environment detection for 4.4 and 4.5.
- Input normalizer callback (7.6) with the `password_fields` list.
- Client IP and audience resolution honouring trusted proxies (13.3).
- Rate limiter used by the handshake and report endpoints.
- File response introspection: size, name, type, stable etag and ranged reads for storage-backed responses (9.5).

## 3. Interoperability checklist

- [ ] Strict base64 decoding (canonical form only).
- [ ] Byte-exact signed strings and route strings (vectors `handshake`, `details`, `bff-route`).
- [ ] Envelope serialization reproduces `plaintext` of the vectors byte for byte.
- [ ] Query normalization passes `query.json`.
- [ ] Every `negative.json` case of the package's role returns the expected outcome.
- [ ] Downloads: same etag across segments, absolute block indices, final flag only in the last segment.
- [ ] No secret, nonce, payload or proof header ever reaches a log.
