# Changes in SPEC draft 1.3.0

This draft closes the spec-level findings of the independent security review (H1, M1, M3, M4, M6, M7, M8, L1–L5, L7, L9, L10 and the INFO notes); see SPEC.md §15, design decisions 42–57. The review's implementation-only findings are listed under each package below.

The tag stays `sealcomms-v1` because the specification is still a draft. Some changes break the wire format, so every vector that depends on them was regenerated. The suite now has 13 files and 246 vectors, with two new files: `route-patterns.json` and `client-ip.json`.

## Wire-breaking changes

These affect every package:

1. **Per-direction minute keys (6.7).** The key derivation becomes `BLAKE2b-256(key = binding, msg = "sealcomms-v1/minute/" || dir || "/" || MINUTE)`.
   - `dir` is `req` for requests and upload file keys, and `res` for responses, download descriptors and download file keys.
   - `minute.json` now gives `request_minute_key_hex` and `response_minute_key_hex`.
2. **Details statement (6.5).** Two lines are added to the signed message, `params` and `exclusions`, and the statement gains the matching string fields.
   - The `secure` top level gains `excluded_routes`.
   - `params.replay_ttl` now defaults to 240.
3. **Response envelope `headers` (6.9).** The field is always present and sits between `status` and `file`/`data`. It holds lowercase header names in byte order, with string values.
4. **Raw-body descriptor `type` (9.3).** The `body` descriptor gains `type` as its last field.
5. **Query normalization (7.3).** Pairs are now stable-sorted by name only, so values keep their order within a name.
6. **Strict JSON on receive (6.11).** Receivers reject:
   - duplicate keys anywhere in an envelope;
   - lone surrogate escapes;
   - invalid UTF-8;
   - trailing data after the JSON value;
   - transport integers written with a fraction, an exponent or as strings.
7. **HEAD on protected routes** is answered with `405 unsupported_method`.
8. **New server error codes:** `route_not_allowed` (403), `client_mismatch` (403) and `unsupported_method` (405). **New incidents:** `route_not_allowed` and `bff_client_mismatch`, both high severity.

## `sealcomms-php` (core, PSR-15, BFF signer)

1. Derive minute keys per direction.
   - Open requests with `req` keys, including the clock-skew probe.
   - Seal responses and download descriptors with `res` keys.
   - Derive upload file keys from `req` keys and download file keys from `res` keys.
2. Statement and details:
   - Add `params` and `exclusions` to the signed message and the statement.
   - Publish `excluded_routes` from the new config key `published_exclusions`.
   - Default `SEALCOMMS_REPLAY_TTL` is 240, with a minimum of 240.
3. Response `headers`:
   - Seal the `response_headers` allowlist into the envelope and remove those headers from the wire.
   - `set-cookie` and hop-by-hop headers can never be listed.
4. Raw sealed body:
   - Require `body.type` (missing or empty is `file_manifest`).
   - Set the request content type from it.
   - Never parse the body as JSON.
5. Query comparison: stable sort by name only.
6. Strict JSON parser for envelopes: duplicate keys, lone surrogates, UTF-8 validity, trailing data, integer-only transport fields. Failures are `invalid_payload`.
7. **RoutePatterns rewrite (4.6):**
   - `/`-patterns match only paths; other patterns match only route names.
   - `*` matches one non-empty segment, `**` matches zero or more segments, `{name}` is a captured placeholder.
   - Invalid patterns make the server `misconfigured`.
   - Must pass `route-patterns.json`.
8. **BFF allowlist (7.3.1):**
   - New config key `bff_routes`, with correlated placeholders.
   - A pair not in the list is `403 route_not_allowed`.
   - Every client needs an entry in production. Outside production, a missing entry allows everything, with a warning.
9. **Session-to-BFF-client binding (7.3, 7.7):**
   - `SessionBinding::attach()` and `resolve()` carry `bffClient`.
   - A request through another client is `403 client_mismatch`.
   - A legacy record without the field resolves to "no session".
   - New method `confirm()` (see NOTES 2.2).
10. HEAD on protected routes is `405 unsupported_method`, and the host action does not run.
11. Rate limiting:
    - Rate key from the socket peer unless the peer is a trusted proxy; then walk `x-forwarded-for` from the right (13.3).
    - IPv6 is keyed by its /64.
    - New global cap `SEALCOMMS_HANDSHAKE_MAX_OUTSTANDING` (default 10000).
    - Must pass `client-ip.json`.
12. Nonce store:
    - `NonceStore::identity()` and `evictionPolicy()`.
    - The configured check refuses, in production, a store whose identity equals the host's cache, session or queue store, and any eviction policy other than `noeviction`. A refused `CONFIG GET` is only a warning.
13. Production detection (4.4): every environment except exactly `local`, `testing` or `development` (after trimming and lower-casing) is production. An empty name is production.
14. Downloads: `etag` is any stable opaque tag of 1..128 printable characters.
    - **StreamDownloadSource:** stop buffering or hashing the whole stream to compute the etag. Use a stable tag (version id, path + mtime + size, cached digest) and read only the requested range where the source allows it.
    - **DefaultFileResponseInspector:** take the etag, size and name from the file/storage metadata, never from a full read. Fall back to spooling only for streams of unknown size.
15. BFF signer:
    - Read incoming `x-forwarded-*` only from its own trusted proxies.
    - Append the peer to `x-forwarded-for`; never copy an untrusted chain.
16. Vectors: run all new kinds and files (`route-patterns`, `client-ip`, `plain_allowed`, `json_*`, `bff_allowlist_*`, `session_*`, direction cases).

## `sealcomms-laravel` (adapter)

1. Config file:
   - Add `bff_routes`, `published_exclusions`, `response_headers`, `SEALCOMMS_HANDSHAKE_MAX_OUTSTANDING` and `environment` (mapped from `APP_ENV` through the 4.4 rule, not `app()->isProduction()`).
   - Set `SEALCOMMS_REPLAY_TTL` to 240.
   - Fix the misleading comment flagged in the review.
2. **Dedicated nonce store by default:**
   - The default store is a dedicated Redis connection named `sealcomms` (its own database index), not the `cache` connection.
   - `identity()` compares host, port, database and user with the `cache.default` store, the session store and the queue connection.
   - `evictionPolicy()` uses `CONFIG GET maxmemory-policy`.
3. **M5 – Sanctum stateful cookie:**
   - After authentication, the user's `currentAccessToken()` id MUST equal the session id the middleware resolved (`SessionBinding::confirm`). Otherwise refuse with `401 missing_key` before the action runs.
   - A cookie-authenticated (stateful) request that resolves no token is refused on protected routes.
4. Store `bffClient` with the token's binding (new nullable column `sealcomms_bff_client` plus a "bound" marker). Rows created before the migration resolve to "no session".
5. **TempFiles (L6):**
   - Use a dedicated temporary directory (e.g. `storage/app/sealcomms-tmp`, mode 0700).
   - Delete files per request, as now.
   - Add a shutdown/terminate sweep, plus a scheduled sweep of files older than 1 hour, so crashed workers leave nothing behind.
6. Trusted proxies: feed `SEALCOMMS_TRUSTED_PROXIES` into Laravel's `TrustProxies`, and derive the rate key from the resolved peer as in 13.3. The README states that the front proxy and the BFF must be listed.
7. Register the HEAD refusal for protected routes. Laravel answers HEAD on GET routes automatically, so the middleware must check this before routing reaches the action.

## `sealcomms-js` (`@santosalan/sealcomms`: core, client, BFF helpers, service worker)

1. Minute keys per direction (`req` to seal requests and uploads, `res` to open responses and downloads).
2. Details:
   - Verify `params` and `exclusions` in the statement against the top-level `params` and `excluded_routes`.
   - Parse failures are `UNAVAILABLE`; mismatches are `details_signature`.
3. **Plain sending (8.5):** send a route in plain only if it matches both the local `excludedRoutes` and the verified `excluded_routes`. Otherwise refuse locally.
4. **Drop `allowNestedSealed` (M3):**
   - Accept only a top-level `{"response": R}` with no other key.
   - Wrapped or nested sealed bodies are `response_invalid`.
5. Response headers: expose only the envelope `headers` to the application, never wire headers. Validate `headers` (an object, lowercase token names, string values).
6. Strict JSON on receive:
   - Duplicate keys, lone surrogates and trailing data are invalid.
   - Integer transport fields are checked on the raw text (`200.0` and `2e2` are invalid).
   - When sealing, refuse strings that are not well-formed (`isWellFormed`).
7. Query normalization: stable sort by name only.
8. Raw sealed body: send `body.type` with the original media type.
9. Route patterns (4.6) for `excludedRoutes`, `handshakeRoutes` and `loginRoutes`: path patterns only on the client.
10. **Prototype pollution (`body.ts` `setBracketField`):**
    - Build nested objects with `Object.create(null)`.
    - Reject the segments `__proto__`, `constructor` and `prototype`.
    - Convert to plain objects only when serializing.
11. **BFF helpers:**
    - `forwardedFrom` must default to *not trusting* incoming `x-forwarded-*`; trust requires `trustForwardedHeaders` plus a proxy list matched against the socket peer.
    - Append the peer to `x-forwarded-for`; never forward an untrusted chain verbatim.
    - Use the first entry of host/proto lists.
12. **IndexedDB wrapping key (L8):**
    - Create the wrapping key with a single atomic transaction ("get, else add" inside one `readwrite` transaction, retrying on `ConstraintError` by reading the winner's key).
    - Coordinate tabs with a `BroadcastChannel` or the Web Locks API, so two tabs never generate different keys or delete a key another tab still uses.
    - On session end, delete the key only under the same lock.
13. Pins: `pinnedSigningKeys` is a build-time constant. Run-time override only with `allowRuntimePins: true`, which logs a warning.
14. Vectors: run all new client-side kinds (`plain_allowed`, `json_*` response cases, details with `params`/`exclusions`, direction cases, `route-patterns.json` path cases, query changes).

## `sealcomms-nuxt` (module)

1. **Build-time pins only:**
   - Inline `pinnedSigningKeys` into the client bundle at build time.
   - Do not expose it as `runtimeConfig.public`, which `NUXT_PUBLIC_*` environment variables can override at start.
   - Provide `allowRuntimePins: true` as an explicit, documented opt-in.
2. **Forwarded headers:**
   - Add the options `trustForwardedHeaders` (default `false`) and `trustedProxies`.
   - The server middleware reads `x-forwarded-*` only from trusted peers and appends the socket peer to `x-forwarded-for` when calling the API.
   - Proxy the details and handshake endpoints with the forwarded host decided by the same rule.
3. Document in the module README that the BFF serving the page is part of the trusted base unless the 2.4 measures are applied (immutable build, CSP with hashes/nonces, SRI where scripts come from another origin).
4. Forward the envelope-only response headers unchanged. Stop copying wire headers into the application response, apart from browser-handled ones such as `set-cookie`.
5. Expose `bff_routes` guidance: document that each browser route the BFF signs must have a matching API mapping on the server, and give an example.
6. Pick up the `sealcomms-js` changes listed above (the module re-exports the client and BFF helpers).
