# Changes in SPEC draft 1.4.0

Draft 1.4.0 closes the spec-level findings of the second security review: N1, N2, N6, N7, N10, the residues of L1, L9 and M4, and the INFO notes. See SPEC.md §15, design decisions 58–67.

The tag stays `sealcomms-v1`. The suite now has 14 vector files and 309 vectors:
- `route-patterns.json` gains `limits`, `pathological` and `captures`.
- `query.json` gains `names`.
- There is a new file, `handshake-buckets.json`.
- `negative.json` gains the kind `exclusions_cover` and the cases `bff_allowlist_capture_*`, `request_query_name_with_dot`, `request_path_too_long` and `json_depth_*`.

## Changes for every package

1. **Route patterns (4.6).**
   - At most one `**` per pattern.
   - Control characters are invalid.
   - Limits: 2048 bytes and 64 segments for paths, 256 bytes and 64 segments for names, applied to patterns and subjects.
   - Matching is linear, by head and tail, with no backtracking.
   - A request over the limits is refused with `414 route_too_long` before any exclusion matching.
2. **Captures** never match `.` or `..`, segments containing `%2F`, `%5C` or `%2E` (case-insensitive), a backslash, or control characters.
3. **Query names** must follow the grammar of 7.3. The server answers `400 invalid_query`, and clients refuse to seal such a query.
4. **Strict JSON:** at most 500 levels of nesting, with the top-level envelope counting as 1.
5. **New codes:** `route_too_long` (414) and `invalid_query` (400). Both map to the `route_mismatch` incident.

## `sealcomms-php`

1. **N1 matcher.** Rewrite the matcher:
   - Validate one `**`, control characters and limits when patterns load (`misconfigured` otherwise).
   - Check the request path and the `x-sealcomms-route` path against the limits first; answer `414 route_too_long`.
   - Match by head and tail with no recursion.
   - Pass the `route-patterns.json` `limits` and `pathological` cases with a time bound.
2. **Captures and query names.** Apply the capture validity rule in the allowlist, and add the query-name check (`invalid_query`) after opening and before the route comparison.
3. **Handshake buckets (N2).**
   - Count outstanding handshakes per bucket (`v4/32`, `v4/24`, `v6/64`, `v6/56`, `v6/48`) next to the global count.
   - Shares come from `SEALCOMMS_HANDSHAKE_PREFIX_SHARES`; limit = `max(1, floor(cap × share / 100))`.
   - Decrement a count when its handshake is consumed or expires; use per-bucket TTL keys or sorted sets.
4. **Published exclusions.** At start, check that `published_exclusions` is covered by `excluded_routes` when no BFF client is configured (`misconfigured` otherwise). With BFF clients, warn instead.
5. **N3 phpredis prefix.**
   - Scripts run with `EVAL`/`EVALSHA` do not get `OPT_PREFIX` applied to their keys.
   - Either apply the client prefix to every key passed to `EVAL`, or disable `OPT_PREFIX` on the dedicated `sealcomms` connection and prefix keys in code. Choose one and document it.
   - Add an integration test with phpredis when the extension is available, otherwise a predis test with a prefix configured. The test must show that `add`, `take` and the bucket counters operate on the same keys.
6. **N8 `FileIncidentStateStore`.**
   - The default directory must be owned by the process user with mode `0700`; otherwise refuse to start, and never fall back to a shared temp directory.
   - Claim state atomically: write a temp file, then `rename()`. The claim is held by whoever renamed first, with no read-modify-write races.
7. **N10 etag.**
   - File-backed sources: build the etag from a version id, a cached digest, or `device + inode + size + ctime` with nanoseconds. Not from mtime alone or path + mtime + size.
   - `StreamDownloadSource`: use a host-provided stable etag. Hash the content only once, then cache it.
8. **M7 residue.**
   - Avoid spooling a `StreamedResponse` again for every segment where possible, e.g. by reusing a spooled temporary file keyed by etag within the request lifecycle.
   - Document that hosts should return file responses with an ETag and a Range-capable source.
9. **BFF signer.** If the peer is not trusted, send `x-forwarded-for` as the peer address alone. Never drop the header.
10. **JSON depth limit 500** in the strict parser.

## `sealcomms-laravel`

1. **N4 fail closed.**
   - Session requests need a positive confirmation that the host's authenticated session equals the resolved one: a request attribute set by the confirm step. The absence of that attribute refuses the request (`401 missing_key`).
   - `confirm()` returns false whenever the user is resolvable through a stateful session or a `TransientToken` (cookie authentication), even when a bearer token is also present.
   - `sealcomms:check` lists every sealed (protected) route whose middleware stack does not include the confirm step.
2. **N9 TrustProxies.**
   - Off by default.
   - When it is on, trust only the IP and scheme headers (`X-Forwarded-For`, `X-Forwarded-Proto`), never `X-Forwarded-Host`, unless the host is also restricted with `TrustHosts`.
   - Document configuring `TrustHosts` together with the audience rule (13.3).
3. **N3** on the dedicated `sealcomms` connection: the same prefix decision as `sealcomms-php` item 5, enforced in the connection config the adapter publishes.
4. **Config.**
   - Add `SEALCOMMS_HANDSHAKE_PREFIX_SHARES`.
   - Validate patterns at boot (`misconfigured` on an invalid one).
   - Run the published-exclusions coverage check.
5. Map `route_too_long` and `invalid_query` before routing where Laravel would otherwise answer 404 for the over-long path.

## `sealcomms-js`

1. **N1 matcher.** Same rules as php item 1 for `excludedRoutes`, `handshakeRoutes` and `loginRoutes`:
   - limits checked first;
   - one `**`;
   - linear matching.

   Paths over the limits are never sent in plain.
2. **Query names.** Refuse to seal a query whose names break the grammar of 7.3; this is a local error.
3. **L8 wrapping key per tab and session.**
   - Keep the wrapping key under a key id generated per login and stored in `sessionStorage`, together with the record that the binding belongs to.
   - IndexedDB records are keyed by that id.
   - A logout in one tab deletes only its own key id.
   - Clean up orphaned ids older than the session lifetime under the Web Lock.
4. **L9.** A body with a non-JSON content type (`text/plain` string, `Blob`, `ArrayBuffer`; `FormData` stays multipart) is always sent as a raw sealed body with `body.type`, never as JSON `data`.
5. **M4 helpers.**
   - When the peer is untrusted, the BFF helpers set `x-forwarded-for` to the socket peer instead of deleting it.
   - When the peer is trusted, they append the peer.
6. **JSON depth limit 500** in the strict receive parser.
7. **N7.** In Node and SSR, plain sending requires a route in the build-time copy of the published exclusions (exported option `publishedExclusions`); otherwise refuse.

## `sealcomms-nuxt`

1. **N5 dependency pinning.**
   - Depend on `github:Sealcomms/sealcomms-js#v1.0.0-beta.1`, or a commit SHA, never a branch.
   - Keep the `prepare` build step, which builds sealcomms-js when it is installed from git, but pin it as above. Document that the reference must be immutable.
   - Switch to the npm version once it is published.
2. **N7 SSR rule.**
   - Embed `published_exclusions` at build time (module option `publishedExclusions`).
   - Server-side requests are sent in plain only when the route matches both that list and `excludedRoutes`; otherwise they are refused.
   - In the browser the run-time verified list also applies (8.5).
3. **M4.** The server middleware sends the socket peer as `x-forwarded-for` when the peer is not trusted.
   - Document `trustForwardedHeaders: true` plus `trustedProxies` for a Nuxt server behind a reverse proxy.
   - Without that setting, all users share one rate key.
4. Pick up the `sealcomms-js` changes above.
