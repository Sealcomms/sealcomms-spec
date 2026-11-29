# Changes in SPEC draft 1.2.0

Draft 1.2.0 resolves the 35 feedback items from the two reference implementations (`sealcomms-php`, 20 items; `sealcomms-js`, 15 items). Where both implementations already agreed, or only one had to choose, the implemented reading was ratified unless a safer rule was needed. New design decisions: SPEC.md §15, items 29–41.

## Wire-visible change

**Sealed JSON responses always use HTTP 200** (5.5, 6.9, 7.5). The host status, including 204, 205, 304, 4xx and 5xx, travels only inside the envelope, and that inner status is authoritative. Clear mechanism errors (5.6) are now the only non-200 responses on a protected route.

Vectors changed to match:
- All `open_response` cases use `http_status: 200`.
- `response_status_mismatch` was replaced by `response_http_status_not_200`.
- Two cases were added: an envelope status of 204 under HTTP 200, and 422 under HTTP 200.

## New and changed vectors

- `query.json` gains `paths`: path normalization, which strips every trailing slash.
- `negative.json`:
  - New kinds `segment_bounds` and `manifest_check`.
  - A `dev` field on `details_decision` and `verify_handshake` cases.
  - Cases for an unsigned `secure` server, an unpinned client without `dev`, and a null `signing_key_id`.

The vector count rises from 134 to 173.

## `sealcomms-php` — required changes

1. **HTTP 200 for sealed JSON.** Send HTTP 200 and put the host status in the envelope `status`.
2. **JSON-typed responses are never downloads.** A 2xx response with a JSON content type (`application/json` or `*/*+json`) whose body is not valid JSON must be sealed as JSON, with `data` set to the body as a JSON string. Until now it was treated as a download.
3. **Name the login `server_time` option `handshake_server_time`** (default `true`, 4.1, 7.7). The behaviour is unchanged.
4. **BFF signer.** If a sealed carrier is present but cannot be decoded, answer a clear `400 invalid_payload` yourself instead of forwarding. This covers:
   - bad base64;
   - fewer than 40 bytes;
   - a nonce header that is not 24 bytes;
   - a multipart request without `x-sealcomms-nonce`.

   No change is needed if the signer already does this.
5. **Vectors.** Run the new `segment_bounds`, `manifest_check` and `paths` cases. If the package runs client-side kinds, pass the new `dev` field and expect HTTP 200 in `open_response`.

The other PHP readings are ratified as implemented, so they need no change: items 1, 3–16 and 18–20 of its feedback.
- `secure` without a signing key publishes `signing_key_id: ""` and `signing_keys: []`.
- There is no library-emitted `misconfigured` clear.
- Ranges and parsing of the new keys are as the package already implements them.
- Ignoring invalid trusted-proxy entries and validating endpoint paths are kept.
- Carrier and envelope mismatch codes are kept.
- A missing `segment` means 0.
- Extra multipart fields are dropped.
- The `422`/`429` report bodies are kept, and every attempt counts against the limit.
- `context.reported_code` is kept.
- The `public_key` type rules are kept.
- `password_fields` apply at any depth.
- The list of download headers that are stripped is kept.
- Forwarded host/proto use their first entry, and the client IP is found by walking `x-forwarded-for` from the right.

## `sealcomms-js` — required changes

1. **HTTP 200 for sealed JSON.**
   - Require HTTP 200 for a `{"response": R}` body; any other HTTP status with a sealed body is `response_invalid`.
   - Stop comparing the envelope status with the HTTP status.
   - Expose the envelope status to the application. For 204, 205 and 304, give it a response with that status and an empty body.
   - HTTP 204/205/304 on the wire is no longer expected from a conforming server and stays `response_invalid`.
2. **Clock correction from `signed_at` (8.3).** Move the clock from a verified `secure` statement only when `|local_now - signed_at| ≤ 300 s`, and keep the existing monotonic rule. Older statements still verify within the 24 h window but do not move the clock.
3. **Path normalization (6.8).** Strip every trailing slash, and turn a path made only of slashes into `/`. Check this against `query.json` `paths`: `//` must become `/`. No change is needed if it already matches.
4. **BFF forwarded headers (10.5, 13.3).** When `x-forwarded-host` or `x-forwarded-proto` holds a list, use the first entry. No change is needed if it already does this.
5. **Vectors.** Run the new `dev`, unsigned-`secure`, `open_response` (HTTP 200) and `paths` cases.

The other JS readings are ratified as implemented, so they need no change: items 2–12, 14 and 15 of its feedback.
- Unsigned answers need no pins and `dev: true`.
- Previous answers are kept per state.
- The wrapping key is deleted on every session end.
- `segment` handling is kept.
- `loginRoutes` is kept, defaulting to `handshakeRoutes`.
- Client route lists use browser-facing paths.
- `sessionHeaders()` is kept.
- The BFF answers `400 invalid_payload` for undecodable carriers.
- Mechanism errors have a closed shape.
- Missing or invalid `params` fall back to the v1 defaults.
- Service-worker `q` correlation, the page-side `abort` without `q`, and serving the download as `octet-stream` are kept.
- The export names `/service-worker` and `/sw` and slice-based uploads are now reflected in NOTES.
