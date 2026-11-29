# Changes in SPEC draft 1.4.1

A small patch after the third review, which found no high or medium security issue. See SPEC.md §15, design decisions 68–72.

The suite now has 325 vectors in 14 files:
- `query.json` gains base-name ordering cases.
- `negative.json` gains the kind `body_carrier` (11 cases).
- `handshake-buckets.json` now uses 10 % for IPv6 /48, which gives a limit of 1000 at the default cap.

## Changes for every package

1. **Query order (7.3, R2).** Sort pairs stably by base name only, i.e. the decoded name before the first `[`. All pairs that share a base keep their original order. As a result, `a=1&a[]=2` and its reverse differ, `r[0]=admin&r[]=user` and its reverse differ, and `a[x]=1&a=2` and its reverse differ.
2. **Handshake bucket share (5.2, N2).** The default share for IPv6 /48 is now 10 % instead of 25 %.

## `sealcomms-php`

1. Query normalization: stable sort by base name.
2. Default `SEALCOMMS_HANDSHAKE_PREFIX_SHARES`: `v6/48=10`.
3. **R3.** Document that the path limits and the `414 route_too_long` guard apply to every request reaching the PSR-15 middleware. Mount the middleware on the API prefix (recommended), never only on the protected routes.

## `sealcomms-laravel`

1. Pick up php items 1–2; the adapter config default changes to `v6/48=10`.
2. **R3.** Register the 414 guard on the API route group or prefix (recommended scope), before routing reaches exclusions. Document this in the README.
3. **N5.** Pin `santosalan/sealcomms-php` by commit SHA (a VCS repository plus `dev-main#<sha>`, or a commit reference) until it is published with signed releases. Do not pin by tag.

## `sealcomms-js`

1. **R1 body carrier (8.5).**
   - `application/x-www-form-urlencoded` strings and `URLSearchParams` are parsed with the bracket grammar (names outside the grammar are refused) and sent as `data`, never as a raw body.
   - A string with no content type is sent as `data` only if it parses as strict JSON; otherwise the request is refused locally.
   - A declared JSON string that fails strict parsing is refused.
   - Only explicit non-JSON, non-form types (`text/plain`, `text/csv`, `application/octet-stream`, …) and `Blob`/`ArrayBuffer` values go as raw sealed bodies.
   - Pass the `body_carrier` vectors.
2. Query normalization: stable sort by base name.
3. **N5.** Pin `@santosalan/sealcomms-spec` (test vectors) by commit SHA in `devDependencies` until it is published with provenance.

## `sealcomms-nuxt`

1. **N5.** Change the dependency to `github:Sealcomms/sealcomms-js#<40-hex commit sha>`, the commit tagged `v1.0.0-beta.1`. Do not pin by tag, since tags can be moved. Switch to the registry version once it is published with npm provenance, and document the update procedure.
2. **R3.** If the module installs a server-side 414 guard, scope it to the API/BFF prefix (recommended) and document this.
3. Pick up the `sealcomms-js` changes above.
