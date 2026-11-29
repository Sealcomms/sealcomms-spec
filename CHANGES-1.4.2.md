# Changes in SPEC draft 1.4.2

This draft resolves the E2E findings F1 and F4. See SPEC.md §4.7, §8.10 and design decisions 73–74. The suite now has 332 vectors; `negative.json` `plain_allowed` gains an `api_base` field and 7 cases with an apiBase prefix.

## The rule (§4.7)

- **Server lists are relative to the API mount path.** This covers `published_exclusions`, `excluded_routes` and `handshake_routes`. The new config key `api_mount` holds the mount path (e.g. `/api`). The API cannot know BFF prefixes. `bff_routes` is unchanged: its browser side matches the browser route, and its API side matches the full API path that was signed.
- **Client lists are relative to the URL path of `apiBase`.** This covers `excludedRoutes`, `handshakeRoutes`, `loginRoutes` and the verified published exclusions.
  - The client strips the base when the path equals it (giving `/`) or starts with it followed by `/`.
  - A path outside `apiBase` never matches, so it is never sent in plain.
  - Browser-absolute patterns are no longer matched.
- **The coverage check of published exclusions against server exclusions (§7.8) now always runs.** Both lists are in the same space, so the BFF exception that used to downgrade it to a warning is removed.
- **F4:** SSR and other server-side clients acting for a user MUST forward a peer address (§8.10 and the rules of §10), and MUST be listed in the API's trusted proxies.

## `sealcomms-php`

1. Match server path patterns against the path relative to `api_mount`. A path outside the mount matches nothing.
2. Run the published-exclusions coverage check in every configuration, including when BFF clients exist.

## `sealcomms-laravel` (docs and config)

1. Set `api_mount` from the API route prefix (e.g. `/api`).
2. Document that `published_exclusions`, `excluded_routes` and `handshake_routes` are written relative to that mount, e.g. `/public/hook` for `/api/public/hook`. This is what the README already shows; state the rule explicitly and point to SPEC §4.7.
3. Document that SSR servers and BFFs must be in `SEALCOMMS_TRUSTED_PROXIES`.

## `sealcomms-js`

1. Make paths relative to the `apiBase` path before matching `excludedRoutes`, `handshakeRoutes`, `loginRoutes` and the published `excluded_routes`.
   - The base must match on a segment boundary.
   - A path outside the base never matches; for exclusions, the request is refused, never sent in plain.
   - Remove matching against the full browser path.
2. Pass the new `plain_allowed` vectors, which carry `api_base`.
3. Node/SSR helpers forward the user's address in `x-forwarded-for` per §10 (append to a trusted chain, otherwise send the peer alone).

## `sealcomms-nuxt` (docs and behaviour)

1. Document `excludedRoutes`, `handshakeRoutes`, `loginRoutes` and the build-time `publishedExclusions` as **relative to `apiBase`**. For example, with `apiBase: '/api'`, write `/public/*`, not `/api/public/*`. Fix the README example accordingly.
2. Browser and SSR use the same matching through `sealcomms-js`, so the two decisions can no longer differ.
3. SSR requests forward the browser user's address, the socket peer of the Nuxt server, in `x-forwarded-for` per §10. Document that the Nuxt server must be in the API's trusted proxies.
