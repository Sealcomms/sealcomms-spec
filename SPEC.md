# Sealcomms protocol specification — `sealcomms-v1`

Status: draft 1.4.3 (2026-11-29, §12.3 aligned with the reference core)

Sealcomms is an application-layer, end-to-end encrypted transport between a **browser client**, an optional **BFF** (backend-for-frontend) and an **API server**. Request and response contents are sealed in the browser and opened only by the API (and vice versa); proxies, the BFF, logs and browser developer tools see ciphertext.

The key words MUST, MUST NOT, SHOULD, SHOULD NOT and MAY are to be read as described in RFC 2119.

---

## Contents

1. [Conventions and versioning](#1-conventions-and-versioning)
2. [Goals and threat model](#2-goals-and-threat-model)
3. [Actors](#3-actors)
4. [Key material and configuration](#4-key-material-and-configuration)
5. [Endpoints and wire carriers](#5-endpoints-and-wire-carriers)
6. [Cryptographic constructions](#6-cryptographic-constructions)
7. [Server processing](#7-server-processing)
8. [Client behaviour](#8-client-behaviour)
9. [Files](#9-files)
10. [BFF behaviour](#10-bff-behaviour)
11. [Error codes](#11-error-codes)
12. [Incidents](#12-incidents)
13. [Deployment requirements](#13-deployment-requirements)
14. [Security considerations](#14-security-considerations)
15. [Design decisions](#15-design-decisions)
16. [Open questions](#16-open-questions)
17. [Test vectors](#17-test-vectors)

---

## 1. Conventions and versioning

- The protocol version tag is the ASCII string `sealcomms-v1`. It appears in every signed message, every key-derivation label and every envelope (`"v"`). A receiver MUST reject anything that carries another tag.
- Byte strings are written `a || b` for concatenation. `u64be(i)` is the 8-byte big-endian encoding of an unsigned integer.
- `ASCII(x)` / `UTF8(x)` are the byte encodings of a string. All strings in signed or MAC'd messages are UTF-8; in practice they are ASCII.
- `\n` is the single byte `0x0A`. No signed string has a trailing newline.
- Times are UTC. `TIME(t)` is `YYYY-MM-DDTHH:MM:SSZ` (exactly 20 characters, seconds precision, no fraction, literal `Z`). Parsers MUST reject any other form.
- `now` means the current Unix time in seconds of the party performing the check, as defined per check.
- HTTP header names are case-insensitive; this document writes them in lowercase.
- Paths given for endpoints are defaults; every endpoint path is configurable (section 4.1).

Reserved: the extension name `media-url` (signed single-use media URLs, planned for v1.1, section 15), the path prefix `/sealcomms/media/`, the header prefix `x-sealcomms-media-` and the error codes `signed_url_*`. v1 implementations MUST NOT use these names for anything else.

While the specification is a draft, incompatible changes keep the tag `sealcomms-v1` (drafts 1.3.0 and 1.4.0 changed constructions and checks; vectors are regenerated each time). Once a release is final, an incompatible revision will use a new tag (`sealcomms-v2`). Additive, backward-compatible fields MAY be introduced within v1; receivers MUST ignore unknown JSON fields except where this document says otherwise. The clear mechanism error body (5.6) is closed: it never gains fields within v1.

---

## 2. Goals and threat model

### 2.1 Goals

1. **Confidentiality and integrity of contents** (request bodies, query-bound parameters' integrity, response bodies, uploaded and downloaded files) between the browser and the API, independent of TLS termination points.
2. **Binding**: a request is valid only for the route (method, path, query) it was sealed for; a response is valid only for the request it answers.
3. **Replay protection**: a sealed request is accepted at most once, and only within a short time window.
4. **Per-login keys with forward secrecy**: every login derives a fresh binding key from ephemeral X25519 keys; the server's ephemeral secret is single-use and destroyed after the login.
5. **Server authenticity of the mechanism**: the handshake and the published transport state are signed with a long-term Ed25519 key that clients pin, so a client can detect a forged handshake and a forced downgrade to plain transport.
6. **Fail closed**: missing configuration, an unavailable nonce store or an unverifiable answer never results in silently accepting or sending plaintext.

### 2.2 Protected against

| Threat | Mechanism |
| --- | --- |
| Reading contents in browser developer tools, traffic-observing extensions, screenshots of network panels | Contents sealed before leaving page code |
| Reading or logging contents at a BFF **that does not serve the client code**, reverse proxies, internal networks, access logs | BFF forwards ciphertext; it never holds the binding key. See 2.4 when the BFF also serves the page |
| Replay of a captured request, even within the time window | Single-use nonce per session scope (section 7.4) |
| Re-routing a captured request to another endpoint, method or query | Route binding inside the envelope and BFF route signature (7.3) |
| Swapping one response for another, or altering its status | `rid`, method, path and status inside the response envelope (6.9) |
| Executing an action from a tampered request | The server opens and checks the request before the action runs |
| Block reordering, truncation, extension or substitution in files | Per-block nonces bound to absolute index, last-block flag, size checks (9) |
| A forged handshake key from a man-in-the-middle at the BFF or a proxy | Handshake signature verified against pinned keys (8.4) |
| A forced downgrade to plain transport | Signed details statement required in every state when keys are pinned (8.2) |
| A leaked BFF secret being used to impersonate another BFF, or to send a captured request to an API route its BFF never calls | One secret per BFF client (4.2); per-client route allowlist on the API (7.3.1); each session bound to the BFF client it logged in through (7.7) |

### 2.3 Not protected against

| Not covered | Notes |
| --- | --- |
| Code running in the page (XSS, malicious extensions with page access, a compromised browser) | It can read the binding key exactly as it can read the session token |
| An active network attacker without TLS | It can replace the JavaScript, including pinned keys. TLS remains mandatory (13.1) |
| Metadata | URL path and query, headers (including the bearer token), status codes, approximate sizes, timing |
| Denial of service | The BFF or a proxy can drop, delay or answer with forged clear error bodies |
| Files after they are written to the user's disk | — |
| Clients that do not pin signing keys | They get confidentiality against passive observers only; see dev mode (8.2) |
| Authentication of the user | Done by the host application (credentials inside the sealed login); Sealcomms only binds the session to a key |
| A compromised BFF that also serves the page | It can serve modified JavaScript that reads keys and plaintext (2.4) |
| Observability inside the API process | APM agents, error trackers, debug toolbars and application logs in the host see decrypted input and output |
| A leaked BFF secret within its own allowlist | It can re-route a captured request of a session bound to that client to another allowed route mapping of that client, within one minute and once (nonce) |

### 2.4 When the BFF serves the client code

If the same server (or the same deployment) that acts as BFF also serves the HTML and JavaScript of the client (typical for server-rendered frontends), a compromise of that server is a compromise of the client: it can serve code with other pinned keys, or code that exfiltrates the binding key and plaintext. Sealcomms then protects against everything in 2.2 **except** an attacker in control of that BFF. To keep a BFF compromise in scope:

- Pinned keys MUST be fixed at build time, in the shipped bundle; they MUST NOT be read from run-time configuration that the serving process can change (environment variables injected at start, run-time config endpoints). Implementations MAY offer a run-time override only as an explicit opt-in that documents the loss of this property.
- The client code SHOULD be served from a separate origin or artifact store whose integrity is protected independently of the BFF (immutable builds, Subresource Integrity on scripts, a strict Content Security Policy with hashes or nonces, a CSP that forbids inline scripts and foreign script sources).
- Without these measures, deployments MUST treat the BFF as part of the trusted computing base.

---

## 3. Actors

| Actor | Role |
| --- | --- |
| **Browser client** | Page code. Fetches and verifies the details statement, performs the handshake at login, seals requests, opens responses, encrypts uploads, decrypts downloads. Holds the binding key for the session. |
| **Service worker** | Optional helper of the browser client for streaming downloads to disk (9.6). Never holds the binding key or a minute key; receives only per-segment file keys. |
| **BFF** | Optional server between browser and API. Forwards sealed payloads untouched, may call the API with a different method/path than the browser used, and signs the mapping with its own HMAC secret (10). Never opens payloads. |
| **Reverse proxy** | TLS termination and routing in front of the BFF and/or API. Sets forwarding headers and strips Sealcomms route headers sent by browsers (13.2). |
| **API server** | Holds the long-term keys, issues handshakes, opens requests, enforces replay and route rules, seals responses, emits incidents. |
| **Host application** | The framework application around the API server library. Provides authentication/session storage, input normalization, incident storage/notification and message texts through extension points. |

---

## 4. Key material and configuration

### 4.1 API server

Environment variable names are the reference names for adapters; frameworks MAY map them into their own configuration system.

| Variable | Default | Format / validation |
| --- | --- | --- |
| `SEALCOMMS_ENABLED` | absent (= ON) | See 4.4. |
| `SEALCOMMS_TRANSPORT_KEY` | — (required) | Standard base64 of a 32-byte X25519 secret key. Its public key and key id are published in the `secure` state. |
| `SEALCOMMS_SIGNING_KEY` | — (required in production) | Standard base64 of a 64-byte Ed25519 secret key in libsodium layout `seed[32] || public[32]`. The last 32 bytes MUST equal the public key derived from the seed. |
| `SEALCOMMS_SIGNING_NEXT_KEY` | empty | Same format. Optional next key for rotation; its public key is published in `signing_keys` so clients can pin it before it becomes current. If set, it MUST be valid. Never used to sign. |
| `SEALCOMMS_SIGNING_PREVIOUS_PUBLIC_KEY` | empty | Standard base64 of the 32-byte Ed25519 **public** key that was current before the last promotion. Published in `signing_keys` during the rotation transition (13.6). Never used to sign. |
| `SEALCOMMS_BFF_CLIENTS` | empty | Comma-separated BFF client ids. Each id MUST match `^[a-z0-9][a-z0-9_-]{0,31}$`. Empty means no BFF is configured. |
| `SEALCOMMS_BFF_SECRET_<ID>` | — | One per client id; `<ID>` is the id upper-cased with `-` replaced by `_`. At least 32 bytes. All secrets MUST be pairwise different. |
| `SEALCOMMS_NONCE_STORE` | `sealcomms` | Name of a **dedicated** store implementing the nonce-store interface (13.4): its own Redis connection (instance or database index) that the application cache, sessions and queues do not use. |
| `SEALCOMMS_REQUIRE_SHARED_STORE` | `true` | When true, the nonce store MUST be shared by all API instances (reference: Redis). Parsed like `SEALCOMMS_ENABLED` (4.4): only an explicit false turns it off, and only outside production. |
| `SEALCOMMS_HANDSHAKE_TTL` | `120` | Seconds, integer 30..300. |
| `SEALCOMMS_HANDSHAKE_PER_MINUTE` | `5` | Handshakes per client rate key (13.3) per minute, integer ≥ 1. |
| `SEALCOMMS_HANDSHAKE_MAX_OUTSTANDING` | `10000` | Global cap on handshakes issued and not yet consumed or expired, integer ≥ 100. Beyond it `429 rate_limited` (5.2). |
| `SEALCOMMS_HANDSHAKE_PREFIX_SHARES` | `v4/32=2,v4/24=10,v6/64=2,v6/56=10,v6/48=10` | Percent of the global cap one address prefix may hold (5.2). Each share is an integer 1..100; the five prefixes are fixed. |
| `SEALCOMMS_REPLAY_TTL` | `240` | Seconds a nonce is remembered, integer ≥ 240 (the 3-minute acceptance window plus a margin for clock steps). |
| `SEALCOMMS_SEGMENT_MIB` | `4` | Download segment size in MiB, integer 1..16. |
| `SEALCOMMS_PARALLEL_SEGMENTS` | `2` | Advisory parallel segment fetches for clients, integer 1..8. |
| `SEALCOMMS_PRELOGIN_REPORTS_PER_MINUTE` | `5` | Pre-login client incident reports per IP per minute, integer ≥ 1. |
| `SEALCOMMS_SESSION_REPORTS_PER_MINUTE` | `6` | Session incident reports per session per minute, integer ≥ 1. |
| `SEALCOMMS_TRUSTED_PROXIES` | empty | Comma-separated IPs/CIDRs allowed to set `x-forwarded-*`. Empty trusts nobody. Entries that are not a valid IP or CIDR are ignored with a warning (trusting fewer peers is the safe side); they do not make the server `misconfigured`. |
| `SEALCOMMS_REQUIRE_ROUTE_SIGNATURE` | `false` | When true, every protected request MUST carry a valid BFF route signature; direct API access is refused with `403 route_signature_required` (7.3). Parsed like a boolean; absent, empty or unparseable = `false`. Requires at least one BFF client. |
| `SEALCOMMS_SKEW_PROBE_MINUTES` | `10` | Range of the clock-skew diagnostic probe (7.2.2), integer 0..60. Values 0 and 1 disable the probe. |

Non-environment configuration (arrays in the adapter's config file):

| Key | Default | Meaning |
| --- | --- | --- |
| `endpoints.details` | `/sealcomms/details` | Details endpoint path (relative to the API mount point). All defaults live under `/sealcomms/`; each path is configurable. |
| `endpoints.handshake` | `/sealcomms/handshake` | Handshake endpoint. |
| `endpoints.client_incidents` | `/sealcomms/client-incidents` | Pre-login incident reports. |
| `endpoints.incidents` | `/sealcomms/incidents` | Session incident reports. |
| `handshake_routes` | `[]` | Routes (path patterns or route names) that consume a handshake: login and any other unauthenticated action whose input must be sealed (e.g. password reset). |
| `excluded_routes` | `[]` | Route patterns (path globs or route names, `*` wildcard) that stay outside the mechanism. The details, handshake and client-incidents endpoints are always excluded. |
| `password_fields` | `["password", "password_confirmation", "current_password", "new_password"]` | Field names never altered by input normalization, at any nesting depth (7.6). |
| `handshake_server_time` | `true` | Add `server_time` to a 2xx JSON-object response of a handshake route that lacks it (7.7). |
| `bff_routes` | `{}` | Per BFF client id, a list of `{"browser": "<METHOD> <path pattern>", "api": "<METHOD> <path pattern>"}` mappings the client may use (7.3.1). Required for every configured client in production. |
| `published_exclusions` | `[]` | Path patterns, **relative to the API mount path** (4.7), that clients may send in plain while `secure`; published and signed in the details answer (5.1, 8.5). Path patterns only. |
| `api_mount` | `""` | Path prefix under which the API routes are mounted (e.g. `/api`), supplied by the adapter from the framework's route prefix. |
| `response_headers` | `["location", "content-disposition", "content-language", "retry-after", "x-total-count"]` | Host response headers sealed into the response envelope (7.5); lowercase names. `set-cookie` and hop-by-hop headers can never be listed. |
| `environment` | — | The deployment environment name used by 4.4 (adapters map the framework's environment name). |

Endpoint paths MUST be absolute, MUST NOT contain `?` or `*`, and MUST be pairwise different; an invalid or unknown endpoint key makes the server `misconfigured`. Route patterns in `handshake_routes`, `excluded_routes`, `bff_routes` and `published_exclusions` follow 4.6; an invalid pattern makes the server `misconfigured`.

Key generation (adapters SHOULD provide commands that print, never store, values):

- Transport key: `base64(crypto_box_keypair secret)` — 32 bytes.
- Signing key: `base64(crypto_sign_keypair secret)` — 64 bytes. Print the public key too (it is what clients pin).
- BFF secrets: at least 32 random bytes, encoded as text (e.g. base64url of 32 bytes).

### 4.2 BFF

| Variable | Validation |
| --- | --- |
| `SEALCOMMS_BFF_CLIENT_ID` | Same id rule as on the server; MUST be listed in the server's `SEALCOMMS_BFF_CLIENTS`. |
| `SEALCOMMS_BFF_SECRET` | ≥ 32 bytes; equal to the server's `SEALCOMMS_BFF_SECRET_<ID>` for that id. |

A BFF without a valid secret MUST NOT forward sealed requests (it answers `503` with `misconfigured`), because the API would refuse them anyway and a silent fallback hides the fault.

### 4.3 Browser client

| Option | Meaning |
| --- | --- |
| `apiBase` | Base URL the browser calls (API or BFF). |
| `pinnedSigningKeys` | Comma-separated standard-base64 Ed25519 public keys (32 bytes each). Entries that do not decode to 32 bytes are ignored. Every pinned key is equally trusted; normally current and next (and, during a rotation, previous) key. **Fixed at build time** (2.4): not overridable by run-time configuration unless `allowRuntimePins` is set. |
| `allowRuntimePins` | Boolean, default `false`. Explicit opt-in to read pinned keys from run-time configuration; voids the BFF-compromise guarantee of 2.4. |
| `bindingStorage` | `auto` (default), `wrapped` or `plain`; see 8.6.1. |
| `dev` | Boolean, default `false`. Unsigned details answers and handshakes are accepted only when there are **no** valid pinned keys **and** `dev` is true (8.2, 8.4). With pinned keys `dev` changes nothing. |
| endpoint paths | Same defaults as 4.1, relative to `apiBase`. |
| `handshakeRoutes`, `loginRoutes`, `excludedRoutes` | Path patterns (4.6) **relative to the path of `apiBase`** (4.7), the same base as the published exclusions. A request path outside `apiBase` never matches. A route is sent in plain only if it also matches the server's published exclusions (8.5). |
| `loginRoutes` | Subset of `handshakeRoutes` whose successful answer creates a session; default = `handshakeRoutes`. Only these store the binding (8.4 step 7); other handshake routes discard it after the exchange. |
| `sessionHeaders()` | Hook returning the headers that authenticate the mechanism's own session requests (e.g. the bearer token for 5.4). Cookie sessions only need credentials. |

### 4.4 Effective enabled flag (server)

The server computes one boolean `enabled` and nothing else reads the raw flag:

```
explicitly_false(v) := v is boolean false
                    or (v is a string and lowercase(trim(v)) in {"false", "0", "off", "no"})
enabled := is_production() or not explicitly_false(SEALCOMMS_ENABLED)
```

- Absent, empty, or any other value (including unparseable text) keeps encryption **ON**.
- Explicit false is honoured only outside production.
- In production an explicit false keeps encryption ON and raises the incident `production_disable_attempt` at most once per process (in per-request runtimes such as PHP-FPM, at most once per request; the host aggregates, section 12).
- Only booleans and strings are interpreted. Other types (e.g. an integer `0`) are not an explicit false and keep encryption ON; adapters SHOULD pass the raw environment string.
- `is_production()` is true for **every** environment name except, after trimming and lower-casing, exactly `local`, `testing` and `development`. An absent or empty name is production. Adapters map the framework's environment name to `environment` and MUST NOT use the framework's own production test (names such as `staging`, `prod-eu` or `qa` are production here).

### 4.5 Configured check (server)

When `enabled`, the server is **configured** only if all of the following hold; otherwise the transport state is `misconfigured`:

1. `SEALCOMMS_TRANSPORT_KEY` decodes to exactly 32 bytes.
2. `SEALCOMMS_SIGNING_KEY` is valid (4.1), or is empty and the environment is not production.
3. `SEALCOMMS_SIGNING_NEXT_KEY` is empty or valid; `SEALCOMMS_SIGNING_PREVIOUS_PUBLIC_KEY` is empty or decodes to 32 bytes; current, next and previous are pairwise different.
4. Every listed BFF client id is valid and has a valid secret; secrets are pairwise distinct. If `SEALCOMMS_REQUIRE_ROUTE_SIGNATURE` is true, at least one BFF client is configured.
5. The nonce store is reachable by configuration and, when shared storage is required (always in production), is a shared store. In production it MUST also be dedicated (13.4): adapters compare its connection identity (driver, host, port, database index or path, credentials user) with the stores of the application cache, sessions and queues, and an equal identity is a failure. Where the server allows it, the eviction policy is read (`CONFIG GET maxmemory-policy`); any value other than `noeviction` is a failure; when the command is refused, a warning is emitted instead.
6. Every numeric parameter is within its range (no silent fallback).
7. Every endpoint path and route pattern is valid (4.1, 4.6).
8. In production, every configured BFF client has a `bff_routes` entry (an empty list is valid and allows nothing).

In the `misconfigured` state every protected route answers `503 misconfigured`, the handshake endpoint answers `503 misconfigured`, and the incident `misconfigured` is raised as a state incident (12.2). Adapters SHOULD provide a check command that evaluates these rules and exits non-zero on failure, and SHOULD warn when `SEALCOMMS_TRUSTED_PROXIES` is empty.

### 4.6 Route patterns

Every route list (`handshake_routes`, `excluded_routes`, `bff_routes`, `published_exclusions`, client lists) uses one pattern language:

- A pattern starting with `/` is a **path pattern** and matches only request paths (normalized as in 6.8). Any other pattern is a **name pattern** and matches only route names. A path never matches a name pattern and vice versa.
- Patterns and subjects are split into segments: paths on `/` (the leading `/` is dropped; `/` alone has no segments), names on `.`.
- Segment `*` matches exactly one non-empty segment. Segment `**` matches zero or more segments. Segment `{name}` (lowercase letters, digits, `_`; not starting with a digit) matches one non-empty segment and captures it; it is meaningful only in `bff_routes`. Every other segment matches itself byte for byte (case-sensitive).
- A segment that contains `*`, `{` or `}` without being exactly one of the forms above is invalid, as is the empty pattern, a placeholder name used twice in one pattern, **more than one `**` in a pattern**, any control character (U+0000–U+001F, U+007F) and a pattern over the limits below. An invalid pattern makes the server `misconfigured` (clients: a configuration error at start).

**Limits.** The limits apply to every request that reaches a server with protected routes, because they are checked before the route is known to be protected or excluded. Adapters MAY scope the `414` guard to the mount point of the protected API (recommended, so unrelated applications on the same host keep their own behaviour), but never to the protected routes only. A path subject is at most 2048 bytes and 64 segments; a route-name subject at most 256 bytes and 64 segments; patterns obey the same limits. Limits are checked **before** any matching. A request whose normalized path (or `x-sealcomms-route` path) exceeds them is refused with `414 route_too_long` before exclusion, handshake-route or allowlist matching — it is never treated as excluded.

**Matching is linear.** With at most one `**`, a pattern is a head (segments before `**`) and a tail (after it): the subject matches when it has at least `|head| + |tail|` segments (exactly `|head|` when there is no `**`), its first `|head|` segments match the head and its last `|tail|` segments match the tail, segment by segment. No backtracking is needed or allowed.

**Captures.** A `{name}` capture never matches a segment that is `.` or `..`, contains `%2F`, `%5C` or `%2E` (case-insensitive), a backslash, or a control character; such a segment makes the mapping not match (`route_not_allowed`).

Vectors: `vectors/route-patterns.json` (`cases`, `invalid`, `limits`, `pathological`, `captures`).

### 4.7 Path bases of route lists

- **Server.** Path patterns in `excluded_routes`, `handshake_routes` and `published_exclusions` match the request path **relative to `api_mount`**: strip `api_mount` (without trailing `/`) when the path equals it (result `/`) or starts with it followed by `/`; a path outside the mount matches no pattern. The API cannot know BFF prefixes, so published exclusions are always in this space. `bff_routes` is the exception: its browser side matches the browser route of `x-sealcomms-route`, its API side the full API path that was signed (6.10).
- **Client.** Every client list (`excludedRoutes`, `handshakeRoutes`, `loginRoutes`) and the verified published exclusions are matched against the request path made **relative to the path of `apiBase`**, by the same stripping rule (the base is the URL path of `apiBase` without trailing `/`; an empty base strips nothing). A path outside `apiBase` never matches, so it is never sent in plain and never treated as a handshake route.
- Consequently a deployment configures `apiBase` so that `apiBase path + relative path` reaches `api_mount + relative path` on the API (directly, or through a BFF that preserves the relative path).

Vectors: `negative.json` kind `plain_allowed` (field `api_base`).

---

## 5. Endpoints and wire carriers

### 5.1 `GET /sealcomms/details` (plain, excluded)

Always `200`, `content-type: application/json`, `cache-control: no-store`, in every state.

```json
{
  "sealcomms": {
    "version": "sealcomms-v1",
    "state": "secure",
    "server_time": "2026-11-29T12:34:56Z",
    "key_id": "<16 hex>",
    "public_key": "<base64 X25519 transport public key>",
    "signing_key_id": "<16 hex of the current signing key>",
    "signing_keys": ["<base64 current>", "<base64 next, if set>", "<base64 previous, if set>"],
    "params": {
      "block_size": 65536,
      "segment_size": 4194304,
      "parallel_segments": 2,
      "window_minutes": 1,
      "nonce_bytes": 24,
      "replay_ttl": 240
    },
    "excluded_routes": ["/api/v1/public/**"],
    "statement": { "...": "see 6.5" }
  }
}
```

- `state` is one of `secure` (enabled and configured), `plain` (disabled), `misconfigured` (enabled, not configured).
- `key_id`, `public_key`, `signing_key_id`, `signing_keys`, `params` and `excluded_routes` are present only in `secure`. `params` holds the six integers shown; `excluded_routes` is `published_exclusions`. Both are covered by the statement (6.5).
- `signing_keys` lists the current key first, then the next and the previous key when configured. It is informational: clients trust only their pinned keys, never this list.
- `statement` is present whenever a valid current signing key is configured, in all three states. Without a signing key (only possible outside production) it is absent, and in `secure` the top level carries `"signing_key_id": ""` and `"signing_keys": []`.
- `server_time` is informational and unsigned.

### 5.2 `POST /sealcomms/handshake` (plain, excluded)

No request body. `cache-control: no-store`.

Success `200`:

```json
{
  "handshake": {
    "id": "<base64url, no padding, of 32 random bytes: 43 chars>",
    "public_key": "<base64 X25519 ephemeral public key>",
    "expires_at": "2026-11-29T12:36:56Z",
    "signing_key_id": "<16 hex>",
    "signature": "<base64 Ed25519 signature, 6.4>"
  }
}
```

`signing_key_id` and `signature` are `null` when no signing key is configured.

Server steps:

1. If not `enabled`: `404 not_enabled`.
2. If not configured: `503 misconfigured` (state incident).
3. Rate limit per client rate key (13.3; `SEALCOMMS_HANDSHAKE_PER_MINUTE` per 60 s window), and the global cap `SEALCOMMS_HANDSHAKE_MAX_OUTSTANDING` on handshakes issued in the last `SEALCOMMS_HANDSHAKE_TTL` seconds and not consumed: `429 rate_limited`, incident `handshake_rate_limited`.
   - **Fair share of the cap.** Outstanding handshakes are also counted per prefix bucket of the client address (rate-key rules of 13.3): IPv4 `/32` and `/24`; IPv6 `/64`, `/56` and `/48`. Bucket key: `v4/<bits>:<masked address>` or `v6/<bits>:<masked address in RFC 5952 form>`. The limit of a bucket is `max(1, floor(cap × share / 100))` with the shares of `SEALCOMMS_HANDSHAKE_PREFIX_SHARES` (defaults 2 %, 10 %, 2 %, 10 %, 10 %: 200, 1000, 200, 1000, 1000 for the default cap). A handshake is issued only if the global count and every bucket of the client are below their limits; counts decrease when a handshake is consumed or expires. Vectors: `vectors/handshake-buckets.json`.
4. Generate an X25519 key pair and a 32-byte random id. Store the secret key in the nonce store under `sealcomms:handshake:{hex(SHA-256(UTF8(id)))}` for `SEALCOMMS_HANDSHAKE_TTL` seconds, encrypted at rest (7.7). Wipe local copies.
5. `expires_at = TIME(now + ttl)`. Sign (6.4) with the current signing key and the request audience (13.3).
6. Store failure: `503 replay_store_unavailable` (state incident).

### 5.3 `POST /sealcomms/client-incidents` (plain, excluded, pre-login)

Request `application/json`:

```json
{ "code": "handshake_signature", "path": "/login" }
```

- `code` MUST be one of `handshake_signature`, `details_signature`, `downgrade_attempt`; otherwise `422 {"error": "invalid_report"}`.
- `path` is optional, MUST match `^/?[A-Za-z0-9._/-]{1,255}$`; otherwise `422 {"error": "invalid_report"}`.
- Rate limit `SEALCOMMS_PRELOGIN_REPORTS_PER_MINUTE` per client rate key (13.3); every attempt counts, valid or not. Beyond it `429 {"error": "rate_limited"}` and nothing is recorded. A failure of the store behind the rate limiter is `503 replay_store_unavailable` (5.6).
- Success `202` with body `{}`. The server emits the incident of the same name with `verified: false` and the client IP truncated (IPv4: last octet set to `0`; IPv6: first three groups followed by `::`).

### 5.4 `POST /sealcomms/incidents` (sealed, authenticated)

A normal protected route (sealed JSON body, 5.5). Envelope `data`:

```json
{ "code": "rid_mismatch", "path": "/api/v1/notes" }
```

- This endpoint is never a handshake route.
- `code` MUST be one of `response_invalid`, `rid_mismatch`, `response_window`, `file_invalid`; otherwise sealed status `422` with `data: {"error": "invalid_report"}`.
- `path` optional, max 255 chars; the server keeps only the part before `?`.
- Rate limit `SEALCOMMS_SESSION_REPORTS_PER_MINUTE` keyed by the session id; every attempt counts. Beyond it sealed status `429` with `data: {"error": "rate_limited"}`. A rate-limiter store failure is `503 replay_store_unavailable`.
- Success: sealed status `200` with `data: null`. Incident `client_response_invalid`; the event's `code` is the reported code and `context.reported_code` repeats it; `context.path` is the reported path without query.

### 5.5 Carriers on protected routes

Every route that is not excluded is protected while `enabled`. A request carries exactly one sealed payload `P` (6.8) in one of these carriers:

| Carrier | When | Wire |
| --- | --- | --- |
| **JSON body** | Methods other than GET/DELETE (HEAD is refused), no files | `content-type: application/json`; body exactly `{"request": P}` |
| **JSON body with handshake** | Handshake routes (always POST) | `{"handshake": {"id": "<handshake id>", "public_key": "<base64 client X25519 public key>"}, "request": P}` |
| **Proof header** | GET, DELETE; also downloads | Header `x-sealcomms-proof: P`; no body |
| **Multipart** | Uploads with form fields and files | `multipart/form-data` with text field `request` = `P` and file parts `f0`, `f1`, … each holding the block stream of one file (9.3) |
| **Raw sealed body** | Upload of a single raw body | Header `x-sealcomms-proof: P`, `content-type: application/octet-stream`, body = block stream; the envelope carries `body` (9.3) |

HEAD is not supported on protected routes: a HEAD response cannot carry a sealed body, so the client could not verify it. The server answers a HEAD request on a protected route with `405 unsupported_method` (5.6) without running the host action; clients MUST NOT send HEAD there. Request headers other than those defined here are not sealed and are untrusted input for the host.

Additional request headers:

- `x-sealcomms-nonce: base64(nonce)` — multipart only, so a BFF can sign without buffering the body (10). The API ignores it (it uses the nonce from the opened payload).
- Route headers set by a BFF only (10): `x-sealcomms-client`, `x-sealcomms-route`, `x-sealcomms-route-signature`.

Response carriers:

| Response | Wire |
| --- | --- |
| Sealed JSON | **HTTP `200` always**, `content-type: application/json`, `cache-control: no-store`, body exactly `{"response": R}` (6.9). The host status (including 204, 205, 304, 4xx and 5xx) and the allowlisted host headers travel only inside the envelope and are authoritative. |
| Sealed download segment | `200`, `content-type: application/octet-stream`, `content-length` = wire length, `cache-control: no-store`, header `x-sealcomms-envelope: R` (descriptor, 9.5), body = block stream. Host headers are kept except `content-*`, `transfer-encoding`, `content-disposition`, `content-range`, `accept-ranges`, `etag` and `last-modified` (name, size and etag travel in the descriptor). |
| Mechanism error (clear) | See 5.6 |

### 5.6 Mechanism error body (clear)

Errors of the mechanism itself are sent in clear, because they can happen before any key is known:

```
HTTP/1.1 400 Bad Request
content-type: application/json
cache-control: no-store
x-sealcomms-error: window_expired

{"sealcomms_error": {"code": "window_expired", "server_time": "2026-11-29T12:34:56Z"}}
```

The status is given per code in section 11. The shape is closed: the top-level object has the single key `sealcomms_error`, whose object has exactly `code` (string) and `server_time` (a valid `TIME`). A client on a protected route MUST accept a clear body only if it has exactly this shape; any other clear body is `response_invalid` (8.5). Mechanism errors are the only responses of a protected route whose HTTP status is not `200`.

---

## 6. Cryptographic constructions

### 6.1 Encodings

- **base64**: RFC 4648 section 4, standard alphabet, with `=` padding. Decoders MUST reject characters outside the alphabet, missing or extra padding, and non-canonical encodings (decode then re-encode must reproduce the input).
- **base64url**: RFC 4648 section 5 without padding — used only for the handshake id.
- **hex**: lowercase.

### 6.2 Primitives (libsodium-compatible)

| Purpose | Primitive | libsodium | tweetnacl / @noble/hashes |
| --- | --- | --- | --- |
| Key agreement | X25519 | `crypto_scalarmult`, `crypto_box_keypair` | `nacl.scalarMult`, `nacl.box.keyPair` |
| Authenticated encryption | XSalsa20-Poly1305, 24-byte nonce, 16-byte tag prepended | `crypto_secretbox` | `nacl.secretbox` |
| Signatures | Ed25519, detached, 64 bytes | `crypto_sign_detached` | `nacl.sign.detached` |
| Derivation | BLAKE2b, 32-byte output, optional key | `crypto_generichash(msg, key, 32)` | `blake2b(msg, {key, dkLen: 32})` |
| Key id, route MAC | SHA-256, HMAC-SHA256 | `hash('sha256')`, `hash_hmac` | `sha256`, `hmac(sha256, …)` |

`BLAKE2b-256(key=K, msg=M)` below means keyed BLAKE2b with 32-byte output.

### 6.3 Key ids

```
key_id(pub) = hex(SHA-256(pub)[0..8])        // 16 lowercase hex characters
```

Used for the transport public key (`key_id`) and for Ed25519 signing public keys (`signing_key_id`). Key ids are identifiers, not secrets. Vectors: `vectors/key-ids.json`.

### 6.4 Handshake signature

```
handshake_message = ASCII("sealcomms-v1\nhandshake\n") || UTF8(id) || "\n"
                  || UTF8(public_key_b64) || "\n" || UTF8(expires_at) || "\n" || UTF8(audience)
signature = base64(Ed25519_sign_detached(handshake_message, signing_secret))
```

`public_key_b64` and `expires_at` are the exact strings sent in the response. `audience` is defined in 13.3. Vectors: `vectors/handshake.json`.

### 6.5 Details statement

```json
{
  "state": "secure",
  "key_id": "<as top-level key_id, or empty>",
  "public_key": "<as top-level public_key, or empty>",
  "signed_at": "2026-11-29T12:34:56Z",
  "audience": "app.example.test",
  "params": "block_size=65536;segment_size=4194304;parallel_segments=2;window_minutes=1;nonce_bytes=24;replay_ttl=240",
  "exclusions": "<32 hex>",
  "signing_key_id": "<16 hex of the signing key that signed>",
  "signature": "<base64>"
}
```

```
details_message = ASCII("sealcomms-v1\ndetails\n") || state || "\n" || key_id || "\n"
                || public_key_b64 || "\n" || signed_at || "\n" || audience || "\n"
                || params || "\n" || exclusions
params     = "block_size=" B ";segment_size=" S ";parallel_segments=" P ";window_minutes=" W
             ";nonce_bytes=" N ";replay_ttl=" T              // top-level params, decimal, this order
exclusions = hex(SHA-256(UTF8(join("\n", sort_bytes(dedupe(excluded_routes))))))[0..32]
```

- In `secure`, `key_id` and `public_key` equal the top-level fields (transport key).
- In `plain` and `misconfigured`, `key_id`, `public_key`, `params` and `exclusions` are all the empty string (so the message contains `{state}\n\n\n{signed_at}` and ends with `{audience}\n\n`), as in the vectors.
- An empty `excluded_routes` list in `secure` gives the digest of the empty string (`e3b0c44298fc1c149afbf4c8996fb924`).
- `signed_at = TIME(now)` at the moment of the response (never cached).
- Signed with the **current** signing key only.

Vectors: `vectors/details.json` (one case per state).

### 6.6 Binding key

At login the client generates an ephemeral X25519 pair `(c_sk, c_pk)`; the server's handshake pair is `(s_sk, s_pk)`.

```
shared  = X25519(c_sk, s_pk) = X25519(s_sk, c_pk)
binding = BLAKE2b-256(key = shared, msg = ASCII("sealcomms-v1/binding") || c_pk || s_pk)
```

- Both public keys MUST be exactly 32 bytes; otherwise `handshake_invalid`.
- If `shared` is all zero bytes (low-order point) the derivation MUST fail with `handshake_invalid`. (libsodium's `crypto_scalarmult` itself returns an error in that case; treat that error the same way.)
- `shared` MUST be wiped after use where the platform allows it.

The binding key is the **session binding key**: it is stored with the session on the server (7.7) and in the client's session storage (8.6). Vectors: `vectors/binding.json`.

### 6.7 Minute id and minute key

```
MINUTE(t)           = decimal ASCII of floor(t / 60)       // t in Unix seconds, no leading zeros
minute_key(dir, t)  = BLAKE2b-256(key = binding, msg = ASCII("sealcomms-v1/minute/") || dir || "/" || MINUTE(t))
dir                 = "req" for browser-to-API payloads (requests, upload file keys)
                      "res" for API-to-browser payloads (responses, download descriptors and file keys)
```

Every sealed payload is encrypted under the minute key of its direction and of the sender's (corrected) clock. A payload of one direction never opens with the other direction's key, so a response can never be reflected back as a request or vice versa. Vectors: `vectors/minute.json`.

### 6.8 Request envelope

Plaintext is a JSON object. Field order and serialization below are REQUIRED for senders (so vectors are reproducible); receivers MUST parse JSON and MUST NOT depend on byte layout.

```
{"v":"sealcomms-v1","method":M,"path":P,"query":Q,"minute":MIN[,"segment":N][,"files":F][,"body":B],"data":D}
```

| Field | Type | Meaning |
| --- | --- | --- |
| `v` | string | `sealcomms-v1` |
| `method` | string | Upper-case HTTP method the client used. |
| `path` | string | Request path as the client sent it on the request line: percent-encoding and case untouched, no query, **every** trailing `/` removed (`/a//` → `/a`); a path made only of slashes becomes `/`. Inner slashes are kept. With a BFF this is the browser-facing route path. |
| `query` | string | Raw query string as sent, without `?`; `""` when there is none. Always present. |
| `minute` | string | `MINUTE(t)` of the key used. |
| `segment` | integer ≥ 0 | Downloads only: requested segment (9.5). |
| `files` | object | Multipart only: manifest (9.3). |
| `body` | object | Raw sealed body only: descriptor (9.3). |
| `data` | any JSON | Request input (form fields as an object), or `null`. |

```
nonce   = 24 random bytes (CSPRNG), never reused
payload = base64(nonce || XSalsa20-Poly1305_seal(UTF8(plaintext), nonce, minute_key))
```

The minimum decoded payload length is 40 bytes (24 nonce + 16 tag). Vectors: `vectors/request-envelope.json`.

### 6.9 Response envelope

```
{"v":"sealcomms-v1","rid":RID,"method":M,"path":P,"minute":MIN,"status":S,"headers":H[,"file":DESC],"data":D}
```

| Field | Meaning |
| --- | --- |
| `rid` | base64 of the 24-byte nonce of the request being answered. |
| `method`, `path` | Copied from the opened request envelope. |
| `minute` | `MINUTE(t)` of the server's clock when sealing; key = `minute_key("res", t)`. |
| `headers` | Object, always present: the host response headers named in `response_headers` (7.5), lowercase names in byte order, values as strings (several values joined with `", "`). |
| `status` | Integer status of the host response (100..599). Authoritative: the wire status of a sealed JSON response is always 200 (5.5). |
| `file` | Download descriptor (9.5), only in `x-sealcomms-envelope`. |
| `data` | The host's JSON response body; `null` for an empty body; a JSON string for a non-JSON textual body. |

Payload construction as in 6.8, with a fresh random nonce. Vectors: `vectors/response-envelope.json`.

### 6.10 BFF route signature

```
string_to_sign = client || "\n" || route || "\n" || UPPER(api_method) || " " || api_path || "\n"
               || MINUTE(t_bff) || "\n" || nonce_b64
signature      = base64(HMAC-SHA256(key = UTF8(secret_of(client)), msg = UTF8(string_to_sign)))
```

| Element | Value |
| --- | --- |
| `client` | BFF client id (`x-sealcomms-client`). |
| `route` | `x-sealcomms-route`: `UPPER(browser_method) || " " || browser_path`, browser path normalized as in 6.8. |
| `api_method`, `api_path` | Method and normalized path of the request the BFF actually sends to the API. |
| `MINUTE(t_bff)` | Minute of the BFF's own clock. |
| `nonce_b64` | base64 of the 24-byte nonce of the sealed payload being forwarded (first 24 bytes of the decoded payload). |

The API accepts the signature for `MINUTE(now)`, `MINUTE(now - 60)` and `MINUTE(now + 60)` and compares in constant time. Vectors: `vectors/bff-route.json`.

### 6.11 JSON serialization rules (senders)

- UTF-8, no insignificant whitespace, object keys in the order given in this document.
- Strings: escape only `"` `\` and control characters U+0000–U+001F (`\b \f \n \r \t` short forms, others `\u00XX` lowercase); do not escape `/`, non-ASCII characters, U+2028 or U+2029. (JavaScript `JSON.stringify`; PHP `json_encode` with `JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_LINE_TERMINATORS`.)
- Integers in transport fields are plain decimal. `data` is the sender's serialization of its value.
- Senders MUST NOT seal strings that contain lone UTF-16 surrogates (they cannot be encoded as UTF-8); JavaScript senders check `String.prototype.isWellFormed()` or equivalent and refuse.

**Receivers** parse every envelope, descriptor and details answer strictly (vectors: `negative.json` names `json_*`):

- The bytes MUST be valid UTF-8 and one JSON value (RFC 8259) with only whitespace around it.
- An object with a duplicate key **anywhere** in the envelope, including inside `data`, is invalid.
- A `\uD800`–`\uDFFF` escape that is not part of a high/low surrogate pair is invalid.
- Transport integers (`status`, `segment`, `size`, `segments`, `segment_size`, `first_block`, `block_size`, `params` values) MUST be written as JSON integers: an optional `-`, digits, no fraction, no exponent (`200.0`, `2e2` and `"200"` are invalid), within ±(2^53−1). JavaScript receivers therefore check these fields on the raw text, not after `JSON.parse`.
- Containers (objects and arrays) nest at most **500** levels deep, the top-level envelope counting as 1; deeper is invalid. (PHP `json_decode` needs a depth argument above this, e.g. 512, plus this explicit check.)
- Invalid JSON is `invalid_payload` on the server and `response_invalid` on the client.

---

## 7. Server processing

### 7.1 Pipeline for a protected route

```
if not enabled or route is excluded:            pass through untouched
if not configured:                              503 misconfigured (state incident)
resolve key:
  handshake route -> consume handshake (7.7)    -> binding, scope "h:" || hex(SHA-256(UTF8(id)))[0..32]
  otherwise       -> resolve session (7.7)      -> binding, scope "s:" || session id
                     no session or no binding   -> 401 missing_key
path or route header over the limits (4.6)     -> 414 route_too_long (before exclusion matching)
HEAD request                                    -> 405 unsupported_method
select carrier (7.2.1)
open payload (7.2.2)
check route signature, allowlist, session client and route (7.3)
register nonce (7.4)
apply input (decrypt files, replace input), normalize input (7.6)
run host action
seal response (7.5)
```

Every rejection happens **before** the host action runs, returns the clear error body (5.6), emits the incident mapped in section 12, and deletes temporary files.

### 7.2 Opening a request

#### 7.2.1 Carrier selection

"Structured" means a JSON, `multipart/form-data` or `application/x-www-form-urlencoded` content type.

1. JSON content type and the body is an object whose `request` is a string → JSON carrier.
2. `multipart/form-data` with a text field `request` → multipart carrier. Other text fields are dropped: the host input is exactly `data`.
3. Any other non-empty structured body, and any `multipart/form-data` request without `request` → `plain_body`.
4. Header `x-sealcomms-proof` present → proof carrier. A non-empty body is allowed only for the raw sealed body: the envelope has `body` and the method is not GET/DELETE. A body without `body` in the envelope, or on GET/DELETE, is `plain_body`; `body` in the envelope without a body is `file_manifest`.
5. No proof header: a body-carrying method with a structured content type and an empty body → `plain_body`; everything else (including a non-empty `text/plain` body) → `missing_proof`. A body is never reinterpreted as JSON because of its content: only a JSON content type selects step 1.

After opening: `files` outside the multipart carrier is `file_manifest`; in the multipart carrier the set of file parts MUST equal the manifest keys (an absent manifest equals the empty set). On handshake routes the JSON carrier is the only valid one; the `handshake` object is read first (7.7). Vectors: `negative.json` kind `manifest_check`.

#### 7.2.2 Payload opening

```
raw = base64_decode_strict(P)          ; failure or len(raw) < 40 -> invalid_payload
nonce = raw[0..24]; box = raw[24..]
for delta in [0, -60, +60]:
    m = MINUTE(now + delta); k = minute_key("req", now + delta)
    plain = secretbox_open(box, nonce, k)
    if plain is valid:
        env = JSON parse plain          ; not an object or env.v != "sealcomms-v1" -> invalid_payload
        env.minute != m                 -> window_expired
        method/path/query not strings   -> invalid_payload
        return env, nonce, m, k
for offset in -W..+W minutes, |offset| > 1:        ; W = SEALCOMMS_SKEW_PROBE_MINUTES, diagnostic only
    if secretbox_open succeeds with minute_key("req", now + 60*offset):
        -> window_expired
-> invalid_payload
```

The diagnostic probe lets clients distinguish clock skew (which they can correct) from tampering; it has no security function. It costs at most `2 × (W - 1)` extra secretbox openings per failed request. With `W ≤ 1` the probe is disabled and a payload outside the ±1 window is `invalid_payload`. Vectors: `negative.json` kind `open_request` (field `skew_probe_minutes`, default 10).

### 7.3 Route binding

Let `(method, path, query)` be the request as received by the API: method, path normalized as in 6.8, and the raw query string.

If `SEALCOMMS_REQUIRE_ROUTE_SIGNATURE` is true and `x-sealcomms-route` is absent → `403 route_signature_required` (incident `route_signature_missing`). This blocks direct API access; excluded routes are not affected.

If `x-sealcomms-route` is present (request came through a BFF):

1. `x-sealcomms-client` MUST name a configured client and `x-sealcomms-route-signature` MUST verify (6.10) with `api_method = method`, `api_path = path`, `nonce_b64 = base64(nonce)`; otherwise `route_signature`.
2. The pair (browser route, API route) MUST be allowed for that client (7.3.1); otherwise `403 route_not_allowed`.
3. Replace `(method, path)` with the two parts of `x-sealcomms-route` split at the first space.

For a session request (not a handshake route), the BFF client of this request (the verified `x-sealcomms-client`, or *none* without route headers) MUST equal the client stored with the session at login (7.7); otherwise `403 client_mismatch`.

Then `UPPER(env.method) = UPPER(method)`, `normalize(env.path) = normalize(path)` (exact byte comparison) and `normalize_query(env.query) = normalize_query(query)`; otherwise `route_mismatch`.

`normalize_query(q)`:

1. Split `q` on `&`; drop empty parts.
2. Split each part at the first `=` into name and value (value `""` if there is no `=`).
3. In name and value replace `+` with space, then decode every `%XX` (two hex digits) to its byte; leave invalid escapes literally.
4. Stable-sort the `(name, value)` pairs by **base name** bytes only — the part of the decoded name before the first `[` (the whole name when there is none). All pairs sharing a base keep their original relative order; duplicates are kept. (`a=1&a=2` vs `a=2&a=1`, `a=1&a[]=2` vs `a[]=2&a=1`, `r[0]=admin&r[]=user` vs its reverse and `a[x]=1&a=2` vs its reverse all differ, because frameworks build different values from them.)

Two queries match when their normalized lists are equal. The query is compared on the raw string received, before any framework normalization. Vectors: `vectors/query.json`.

**Query names.** Frameworks rewrite some parameter names before the application sees them (for example `.` and space become `_`, unbalanced brackets are cut), so two different sealed names could reach the application as one. Every decoded query name (step 3) MUST therefore match:

```
name  = base *( "[" key "]" )
base  = 1*( any byte except control characters, SP, ".", "[", "]" )
key   = *( any byte except control characters, SP, ".", "[", "]" )      ; empty for "a[]"
```

A query with any other name is refused with `400 invalid_query` (server, after opening and before the route comparison); clients MUST refuse to seal such a query. Vectors: `query.json` `names`.

#### 7.3.1 BFF route allowlist

`bff_routes[client]` is a list of mappings `{"browser": "<M> <path pattern>", "api": "<M> <path pattern>"}`, where `<M>` is an upper-case method or `*`. A request is allowed when some mapping satisfies all of:

- the browser method matches and the browser path (from `x-sealcomms-route`) matches the browser pattern;
- the API method and normalized API path match the API pattern;
- every `{name}` placeholder of the API pattern also appears in the browser pattern and captured the identical segment on both sides (a placeholder of the API pattern absent from the browser pattern makes the configuration invalid).

A client with no entry, or an empty list, is allowed nothing. Outside production, a client without any `bff_routes` entry is allowed every route, with a warning at start. Vectors: `negative.json` names `bff_allowlist_*`.

### 7.4 Replay protection

After the route check and before applying the input:

```
key = "sealcomms:nonce:" || scope || ":" || minute || ":" || hex(nonce)
nonce_store.add(key, ttl = SEALCOMMS_REPLAY_TTL)     ; atomic set-if-absent
  store error         -> 503 replay_store_unavailable (state incident)
  key already present -> 409 replayed
  success             -> clear the replay_store_unavailable state incident if open
```

Nonces are scoped per session (or per handshake), so the same nonce in two sessions does not collide. The TTL MUST cover the acceptance window (3 minutes) plus a margin; the minimum is 240 s.

### 7.5 Sealing responses

- If the host response asks the web server to serve a file directly (`x-accel-redirect`, `x-sendfile`, or equivalent) → `500 unsupported_response`: such content would bypass encryption.
- A successful (2xx) response that is a file/stream response, or whose non-empty body has a non-JSON content type, is a download: segmented (9.5). A response with a JSON content type (`application/json` or `*/*+json`) is never a download; if its body is not valid JSON, `data` is the body as a JSON string.
- Every other response is sealed as JSON (6.9): HTTP status `200`, the host status inside the envelope. Host headers named in `response_headers` are moved into the envelope `headers` and removed from the wire. Other host headers stay on the wire unchanged except `content-type`, `content-length`, `content-encoding` and `transfer-encoding`; `cache-control: no-store` is set. Wire headers are unauthenticated: clients expose **only** sealed headers to the application (8.5); browser-handled headers such as `set-cookie` keep working on the wire.
- A storage object that disappears while reading its metadata is answered as a sealed `404` (never a `500` or a clear body).

**Client check** of a sealed JSON response (`negative.json` kind `open_response`):

```
raw = base64_decode_strict(R)  ; failure or len < 40 -> response_invalid
for delta in [0, -60, +60]: try minute_key("res", client_now + delta)
  opened:
    not an object / wrong v          -> response_invalid
    env.minute != tried minute       -> response_window
    env.rid != base64(request nonce) -> rid_mismatch
    env.method != request method, env.path != request path, HTTP status != 200,
    env.status not an integer in 100..599, env.headers not an object of
    lowercase token names to strings  -> response_invalid
    accept env.status, env.headers and env.data
none opened -> response_invalid
```

`client_now` is the corrected clock (8.3).

### 7.6 Input normalization

The decrypted input replaces the request input the host sees (JSON input for the JSON carrier; form fields and files for multipart; form input from `data` for DELETE and raw sealed bodies; for GET `data` is ignored and SHOULD be `null` — parameters travel in the bound query).

Because the host's global input normalizers ran on the envelope, not on its content, the server MUST run the host framework's normal input normalization again over the decrypted input (for example: trim strings and convert empty strings to `null`). Fields named in `password_fields` MUST be left untouched, at any nesting depth. A decrypted raw body is never altered. The step MUST be idempotent.

### 7.7 Handshake routes and session binding

On a handshake route:

1. Read `handshake.id`; missing or empty → `handshake_required`.
2. **Consume** the handshake secret with an atomic take (get-and-delete) from the nonce store **before** judging anything else: store error → `503 replay_store_unavailable`; absent, already taken, or not decryptable → `handshake_expired`. Only the caller whose take removed the entry may use it, so two concurrent consumers can never both succeed. A failed request still burns the handshake.
3. Read `handshake.public_key`; absent, `null` or `""` → `handshake_required`; any other value that is not a string, not valid base64 or not 32 bytes → `handshake_invalid`.
4. Derive `binding` (6.6); failure → `handshake_invalid`. Wipe the handshake secret.
5. Continue with 7.2–7.6 using `binding` and the handshake nonce scope.
6. If the host action creates a session (login), the host MUST attach `binding` **and the BFF client of this request** (verified `x-sealcomms-client`, or *none* for a direct request) to that session through the session binding contract (NOTES-for-implementers). Other handshake routes (e.g. password reset) use the binding for that single exchange only.
7. The response is sealed with `binding`. When `handshake_server_time` is on (default), a 2xx JSON-object response without `server_time` gets `server_time = TIME(now)` added to `data`.

The handshake secret is stored at rest as `base64(nonce24 || secretbox(s_sk, nonce24, K_hs))` with `K_hs = BLAKE2b-256(key = transport_secret, msg = ASCII("sealcomms-v1/handshake-store"))`.

Session binding rules:

- The binding and the session's BFF client are stored with the session on the server, the binding encrypted at rest by the host. A session record without a BFF client field (created by an older version) is treated as having no binding → `401 missing_key`.
- When the host resolves the session from more than one credential (for example a bearer token and a stateful cookie), the session the middleware resolved and the session the host's authentication finally uses MUST be the same; otherwise the request is refused with `401 missing_key` before the action runs.
- A session whose binding is missing or can no longer be decrypted (e.g. after a host key rotation) is treated as having no binding → `401 missing_key`.
- On logout the session and its binding are deleted together.
- An expired or revoked session resolves to "no session" → `401 missing_key`.

### 7.8 Exclusions

Excluded routes are passed through untouched in both directions. The details, handshake and client-incidents endpoints are always excluded. Every other exclusion is a deliberate, documented decision of the host (e.g. third-party callbacks that cannot hold a binding key). Exclusions that browsers may use are listed in `published_exclusions` (browser-facing path patterns) and signed in the details statement; the client refuses to send plain to anything else (8.5).

The server MUST check at start that every published pattern is **covered** by `excluded_routes` (both relative to `api_mount`, 4.7): it is identical to an excluded path pattern, or it has no `*`, `**` or `{name}` segment and matches an excluded path pattern. Name patterns never cover. An uncovered published pattern makes the server `misconfigured`. Vectors: `negative.json` kind `exclusions_cover`.

---

## 8. Client behaviour

### 8.1 State machine

Transport states (from the details answer):

| State | Meaning | Requests |
| --- | --- | --- |
| `UNKNOWN` | No answer yet | Wait for details |
| `SECURE` | Verified (or dev-mode) `secure` | Sealed |
| `PLAIN` | Verified (or dev-mode) `plain` | Sent in clear by the host application |
| `UNAVAILABLE` | No usable answer, or `misconfigured` | Refused locally with message `unavailable`; the session is kept |

Session states: `NO_SESSION`, `SESSION` (binding + state snapshot, 8.6).

```
UNKNOWN --details ok--> SECURE | PLAIN
UNKNOWN --details unusable--> UNAVAILABLE
any     --refresh unusable--> keep previous good state within the limits of 8.3, then UNAVAILABLE
UNAVAILABLE --details ok--> SECURE | PLAIN
SESSION --verified state differs from snapshot--> end session, message state_changed -> NO_SESSION
SESSION --401 missing_key--> end session, message session_ended -> NO_SESSION
NO_SESSION --login on SECURE--> handshake (8.4) -> SESSION(secure)
NO_SESSION --login on PLAIN--> downgrade check (8.2) -> SESSION(plain)
```

### 8.2 Details decision

Input: the details answer, pinned keys, `audience = location.host` (lowercase host plus `:port` when non-default), `now` = **local, uncorrected** clock. Vectors: `negative.json` kind `details_decision`.

1. Parse. Missing `sealcomms`, wrong `version`, unknown `state`, or (in `secure`) a `public_key` not decoding to 32 bytes, a non-string `key_id`/`signing_key_id`, `params` without the six positive integers, or `excluded_routes` not a list of strings → `UNAVAILABLE`, no incident (treated like a network failure). An empty `signing_key_id` is a string (server without a signing key, 5.1).
2. **No pinned keys**:
   - with `dev: true` (dev mode): accept as is — `secure` → `SECURE`, `plain` → `PLAIN`, `misconfigured` → `UNAVAILABLE`; `verified = false`; log a warning;
   - otherwise → `UNAVAILABLE`, no incident, log a warning (a production build without pins is a configuration error).
3. **Pinned keys**:
   - Statement absent: `plain` → `UNAVAILABLE` + incident `downgrade_attempt`; other states → `UNAVAILABLE` + incident `details_signature`.
   - Statement not an object, or any of `state, key_id, public_key, signed_at, audience, params, exclusions, signing_key_id, signature` not a string → `UNAVAILABLE` + `details_signature`.
   - Otherwise every check below MUST pass, else `UNAVAILABLE` + `details_signature`:
     1. `statement.audience = audience`.
     2. `statement.state = state`.
     3. `signed_at` parses (1) and `|now - signed_at| ≤ 300` s for `plain` and `misconfigured`, `≤ 86400` s for `secure`.
     4. `secure`: `statement.key_id = key_id`, `statement.public_key = public_key`, `statement.params = params_string(params)` and `statement.exclusions = digest(excluded_routes)` (6.5); other states: all four empty.
     5. `signature` decodes to 64 bytes and verifies (6.5) under one of the pinned keys.
     6. `statement.signing_key_id = key_id(signer)`; in `secure` also top-level `signing_key_id = key_id(signer)`. The signing key id used afterwards is always the one **derived from the pinned key that verified**, never a value read from the answer. Any pinned key is accepted; which one signed is not part of the transport state (8.6).
   - Verified: `secure` → `SECURE`, `plain` → `PLAIN`, `misconfigured` → `UNAVAILABLE` (no incident; the server already raised one). `verified = true`.

Incidents are reported through 5.3 at most once per code per 60 s.

### 8.3 Caching, retries and clock

- A usable answer is cached for **300 s**. An `UNAVAILABLE` result is retried after **3 s**.
- Concurrent loads are coalesced into one request.
- When a refresh fails and a previous good answer exists, the previous answer is kept and the next refresh is scheduled 3 s later, within these limits: a verified `SECURE` answer is kept while its statement would still pass the 24 h freshness check of 8.2 (local clock); a `PLAIN` answer and any dev-mode answer are kept at most 300 s after they were obtained. After that the client is `UNAVAILABLE`.
- Before calling a handshake route the client MUST hold a details answer not older than 300 s.

Clock correction (`offset = server_time - local_time`, `client_now = local_now + offset`):

| Source | When used |
| --- | --- |
| Verified statement `signed_at` | Whenever a `secure` statement verifies, if `\|local_now - signed_at\| ≤ 300` s and its `signed_at` is ≥ the last accepted `signed_at` (monotonic). A statement older than that still verifies (24 h) but does not move the clock; large skews are corrected by the sealed login `server_time` and the `window_expired` retry. |
| `server_time` in the sealed login response `data` | After a successful login |
| `server_time` of a clear `window_expired` error | Only to perform the single retry (8.7) |
| `server_time` of the details answer | Dev mode only (no pinned keys, `dev: true`) |

The corrected clock is used for minute ids, handshake expiry and response opening. Statement freshness (8.2) uses the local clock.

### 8.4 Handshake verification and login

Vectors: `negative.json` kind `verify_handshake`.

1. `POST` the handshake endpoint. Network failure or non-200 → message `unavailable` (or `throttled` on `429`), no login.
2. `id`, `public_key`, `expires_at` MUST be strings; `expires_at` MUST parse and satisfy `client_now < expires_at ≤ client_now + 300`; `public_key` MUST decode to 32 bytes.
3. With pinned keys, `signature` MUST decode to 64 bytes and verify (6.4) under a pinned key with the client's `audience`. The handshake's signing key id is `key_id(signer)`.
4. Without pinned keys: accepted as `unverified` only with `dev: true`, with a warning; otherwise invalid.
5. Invalid → no login, incident `handshake_signature` (5.3), message `generic`.
6. Generate `(c_sk, c_pk)`, derive `binding` (6.6), send the handshake route with the JSON-with-handshake carrier. Wipe `c_sk` and `shared`.
7. On a successful (envelope status 2xx) sealed response of a route in `loginRoutes`: store the binding (8.6.1) and the snapshot `{state: "secure", key_id}` with the session token, and correct the clock from `server_time`. On other handshake routes the binding is discarded after the exchange.

On `PLAIN`, before a handshake route: with pinned keys, the login is allowed only if the current `PLAIN` state is `verified`; otherwise refuse locally, report `downgrade_attempt`, message `unavailable`. A successful plain login stores the snapshot `{state: "plain", key_id: ""}` and no binding.

### 8.5 Sending requests and reading responses (SECURE)

1. A route is sent untouched only if its path relative to `apiBase` (4.7) matches the client's `excludedRoutes` **and** the verified `excluded_routes` of the details answer (always true for the details, handshake and client-incidents endpoints). A route in the local list but not in the published one is refused locally (message `generic`, a console error) and never sent in plain. Vectors: `negative.json` kind `plain_allowed`.
2. Non-handshake route without a stored binding → message `session_ended`, end session, do not send.
3. Build the final URL (including query parameters supplied separately), take `path` and `query` from it (6.8), seal, pick the carrier (5.5). Body carrier (vectors: `negative.json` kind `body_carrier`):
   - `application/x-www-form-urlencoded` bodies and `URLSearchParams` are form fields: parsed with the bracket grammar of 7.3 (`a[]` appends, `a[k]` nests; names outside the grammar are refused) and sent as `data`, never as a raw body.
   - A JSON content type (`application/json`, `*/*+json`), or a plain object/array value, goes into `data`; a declared-JSON string that does not parse strictly (6.11) is refused.
   - A string body with **no** content type is sent as `data` only if it parses as strict JSON; otherwise the client refuses (no silent retyping).
   - Every other explicit type (`text/plain`, `text/csv`, `application/octet-stream`, …) and every `Blob`/`ArrayBuffer` is a raw sealed body (9.3) with that `type`, never JSON `data`. `FormData` uses the multipart carrier.
4. Response:
   - HTTP `200` with exactly `{"response": R}` → open (7.5); the application sees the envelope status, the sealed `headers` only (never wire headers) and `data` (for 204/205/304 an empty body). A client-side failure reports `response_invalid` / `rid_mismatch` / `response_window` through 5.4 (best effort, never recursively) and shows `generic`.
   - A clear mechanism error (5.6) → handle per 8.7/8.8.
   - Anything else (clear body that is not a mechanism error, missing body) → `response_invalid`, reported, message `generic`.
5. The sealed body MUST be the top-level object `{"response": R}` with no other key. Wrapped or nested sealed objects are `response_invalid` (BFFs forward bodies untouched, section 10).

### 8.6 Session storage and state checks

- The binding key (8.6.1) and snapshot are stored in the same storage scope and lifetime as the session token, and removed with it.
- A stored record the client does not recognize (old format, unparsable) MUST end the session.
- On every details answer that is **verified** (or dev-mode accepted), compare with the snapshot. A **state change** is exactly: `secure` ↔ `plain`, or (in `secure`) a different transport `key_id`. A state change ends the session with message `state_changed`. Vectors: `negative.json` kind `state_change`.
- A change of signing key alone (another pinned key signed, or the server promoted its next key) is **not** a state change and never ends a session. A verified `misconfigured` answer is not a state change either: the client is `UNAVAILABLE` and keeps the session.
- An unverifiable answer never ends the session: the client becomes `UNAVAILABLE` and keeps the session.
- Ending a session clears binding, snapshot and token (including the wrapping key record of 8.6.1), unregisters the download service worker, and navigates to the login.

#### 8.6.1 Binding key storage in the browser

What WebCrypto can and cannot do here:

- WebCrypto (Secure Curves) supports X25519 and Ed25519 in current major browsers, and AES-GCM, HKDF and HMAC-SHA256 everywhere. It does **not** support XSalsa20-Poly1305, BLAKE2b or keyed BLAKE2b derivation.
- Every v1 use of the binding key (minute keys via keyed BLAKE2b, then secretbox) therefore needs the binding key's raw bytes in JavaScript. A binding key that is a non-extractable `CryptoKey` cannot be used by the v1 constructions, and making it so would require replacing the primitives (e.g. AES-GCM with HKDF-SHA256), which breaks libsodium compatibility. v1 does not do that: the protocol math is unchanged and libsodium-compatible in every storage mode.

The hardening that is possible is **wrapping at rest**:

| Mode | Behaviour |
| --- | --- |
| `wrapped` | On the first session the client generates a non-extractable AES-256-GCM `CryptoKey` (`generateKey({name: "AES-GCM", length: 256}, false, ["encrypt", "decrypt"])`) and stores the key object in IndexedDB (database `sealcomms`, object store `keys`, record `binding-wrap`). The binding key is stored as `{v: "sealcomms-v1", iv: base64(12 random bytes), ct: base64(AES-GCM(binding, iv, additionalData = ASCII("sealcomms-v1/binding-wrap")))}` in the same scope as the token. It is unwrapped into memory when the page starts and wiped from memory when the session ends. |
| `plain` | The binding key is stored as base64 beside the token (the v1.0 behaviour). |
| `auto` (default) | `wrapped` when `isSecureContext`, `crypto.subtle` and IndexedDB are available and the wrapping key can be created/read; otherwise `plain`. |

- `wrapped` protects against reading the stored binding from a copy of browser storage (storage dumps, disk forensics, sync or backup of local storage, a script that can read storage but not run in the page later). It does **not** protect against code running in the page, which can call `decrypt` through the key handle or read the unwrapped key from memory (section 2.3).
- If the wrapping key is missing or unwrapping fails, the stored binding is unusable: the client ends the session (`session_ended`), it never falls back to treating the ciphertext as a key.
- The wrapping key is per browser profile and origin and is deleted on **every** session end (logout, `missing_key`, state change, unusable record); a new one is generated at the next login.
- This mode is local to the client and has no effect on the wire; there are no vectors for it.

### 8.7 Retries

| Situation | Action |
| --- | --- |
| `window_expired` on the first attempt | Correct the clock from its `server_time`, retry **once** with a new nonce (and a new handshake on handshake routes). |
| `window_expired` again | Message `clock`. |
| `replayed`, `replay_store_unavailable`, `misconfigured` | Never retry automatically. |
| Download segment `window_expired` | Same single retry per segment. |
| Any handshake route attempt | Each attempt uses a fresh handshake (single use). At most 2 attempts. |

### 8.8 Message keys (i18n)

Clients show at most one notice every 3 s. Libraries expose these keys; the host supplies texts.

| Key | Shown for |
| --- | --- |
| `sealcomms.unavailable` | `UNAVAILABLE`, `misconfigured`, `replay_store_unavailable`, refused downgrade, handshake endpoint unreachable |
| `sealcomms.clock` | `window_expired` after the retry |
| `sealcomms.session_ended` | `missing_key` (the session is ended) |
| `sealcomms.state_changed` | Verified state change (8.6) |
| `sealcomms.throttled` | `rate_limited` |
| `sealcomms.file` | `file_invalid`, `file_manifest`, `segment_out_of_range`, file checks failing in the client |
| `sealcomms.download_unsupported` | Warning: in-memory fallback for a file ≥ 500 MB (9.6) |
| `sealcomms.generic` | Every other code, including `handshake_signature`, `response_invalid`, `rid_mismatch`, `replayed`, `route_mismatch`, `invalid_payload` |
| `sealcomms.close` | Label of the notice's close button |

### 8.9 Client incident reporting

| Code | Endpoint | When |
| --- | --- | --- |
| `handshake_signature` | 5.3 | Handshake invalid (8.4) |
| `details_signature` | 5.3 | Statement missing/invalid in non-plain state, with pinned keys |
| `downgrade_attempt` | 5.3 | Plain without statement with pinned keys; unverified plain before a login |
| `response_invalid`, `rid_mismatch`, `response_window`, `file_invalid` | 5.4 | Response or file the client could not trust |

Reports carry the route path only (no query, no contents) and are best effort.

### 8.10 Non-browser clients

Mobile apps, CLIs and server-to-server clients follow the same rules as the browser client (details decision, handshake verification, envelopes, retries, state changes), with these differences:

- **Pinned keys come from the application's configuration, embedded at build time** (for example a constant compiled into the app or a configuration file shipped with the binary). They are never fetched from the server at run time, and never taken from `signing_keys`. Rotating keys requires shipping a build that pins the next key before it is promoted (13.6).
- `audience` is the configured public `host[:port]` of the endpoint the client calls (the same value a browser would see as `location.host`), not a value derived from responses.
- **Server-side clients (SSR, Node, server-to-server)** never send a request in plain unless its route (relative to `apiBase`, 4.7) matches a **build-time copy** of the published exclusions (and, when they also fetch details, the verified `excluded_routes`). Without such a copy they send nothing in plain; a refused route is a local error, never a plain request.
- **Peer address.** A server-side client acting for a browser user (SSR) MUST forward that user's address: it sends `x-forwarded-for` built by the rules of section 10 (the trusted incoming chain plus its own peer, or its peer alone), and it MUST be in the API's trusted proxies. Otherwise every SSR request carries the SSR server's address and all users share one rate key and one handshake bucket.
- A non-browser client calls the API directly, without route headers; it therefore cannot be used against a server with `SEALCOMMS_REQUIRE_ROUTE_SIGNATURE = true` unless it goes through a BFF.
- The binding key is stored with the same protection as the session token (for example the platform keychain); dev mode MUST be unavailable in release builds.

---

## 9. Files

### 9.1 Parameters

| Parameter | v1 value |
| --- | --- |
| `block_size` | 65536 (fixed in v1; receivers MUST reject any other value in manifests and descriptors) |
| Block overhead | 17 bytes (16 tag + 1 flag) |
| `prefix` | 16 random bytes, fresh per file part / per segment response |
| `segment_size` | `SEALCOMMS_SEGMENT_MIB × 1048576` (a multiple of `block_size`) |

### 9.2 Block format

```
file_key   = BLAKE2b-256(key = minute_key, msg = ASCII("sealcomms-v1/file/") || prefix)
nonce_i    = prefix || u64be(i)
block_i    = XSalsa20-Poly1305_seal(flag || data_i, nonce_i, file_key)      ; 17 + len(data_i) bytes
flag       = 0x01 for the last block of the whole file, 0x00 otherwise
```

- `minute_key` is the key of the envelope that carries the manifest or descriptor (upload: the `req` key of the request envelope; download: the `res` key of the response envelope in `x-sealcomms-envelope`).
- `i` is the **absolute** block index in the file (`offset / block_size`).
- Every block except the last of the file carries exactly `block_size` data bytes. The last block carries 0..`block_size` bytes; an empty file is one block with flag `0x01` and no data.
- Wire length of `n` plain bytes: `n + max(1, ceil(n / block_size)) × 17`.
- Blocks are concatenated with no framing.

Vectors: `vectors/file-blocks.json`.

### 9.3 Uploads

**Multipart.** For each file in the form, in order, the client creates part `f<k>` (k = 0, 1, …), generates a prefix, seals the whole file (index from 0, final), and adds a manifest entry. Text fields become `data` (bracket notation `a[b][]` builds nested objects/arrays). The envelope carries:

```
"files": {"f0": {"field": "attachments[]", "name": "report.pdf", "type": "application/pdf",
                 "size": 100, "prefix": "<base64>", "block_size": 65536}}
```

Field order inside an entry: `field, name, type, size, prefix, block_size`. `type` defaults to `application/octet-stream`.

The server:

1. The set of file part names MUST equal the set of manifest keys; every entry MUST have a non-empty string `field`, a 16-byte `prefix`, `block_size = 65536` and an integer `size ≥ 0`; otherwise `file_manifest`.
2. Opens every part (9.4, final, expected size = `size`) into a temporary file; failure → `file_invalid`.
3. Places each file into the host's file input at `field` using bracket syntax, where a trailing `[]` appends.
4. Deletes temporary files when the request ends, including on rejection.

**Raw sealed body.** The envelope carries `"body": {"prefix": "<base64>", "block_size": 65536, "size": N, "type": "<media type>"}` (this field order; `type` is a non-empty string, e.g. `text/plain;charset=utf-8`); the HTTP body is the block stream with `content-type: application/octet-stream`; the server opens it (final, expected size `N`), replaces the request body with the plaintext and sets the request content type to `type`; `data` becomes the form input. A missing or empty `type` is `file_manifest`. The plaintext is never parsed as JSON by the mechanism, whatever `type` says; the host decides what to do with it.

### 9.4 Opening a run of blocks

Inputs: wire bytes, `file_key`, `prefix`, `first_block`, `block_size`, optional `expected_size`, `final` (whether this run must end the file). Vectors: `negative.json` kind `open_blocks`.

```
step = block_size + 17; index = first_block; ended = false; count = 0
for each chunk of up to `step` bytes:
    ended                          -> file_invalid      ; data after the last block
    plain = secretbox_open(chunk, prefix || u64be(index++), file_key)
    failure, empty, or flag not 0x00/0x01        -> file_invalid
    len(data) > block_size                       -> file_invalid
    flag 0x00 and len(chunk) != step             -> file_invalid
    flag 0x01 and not final                      -> file_invalid
    append data; ended = (flag == 0x01); count++
count == 0, final and not ended, or total != expected_size   -> file_invalid
```

### 9.5 Segmented downloads

The client requests segment `n` with the proof carrier and `"segment": n` in the envelope (any extra body for non-GET downloads goes in `data`). Download helpers always send `segment`, starting with `0`. A request without `segment` means segment `0`; a client that did not send it accepts the answer only if the descriptor says `segment: 0`, and requests the remaining segments with `segment`. A `segment` that is not a JSON integer is `segment_out_of_range`. For each segment request the server:

1. Determines the file size `S`; `segments = max(1, ceil(S / segment_size))`.
2. `n` outside `0..segments-1` → `segment_out_of_range`.
3. `offset = n × segment_size`, `length = min(segment_size, S - offset)`, `first_block = offset / block_size`.
4. Vectors: `negative.json` kind `segment_bounds`.
5. Fresh prefix; seals the descriptor in a response envelope (`status: 200`, `data: null`) and the segment blocks with the file key of that envelope's minute key; `final` only for the last segment.

Descriptor (`file` field, this order):

```
{"name": "report.pdf", "type": "application/pdf", "size": S, "segment": n, "segments": T,
 "segment_size": 4194304, "first_block": F, "block_size": 65536, "prefix": "<base64>", "etag": "<opaque>"}
```

- `etag` is an opaque string of 1..128 printable ASCII characters (0x21–0x7E). It MUST be identical for all segments of the same content and MUST change on **any** content change. Acceptable sources, in order of preference:
  1. an object-store version id or a strong entity tag of the stored object;
  2. a digest of the content (computed once and cached, not per segment);
  3. for local files: a digest of `device, inode, size, ctime` with nanosecond `ctime` resolution (`ctime` cannot be set by applications and changes on every write); if the filesystem lacks sub-second `ctime`, use 1 or 2.
  Modification time alone, or path + mtime + size, is not sufficient (mtime can be set back and has coarse resolution).
- `name` MAY be `null` when unknown.

The client:

- Opens the descriptor like any response (7.5, key direction `res`), checks `segment = n`, `block_size = 65536`, `segment_size` equal to the details parameter, `first_block = n × segment_size / block_size`.
- Requires the same `etag`, `segments`, `size` and `name` for every segment.
- Opens blocks (9.4) with `final = (n = segments - 1)`; the plain length of segment `n` MUST be `length`.
- After the last segment, the total MUST equal `size`.
- MAY fetch up to `parallel_segments` segments concurrently.
- Wipes each file key after its segment.

Failures report `file_invalid` (5.4) and show `sealcomms.file`.

### 9.6 Service worker download profile (browser)

Normative for interoperability between `sealcomms-js` components only; the API is not involved.

- Registered at script `/sealcomms-download-sw.js` with scope `/__sealcomms-download/` and `updateViaCache: 'none'`; only when `isSecureContext` and service workers are available. Unregistered when the session ends.
- The page keeps the binding key. For each transfer it creates a random 16-byte hex id, a `MessageChannel`, posts `{t: "register", id}` with the port, and navigates a hidden iframe to `/__sealcomms-download/<id>`.
- The worker, on that fetch, asks the page through the port: `{t: "segment", n, q}` → page replies `{url, init, q}` (a fully built sealed request); the worker fetches it and reports `{t: "response", n, ok, status, text | header, q}`; the page opens the descriptor and replies `{t: "key", key, prefix, firstBlock, info: {name, size, blockSize, segments, segmentSize}, q}`, or `{t: "retry", q}` (single `window_expired` retry), or `{t: "abort", q}`.
- The worker decrypts block by block into a `ReadableStream` and answers the iframe navigation with `content-disposition: attachment; filename*=UTF-8''<percent-encoded>`, `content-length`, `accept-ranges: bytes`, `cache-control: no-store`; a `range: bytes=<start>-` request after the first answer is served as `206` by resuming at the containing segment and skipping already-delivered bytes.
- Liveness: the page pings every 5 s (`{t: "ping"}` → `{t: "pong", delivered}`); with no pong for 15 s it opens a new channel and posts `{t: "resume", id}`; the worker restarts the segment in progress and skips what it already produced. A worker waits 20 s for a resume before failing. The page gives up if the first key is not delivered within 20 s and falls back. A registered transfer not navigated within 60 s is discarded.
- `q` is a correlation id: the page echoes the `q` of each worker request in its reply. When the page gives up waiting for the first key (20 s) it posts `{t: "abort"}` without `q`, and the worker frees the transfer.
- The worker does not see the file type: the download is served as `application/octet-stream`.
- Terminal messages from the worker: `{t: "done"}`, `{t: "error", code: "file_invalid" | "response_invalid"}`, `{t: "cancelled"}`.
- The worker never receives the binding key or a minute key, wipes each file key at the end of its segment, and serves only same-origin requests inside its scope.
- Fallback when the worker is unavailable: in-memory download of all segments; for files ≥ 500 MB show `sealcomms.download_unsupported` first.

---

## 10. BFF behaviour

1. Forward sealed payloads, proof headers and sealed response bodies byte for byte; never open, re-encode or log them. Forward `x-sealcomms-envelope` and `x-sealcomms-error` response headers and the response status unchanged.
2. For every request carrying a sealed payload, obtain the nonce without opening anything: first 24 bytes of the decoded `x-sealcomms-proof`, or of the JSON body's `request`, or (multipart) the `x-sealcomms-nonce` header, which MUST decode to 24 bytes. If a sealed carrier is present but does not decode (bad base64, fewer than 40 bytes, a nonce header that is not 24 bytes, a multipart request without `x-sealcomms-nonce`), the BFF answers a clear `400 invalid_payload` (5.6) itself and does not call the API.
3. Compute the route signature (6.10) at the single place that knows the final API method and URL, and set `x-sealcomms-client`, `x-sealcomms-route`, `x-sealcomms-route-signature`, overwriting any incoming values.
4. Forward the browser's query string to the API unchanged.
5. Forward the public host the browser used (`x-forwarded-host`, including a non-default port), the scheme (`x-forwarded-proto`) and the client IP chain. The BFF reads incoming `x-forwarded-*` only when its own peer is one of **its** trusted proxies (`trustForwardedHeaders` plus a proxy list); otherwise it ignores them and uses its own view (`host`, socket scheme). For `x-forwarded-for` it sends the trusted incoming chain with its peer address appended; when its peer is not trusted it sends **its own socket peer address alone** (it never deletes the header silently and never copies an untrusted chain verbatim). A BFF behind a reverse proxy MUST trust that proxy (`trustForwardedHeaders: true` plus the proxy's address), otherwise every user arrives with the proxy's address and shares one rate key. The API trusts these headers only from configured proxies (13.3), so the BFF must be listed there.
6. The details and handshake endpoints are proxied with `cache-control: no-store` and the forwarded host, so the API signs the right audience.
7. Without a nonce (excluded or plain routes) no route headers are added.
8. Any in-process trust marker a BFF framework uses internally (for example a header or request flag telling its own server routes that a request was already authenticated or signed) MUST be single-use, unguessable per request, and stripped from every request sent upstream to the API and from every incoming browser request.

---

## 11. Error codes

### 11.1 Server codes (clear body, 5.6)

| Code | HTTP | Cause | Incident type |
| --- | --- | --- | --- |
| `plain_body` | 400 | Clear body on a protected route | `plain_request` |
| `missing_proof` | 400 | Bodyless request without `x-sealcomms-proof` | `plain_request` |
| `invalid_payload` | 400 | Bad base64, too short, tampered, wrong key, bad JSON, wrong `v` | `decrypt_failed` |
| `window_expired` | 400 | Minute outside the ±1 window, or envelope minute ≠ key minute | `window_expired` |
| `route_mismatch` | 400 | Method, path or query differ from the request | `route_mismatch` |
| `route_signature` | 400 | BFF route headers present but client unknown/missing or signature invalid | `route_signature_invalid` |
| `route_signature_required` | 403 | `SEALCOMMS_REQUIRE_ROUTE_SIGNATURE` is on and the request has no route headers (direct API access) | `route_signature_missing` |
| `route_not_allowed` | 403 | Valid signature, but the browser/API route pair is not in the client's allowlist (7.3.1) | `route_not_allowed` |
| `client_mismatch` | 403 | The request's BFF client differs from the one bound to the session (7.3) | `bff_client_mismatch` |
| `unsupported_method` | 405 | HEAD on a protected route | — |
| `route_too_long` | 414 | Path or route header over 2048 bytes or 64 segments (4.6) | `route_mismatch` |
| `invalid_query` | 400 | A query name outside the grammar of 7.3 | `route_mismatch` |
| `replayed` | 409 | Nonce already used in this scope | `replayed` |
| `replay_store_unavailable` | 503 | Nonce store error (fail closed) | `replay_store_unavailable` (state) |
| `misconfigured` | 503 | Enabled but not configured (4.5) | `misconfigured` (state) |
| `handshake_required` | 400 | Handshake route without `handshake.id` / `public_key` | `plain_request` |
| `handshake_expired` | 400 | Handshake unknown, expired, already used or undecryptable | `handshake_invalid` |
| `handshake_invalid` | 400 | Bad client public key or low-order point | `handshake_invalid` |
| `missing_key` | 401 | No session, expired session, or session without a usable binding | `missing_key` |
| `file_manifest` | 400 | Parts and manifest differ, bad entry, wrong block size | `file_invalid` |
| `file_invalid` | 400 | Blocks fail 9.4 | `file_invalid` |
| `segment_out_of_range` | 400 | Segment index not in `0..segments-1` | `segment_out_of_range` |
| `unsupported_response` | 500 | Host response cannot be sealed (direct file serving) | `unsupported_response` |
| `rate_limited` | 429 | Handshake rate limit | `handshake_rate_limited` |
| `not_enabled` | 404 | Handshake requested while disabled | — |

All carry `server_time`.

### 11.2 Client codes (never sent by the server)

| Code | Meaning | Reported via |
| --- | --- | --- |
| `response_invalid` | Response could not be opened or does not match the request | 5.4 |
| `rid_mismatch` | Response answers another request | 5.4 |
| `response_window` | Response minute field ≠ key minute | 5.4 |
| `file_invalid` | Download blocks or descriptor failed | 5.4 |
| `handshake_signature` | Handshake failed 8.4 | 5.3 |
| `details_signature` | Statement failed 8.2 | 5.3 |
| `downgrade_attempt` | Unverified plain with pinned keys | 5.3 |
| `unavailable` | Local state `UNAVAILABLE` (no request sent) | — |

---

## 12. Incidents

### 12.1 Event model

The libraries do not store or notify. They emit an **incident event** to a host-provided listener:

```
{
  "type": "<incident type>",
  "severity": "critical" | "high" | "medium" | "low",
  "state": "raise" | "clear" | null,       // state incidents only
  "verified": true | false,                 // false for client-reported pre-login incidents
  "code": "<error code that caused it>",
  "http_status": 400,
  "context": {
    "ip": "...", "method": "POST", "path": "/api/v1/notes", "route": "<route name or null>",
    "session_id": "...", "user_id": "...", "minute": "29932594", "reason": "..."
  }
}
```

The context MUST NOT contain keys, tokens, nonces, payloads, decrypted bodies, file contents, query strings or handshake ids. `path` has no query.

### 12.2 Catalog

| Type | Severity | State | Source |
| --- | --- | --- | --- |
| `production_disable_attempt` | critical | no | Explicit false flag in production (4.4) |
| `misconfigured` | critical | yes | 4.5 |
| `replay_store_unavailable` | critical | yes | Nonce store errors; cleared on the next successful nonce registration |
| `route_signature_invalid` | high | no | `route_signature` |
| `route_signature_missing` | high | no | `route_signature_required` |
| `route_not_allowed` | high | no | `route_not_allowed` |
| `bff_client_mismatch` | high | no | `client_mismatch` |
| `replayed` | high | no | `replayed` |
| `handshake_invalid` | high | no | `handshake_invalid`, `handshake_expired` |
| `handshake_rate_limited` | high | no | `rate_limited` on the handshake endpoint |
| `unsupported_response` | high | no | `unsupported_response` |
| `client_response_invalid` | high | no | Session reports (5.4) |
| `handshake_signature` | high | no | Pre-login report, unverified |
| `details_signature` | high | no | Pre-login report, unverified |
| `downgrade_attempt` | high | no | Pre-login report, unverified |
| `decrypt_failed` | medium | no | `invalid_payload` |
| `route_mismatch` | medium | no | `route_mismatch`, `route_too_long`, `invalid_query` |
| `file_invalid` | medium | no | `file_invalid`, `file_manifest` |
| `plain_request` | medium | no | `plain_body`, `missing_proof`, `handshake_required` |
| `window_expired` | low | no | `window_expired` |
| `missing_key` | low | no | `missing_key` |
| `segment_out_of_range` | low | no | `segment_out_of_range` |
| `incident_state_unavailable` | medium | no | No private location for incident state could be used; the library falls back to per-process memory (12.3). Raised on each start-up that falls back (every request under PHP-FPM) |

State incidents are raised by every failing occurrence and cleared by the recovery signal; the host decides when a recovery is stable. The library emits `clear` only for `replay_store_unavailable`. Configuration is fixed for a process, so the library never emits `misconfigured`/`clear`: the host clears it, for example when a correctly configured process starts.

### 12.3 Recommended host handling (non-normative)

- Aggregate by type; keep at most one open incident per type; keep samples of at most 5 IPs, routes and users.
- Open an alert at: critical 1 occurrence, high 1, medium 10, low 50. Escalate: high at 100, medium at 1000. E-mail immediately on opening a critical incident.
- Quiet period of 60 min between repeated notifications of the same incident; close a state incident after 15 min stable; send a single "resolved" notice.
- Count occurrences in memory and flush periodically (e.g. 60 s) so a dead shared store does not prevent recording; notification of `replay_store_unavailable` MUST NOT depend on the nonce store.
- **Incident state location** (counters, open/clear marks kept outside the nonce store). Use the first usable candidate:
  1. an explicitly configured directory;
  2. `$XDG_RUNTIME_DIR/sealcomms`;
  3. `$HOME/.cache/sealcomms`;
  4. a directory in the system temp dir named `sealcomms-<uid>-<hex(HMAC-SHA256(key = K, msg = UTF8(uid || ":" || scope)))[0..24]>`, with `scope` an application identifier, so the name is not guessable by other local users. The reference core uses the raw transport secret as `K`; new implementations SHOULD use a label-derived key instead, `K = BLAKE2b-256(key = transport_secret, msg = ASCII("sealcomms-v1/incident-state"))` (the directory name is only a local convention, so both choices interoperate).

  A candidate is usable only if it is (or can be created as) a directory owned by the process user with mode `0700`, and is not a symlink. If none is usable, keep incident state in per-process memory and raise `incident_state_unavailable` on each server start-up that falls back (under PHP-FPM, which keeps no state between requests, that is effectively every request).
- Run an independent watchdog on the nonce store (ping every 30 s, open after two consecutive failures) and audit it (persistence enabled, eviction policy `noeviction`).

---

## 13. Deployment requirements

### 13.1 Transport

- TLS on every hop exposed to browsers. Sealcomms complements TLS: TLS protects the delivery of the JavaScript and pinned keys, and service workers require a secure context.
- Synchronized clocks (NTP) on API and BFF hosts.

### 13.2 Reverse proxy

- MUST remove `x-sealcomms-client`, `x-sealcomms-route` and `x-sealcomms-route-signature` from every browser request, on every virtual host that reaches a BFF or the API.
- MUST set `host` to the public host, `x-forwarded-host` to the public `host[:port]` the browser used, `x-forwarded-proto` to the browser's scheme, and overwrite `x-forwarded-for` with the peer address it saw.
- MUST NOT cache the details or handshake endpoints, and SHOULD NOT log `x-sealcomms-proof` or request bodies.
- MUST be listed in the API's (and each BFF's) trusted proxies, and MUST overwrite, not append to, any `x-forwarded-for` received from the internet.

### 13.3 Audience and trusted proxies

`audience` = lowercase host as seen by the browser, followed by `:port` only when the port is not the default for the scheme (80 for http, 443 for https). IPv6 literals keep their brackets. The server derives it from `host`, or from `x-forwarded-host` / `x-forwarded-proto` only when the immediate peer is in `SEALCOMMS_TRUSTED_PROXIES`. With an empty list nobody is trusted. The browser uses `location.host`. Behind a BFF, the BFF and the proxy in front of it must preserve the public host and port, and the BFF must be a trusted proxy of the API.

When `x-forwarded-host` or `x-forwarded-proto` holds a comma-separated list, the first entry is used.

**Client IP and rate key** (vectors: `vectors/client-ip.json`):

1. If the socket peer is not in `SEALCOMMS_TRUSTED_PROXIES`, or there is no `x-forwarded-for`, the client is the peer.
2. Otherwise walk `x-forwarded-for` from the right: skip entries in the trusted list; the first untrusted entry is the client. If an entry is not a valid IP address, stop and use the last valid address examined (the peer if none). If every entry is trusted, use the leftmost.
3. IPv4-mapped IPv6 addresses are treated as IPv4.
4. Rate key: the IPv4 address, or for IPv6 the /64 prefix written in RFC 5952 form followed by `/64` (e.g. `2001:db8:1:2::/64`). Every rate limit of this specification (handshakes, reports) uses the rate key.

The front proxy and every BFF in the path MUST be listed in `SEALCOMMS_TRUSTED_PROXIES`, or all clients share the proxy's rate key. The same holds one hop earlier: a BFF behind a reverse proxy MUST trust that proxy (section 10). Recommended: list exact addresses or the smallest CIDR of the proxy tier, never `0.0.0.0/0`.

### 13.4 Nonce store

- Shared by all API instances (reference: Redis), with persistence, eviction policy `noeviction` (evicted nonces would re-open replays), monitoring and high availability in production.
- **Dedicated**: its own Redis instance or database index and connection, never the application cache, session or queue store, so that clearing the application cache (`cache:clear`, `FLUSHDB` on the cache database) cannot erase nonces or handshakes. Production refuses a nonce store whose connection identity equals one of those stores (4.5).
- Health checks verify reachability and, where the server permits `CONFIG GET`, that `maxmemory-policy` is `noeviction`.
- Operations: atomic set-if-absent with TTL, put with TTL, atomic take (get-and-delete). Any error MUST surface as `replay_store_unavailable` (fail closed).

### 13.5 Secrets

- Keys and secrets are generated per environment, kept outside version control, and never logged.
- Rotation of the transport key changes `key_id`; this is a state change and ends existing sessions (8.6).
- Rotation of a BFF secret is done for one client at a time.

### 13.6 Signing key rotation

Rotating the signing key never ends sessions: clients accept any pinned key, and the signing key is not part of the transport state.

| Phase | Server configuration | Clients pin | Effect |
| --- | --- | --- | --- |
| 0. Steady | current = A | A | — |
| 1. Announce | current = A, next = B | A, B (new client build) | Server still signs with A. Old clients (A) and new clients (A, B) both verify. |
| 2. Promote | current = B, previous = A (public) | A, B | Server signs with B. Clients pinning B verify; `signing_key_id` changes; sessions continue. Clients that pin only A now refuse new handshakes and statements (they become `UNAVAILABLE` and cannot log in) until updated — phase 1 must last until all clients pin B. |
| 3. Retire | current = B | B (next client build) | A is removed from configuration and, later, from client pins. |

Both keys are valid for verification throughout phases 1–2 because clients pin both; only the current key signs. If A is believed compromised, skip the waiting time of phase 1 and remove A from client pins as soon as possible: a compromised pinned key can sign a forged plain statement or handshake until it is unpinned.

---

## 14. Security considerations

- **TLS is still required.** Without it an active attacker replaces the client code and pinned keys.
- **Page compromise.** XSS or a malicious extension with page access reads the binding key exactly as it reads the session token; Sealcomms does not defend against it.
- **Forward secrecy per login.** The server's handshake secret is single use and deleted on consumption. Compromise of the long-term transport or signing keys does not reveal past sessions. Compromise of a stored session binding reveals that session's traffic.
- **Pinning is what stops downgrade and handshake substitution.** Without pinned keys only passive observers are defeated; dev mode exists for local development and MUST NOT be used in production builds.
- **Clear error bodies are unauthenticated.** A BFF or proxy can forge them; the worst outcome is denial of service (e.g. a forged `missing_key` ends a session). Clients MUST NOT act on a clear body other than as described in 8.7–8.8, and MUST NOT accept clear non-error bodies.
- **Statement replay.** A captured `plain` statement is accepted for at most 5 minutes; a captured `secure` statement for 24 hours, which is harmless because the handshake is separately signed and fresh. Monotonic clock correction prevents an old `secure` statement from moving the clock backwards.
- **BFF compromise.** A compromised BFF that does not serve the client code cannot read or alter contents, but can drop or delay requests, and can re-route a captured request only to another mapping of its own allowlist, only for sessions bound to it, within one minute and once (nonce). A BFF that serves the client code is part of the trusted base unless 2.4 is applied.
- **Host observability.** Everything after the middleware sees plaintext: APM agents, error trackers, request loggers and debug tools of the host must be configured as for unencrypted traffic.
- **Direct API access.** By default, requests without route headers are checked against the API's own method and path, and the BFF signature is required only when route headers are present. Deployments that serve browsers only through BFFs SHOULD set `SEALCOMMS_REQUIRE_ROUTE_SIGNATURE = true`.
- **Nonce and prefix reuse** under the same key breaks XSalsa20-Poly1305. Always use a CSPRNG (`nacl.randomBytes`, `random_bytes`); never derive nonces from counters or time.
- **Constant-time comparisons** for MACs (`hash_equals`, `timingSafeEqual`). Ed25519 and secretbox verification are constant-time in the reference libraries.
- **Diagnostic window probing** costs up to `2 × (W - 1)` extra secretbox openings per failed request (18 with the default `W = 10`); host rate limiting and the incident thresholds bound the abuse, and `SEALCOMMS_SKEW_PROBE_MINUTES` can reduce or disable it.
- **Binding key at rest.** Wrapping (8.6.1) protects stored copies only; the key is in page memory while a session is active.
- **Memory hygiene.** Wipe ephemeral secrets, shared secrets and file keys after use where the platform allows it (best effort in JavaScript).
- **Logging.** Never log keys, tokens, nonces, payloads, decrypted content, handshake ids or proof headers, at any layer.
- **Metadata** (paths, queries, sizes, timing, status codes) remains visible to intermediaries.

---

## 15. Design decisions

Where the reference behaviour had an ambiguity or a wart, v1 chooses the following (one line each, with the reason):

1. **Minute id is the decimal Unix minute** — a composite date string with a repeated field is error-prone and locale-sensitive to implement.
2. **All derivations are keyed BLAKE2b with ASCII labels** (`sealcomms-v1/binding`, `/minute/`, `/file/`, `/handshake-store`) — domain separation between uses of the same key.
3. **One key-id rule (SHA-256, 16 hex) for transport and signing keys** — two different derivations for the same concept invited mistakes.
4. **Envelopes carry `"v"` and keep transport metadata (`segment`, `files`, `body`, `file`) out of `data`** — no reserved keys mixed into application input.
5. **`query` is always present and compared order-insensitively with duplicates kept** — binds parameters without depending on client serialization order.
6. **The response envelope includes the HTTP status and the client checks it** — otherwise an intermediary could turn a success into an error or vice versa.
7. **Details expose a single `state` string** — separate `enabled`/`required` booleans were redundant and could disagree.
8. **In `plain`/`misconfigured` statements, empty `key_id` and `public_key` are checked** — removes an unchecked degree of freedom in signed data.
9. **A protected route without a session answers `401 missing_key` from the middleware** — avoids client heuristics on the host guard's own 401 body.
10. **Mechanism errors use a namespaced clear body and an `x-sealcomms-error` header** — unambiguous detection independent of the host's response format.
11. **Handshake while disabled is `404 not_enabled`; rate limiting is `429 rate_limited` with its own incident type** — distinct codes instead of reusing unrelated ones.
12. **Any number of BFF clients, each with its own secret (≥ 32 bytes, pairwise distinct)** — the reference hard-coded two clients.
13. **Audience drops the port only when it is the scheme default** — dropping 80/443 regardless of scheme mismatched `location.host` on non-standard setups.
14. **Download `etag` must be stable across segments** — a random per-response tag made multi-segment downloads of generated content fail.
15. **Out-of-range numeric parameters make the server `misconfigured`** — silent fallbacks hide configuration errors (fail closed).
16. **The handshake secret is encrypted at rest with a key derived from the transport key** — keeps the core framework-agnostic and gives the static transport key a concrete role.
17. **Ed25519 secret keys are checked for seed/public consistency** — catches truncated or hand-edited keys at boot.
18. **Unsigned handshakes are accepted only in explicit client dev mode** — matches "no pins means development" without letting a production build silently skip verification.
19. **Sealed JSON responses carry `cache-control: no-store`** — previously only downloads and details did.
20. **Header names use the `x-sealcomms-` prefix; proof and descriptor headers are separate (`-proof`, `-envelope`)** — one header name meaning both request proof and response descriptor was confusing.
21. **Signed single-use URLs for media streaming are not part of the v1 core; they are planned as the optional extension `media-url` in v1.1, whose names are reserved (section 1)** — they rely on TLS only and on web-server specifics, so they get their own document.
22. **A BFF without a valid secret refuses sealed requests with `503 misconfigured`** — silently forwarding unsigned requests turns a configuration fault into confusing `route_mismatch` errors.
23. **Optional mandatory route signature (`SEALCOMMS_REQUIRE_ROUTE_SIGNATURE`, default off; `403 route_signature_required`, incident `route_signature_missing`)** — lets BFF-only deployments block direct API access without breaking direct clients elsewhere.
24. **Signing key rotation does not end sessions; the snapshot holds only `state` and `key_id`; the server publishes current, next and previous public keys** — rotating an identity key is routine maintenance, not a change of the transport state (13.6).
25. **The clock-skew probe is kept and configurable (`SEALCOMMS_SKEW_PROBE_MINUTES`, default 10)** — useful for clock correction, with a bounded and tunable cost.
26. **The browser wraps the binding key at rest with a non-extractable AES-GCM key in IndexedDB when available (`bindingStorage: auto`), falling back to plain storage** — WebCrypto has no XSalsa20-Poly1305 or BLAKE2b, so the binding key itself cannot be non-extractable without abandoning libsodium compatibility; wrapping is the hardening that keeps the protocol unchanged (8.6.1).
27. **Non-browser clients take pinned keys from build-time application configuration** — there is no secure run-time source for trust anchors (8.10).
28. **Default endpoint paths live under `/sealcomms/`, each configurable** — one predictable namespace, independent of the host's auth routes.
29. **Sealed JSON responses always travel as HTTP 200; the envelope status is authoritative** — HTTP forbids bodies on 204/205/304 and the wire status is unauthenticated; it also hides host statuses from intermediaries.
30. **Paths drop every trailing slash** — one normalization rule that both sides compute the same way.
31. **A `secure` server without a signing key publishes `signing_key_id: ""` and `signing_keys: []`** — keeps the field a string so dev-mode clients can reach `SECURE`.
32. **Unsigned answers need both no pins and `dev: true`** — the absence of pins alone is a configuration error in production builds.
33. **Clear mechanism errors have a closed shape** — clients can reject anything else without guessing which fields are additive.
34. **Carrier and envelope mismatches are typed errors** (`plain_body`, `file_manifest`), extra multipart text fields are dropped, a missing `segment` means 0 — removes undefined combinations.
35. **JSON-typed responses are never downloads** — an invalid JSON body is sealed as a JSON string instead of surprising the client with a segment.
36. **Previous good answers are kept per state** (verified secure up to the 24 h statement window, plain and dev at most 300 s) — matches the risk of each state.
37. **Clock correction from `signed_at` only for statements within 300 s of the local clock** — a replayed old statement can no longer skew the clock.
38. **The wrapping key is deleted on every session end** — the conservative reading; it costs one key generation per login.
39. **`loginRoutes` separates session-creating handshake routes** — storing a binding after a password reset would end in `missing_key`.
40. **A BFF answers undecodable sealed carriers with `400 invalid_payload` itself** — forwarding unsigned would surface as a confusing `route_mismatch`.
41. **Small operational rules** — report limits are integers ≥ 1, invalid trusted-proxy entries are ignored with a warning, invalid endpoint paths make the server `misconfigured`, `password_fields` apply at any depth, `SEALCOMMS_REQUIRE_SHARED_STORE` parses like the main flag, forwarded host/proto lists use their first entry, report endpoints have defined `422`/`429` bodies.

---

42. **The threat model is scoped to BFFs that do not serve the client code; pins are fixed at build time** — a BFF serving the page can replace it, so the guarantee needs build-time pins and integrity-protected delivery (2.4).
43. **One pattern language: `/`-patterns match only paths, others only names; `*` one segment, `**` many** — mixed matching let a name glob exclude an unrelated path.
44. **Nested sealed bodies are dropped** — the client accepts only a top-level `{"response": R}`; nesting allowed unsealed siblings and mixed statuses, and BFFs must forward bodies untouched anyway.
45. **Rate limits use the socket peer unless it is a trusted proxy, IPv6 by /64, plus a global handshake cap** — a spoofed `x-forwarded-for` or an IPv6 range could bypass per-IP limits and exhaust the store.
46. **The nonce store must be dedicated and `noeviction`, checked in production** — a shared cache can be flushed or evicted, silently reopening replays.
47. **Download `etag` is any stable opaque tag** — hashing whole files forced full reads before the first segment.
48. **Per-BFF-client route allowlist with correlated placeholders, and sessions bound to their BFF client** — one leaked secret could otherwise map any request onto any API route for any session.
49. **Query values keep their order per name** (stable sort by name) — sorting values allowed `a=1&a=2` to equal `a=2&a=1`, which last-value-wins frameworks read differently.
50. **Allowlisted response headers are sealed; wire headers are never shown to the application** — unauthenticated headers such as `location` could redirect the application.
51. **Published exclusions are signed; clients send plain only to routes in both lists** — a tampered client list could otherwise leak data in plain.
52. **Request and response minute keys are separated by direction** — prevents reflecting a sealed payload in the other direction.
53. **Replay TTL minimum 240 s** — the 180 s minimum equalled the window and left no margin for clock steps.
54. **Production unless the environment is exactly `local`, `testing` or `development`** — custom names (staging, qa) silently disabled production checks.
55. **The raw body carries its media type; the mechanism never parses it** — prevents a `text/plain` body being read as JSON input.
56. **Strict JSON: no duplicate keys, no lone surrogates, integer-only transport numbers** — parsers that differ on these could disagree on what was sealed.
57. **Upload/download parameters and exclusions are signed in the statement; HEAD is refused on protected routes** — unsigned parameters could be altered to break transfers, and HEAD answers cannot be verified.
58. **At most one `**` per pattern, linear head/tail matching, 2048-byte / 64-segment limits checked first, over-limit requests refused with `414 route_too_long`** — removes backtracking blow-up (ReDoS) and keeps an oversized path from slipping through as excluded.
59. **The handshake cap is shared fairly by prefix buckets (IPv4 /32, /24; IPv6 /64, /56, /48)** — one host or allocation can hold at most a fixed share of the global cap.
60. **Captures refuse `.`, `..`, encoded `/`, `\` or `.`, backslashes and control characters** — a capture must not change the path structure after decoding on the API side.
61. **Query names are restricted to a portable grammar (`400 invalid_query`)** — comparing after each framework's name rewriting is not portable, so names that frameworks rewrite are refused.
62. **Non-JSON bodies are always raw sealed bodies** — a `text/plain` string sent as JSON `data` would change its meaning on the server.
63. **A BFF without a trusted peer forwards its own peer address** — deleting `x-forwarded-for` silently made the API key every user on the BFF.
64. **File etags must change on any write (version id, digest, or inode + size + nanosecond ctime)** — mtime-based tags can stay equal across writes and mix segments of two versions.
65. **Patterns exclude control characters; published exclusions are checked against server exclusions when the path spaces match** — newlines would make the exclusion digest ambiguous, and a published exclusion the server does not honour would make clients send plain to a protected route (which the server refuses).
66. **Server-side clients send plain only for routes in a build-time copy of the published exclusions** — they cannot rely on a run-time answer they may not verify.
67. **JSON nesting is limited to 500 levels** — one portable limit below the default of common parsers.
68. **Form-encoded bodies are `data`; untyped strings must be strict JSON or are refused; raw bodies only for explicit non-JSON, non-form types** — no body is silently retyped.
69. **Query pairs are ordered stably by base name** — pairs that frameworks merge into one value (`a`, `a[]`, `a[x]`) must keep their relative order.
70. **IPv6 /48 share lowered to 10 %** — a single /48 allocation could otherwise hold a quarter of the handshake cap.
71. **Path limits apply to every request reaching the protected server (scoping to the API mount point recommended)** — the guard runs before routing.
72. **Packages depend on each other by commit SHA until registry publication with provenance** — tags can be moved.
73. **Published exclusions and server route lists are relative to the API mount path; client lists are relative to the `apiBase` path, and paths outside it never match** — the API cannot know BFF prefixes, and one base for both lists removes the mismatch between browser and SSR decisions.
74. **SSR clients forward the user's peer address** — otherwise all users of a server-side renderer share one rate key.
75. **`incident_state_unavailable` (medium) when incident state falls back to process memory, with a recommended private location order** — the fallback loses aggregation across processes and must be visible; predictable shared temp paths are avoided.
76. **BFF-internal trust markers are single-use and stripped upstream** — a reusable or forwarded marker would let a browser or the API side impersonate the BFF's own server routes.

## 16. Open questions

None at this revision.

---

## 17. Test vectors

All vectors are deterministic (fixed keys, nonces, prefixes and timestamps) and live in `vectors/`. Every file has `spec`, `file`, `construction` and `spec_section`.

| File | Construction |
| --- | --- |
| `key-ids.json` | Transport and signing key pairs and key ids (6.3) |
| `binding.json` | Shared secret and binding key from both sides (6.6) |
| `minute.json` | Minute ids and per-direction minute keys (6.7) |
| `handshake.json` | Handshake messages and signatures, default and custom port (6.4) |
| `details.json` | Full details answers and statements for `secure`, `plain`, `misconfigured` (5.1, 6.5) |
| `request-envelope.json` | JSON, proof, handshake, multipart, download and raw-body request payloads (6.8) |
| `response-envelope.json` | Success, error, empty and download-descriptor responses (6.9) |
| `file-blocks.json` | File keys and block streams: upload, empty file, two download segments, compact block size (9) |
| `bff-route.json` | Route strings and HMAC signatures for two clients (6.10) |
| `query.json` | Query normalization and equality, query-name grammar (7.3), path normalization (6.8) |
| `route-patterns.json` | Path and name pattern matching, invalid patterns, limits, pathological inputs, capture rules (4.6) |
| `client-ip.json` | Client IP derivation and rate keys (13.3) |
| `handshake-buckets.json` | Prefix bucket keys and limits for the handshake cap (5.2) |
| `negative.json` | Procedure checks with expected outcomes: tampering, windows and skew-probe settings, route and BFF failures (including the mandatory route signature), response binding, handshake and details decisions (including a promoted signing key), state changes against the session snapshot, segment bounds, manifest and carrier consistency, dev flag, unsigned `secure` server, HTTP 200 wire status, BFF allowlist and session client binding, plain-sending decision, direction separation, strict JSON, low-order points, block stream attacks |

Conventions: `*_hex` lowercase hex, `*_b64` standard base64, `timestamp`/`now` Unix seconds. Large block streams are given by SHA-256 plus the first block's head; the plaintext of a file case is `byte[i] = (i*31 + 7 + seed) & 0xff`. The compact case uses `block_size = 64` to exercise the primitive only; v1 traffic always uses 65536.

Tooling: `node tools/generate-vectors.mjs` writes the files (`--check` verifies they are current); `php tools/verify-vectors.php` re-derives and checks every vector independently with ext-sodium.
