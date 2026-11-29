# sealcomms-spec

Protocol specification and test vectors for **Sealcomms** (`sealcomms-v1`): end-to-end encrypted transport between a browser, an optional BFF (backend-for-frontend) and a PHP API, built on libsodium-compatible primitives (X25519, XSalsa20-Poly1305, Ed25519, BLAKE2b).

- [`SPEC.md`](SPEC.md) — the normative specification.
- [`vectors/`](vectors) — deterministic test vectors for every construction, plus negative cases.
- [`NOTES-for-implementers.md`](NOTES-for-implementers.md) — package split and extension points.

## Packages

| Package | Ships |
| --- | --- |
| npm `@santosalan/sealcomms-spec` | `SPEC.md`, `vectors/` |
| Composer `santosalan/sealcomms-spec` | `vectors/` (and the spec) |

Implementations load the vectors from the installed package in their own test suites.

## Regenerating and verifying the vectors

Requires Node 22 and PHP 8.2+ with ext-sodium.

```bash
npm install
node tools/generate-vectors.mjs           # writes vectors/*.json
node tools/generate-vectors.mjs --check   # fails if vectors/ is not what the generator produces
php tools/verify-vectors.php              # independent re-derivation of every vector
npm test                                  # both checks
```

## License

MIT, see [LICENSE](LICENSE).
