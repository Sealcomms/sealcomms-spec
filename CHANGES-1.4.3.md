# Changes in SPEC draft 1.4.3

This is a documentation-level patch. There are no wire changes and the vectors are unchanged (332).

1. **New incident type `incident_state_unavailable` (§12.2).** Severity medium; it is not a state incident. Raise it once per process when no private location for incident state is usable and the library falls back to per-process memory.
2. **Incident state location (§12.3, a non-normative recommendation).** Use the first usable candidate, where usable means a directory owned by the process user with mode `0700` that is not a symlink:
   1. the explicitly configured directory;
   2. `$XDG_RUNTIME_DIR/sealcomms`;
   3. `$HOME/.cache/sealcomms`;
   4. a directory in the temp dir named with an HMAC (keyed from the transport secret) over uid + scope.

   If none is usable, keep state in process memory and raise the new incident.
3. **BFF-internal trust markers (§10 item 8).** They must be single-use, unguessable per request, and stripped from every upstream request and every incoming browser request.

## Per package
- **php:** `FileIncidentStateStore` follows the location order above. On fallback it raises `incident_state_unavailable` and adds the type to the enum and catalog.
- **laravel:** expose the explicit directory option and document the order. No other change.
- **js:** none.
- **nuxt:** make any internal trust marker between Nuxt server routes and middleware single-use per request, strip it from all `$fetch`/proxy calls to the API and from incoming requests, and add a test for this.
