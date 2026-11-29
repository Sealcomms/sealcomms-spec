#!/usr/bin/env node
// Generates the sealcomms-v1 test vectors in ../vectors from fixed inputs.
// Usage: node tools/generate-vectors.mjs          write the files
//        node tools/generate-vectors.mjs --check  fail if the files on disk differ
import { readFileSync, writeFileSync, mkdirSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import nacl from 'tweetnacl';
import { blake2b } from '@noble/hashes/blake2.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { hmac } from '@noble/hashes/hmac.js';

const VERSION = 'sealcomms-v1';
const OUT = join(dirname(fileURLToPath(import.meta.url)), '..', 'vectors');
const CHECK = process.argv.includes('--check');

const enc = new TextEncoder();
const utf8 = (s) => enc.encode(s);
const hex = (b) => Buffer.from(b).toString('hex');
const unhex = (h) => new Uint8Array(Buffer.from(h, 'hex'));
const b64 = (b) => Buffer.from(b).toString('base64');
const unb64 = (s) => new Uint8Array(Buffer.from(s, 'base64'));
const b64url = (b) => Buffer.from(b).toString('base64url');
const concat = (...parts) => {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let o = 0;
  for (const p of parts) {
    out.set(p, o);
    o += p.length;
  }
  return out;
};

// Deterministic "random" bytes for the vectors only.
const det = (label, n) => blake2b(utf8(`sealcomms-vector/${label}`), { dkLen: n });
const pattern = (n, seed = 0) => {
  const out = new Uint8Array(n);
  for (let i = 0; i < n; i++) out[i] = (i * 31 + 7 + seed) & 0xff;
  return out;
};

// ---- protocol constructions (SPEC.md section 6) ----
const timeString = (t) => new Date(t * 1000).toISOString().replace(/\.\d{3}Z$/, 'Z');
const minuteId = (t) => String(Math.floor(t / 60));
const keyId = (pub) => hex(sha256(pub)).slice(0, 16);
const handshakeMessage = (id, pubB64, expiresAt, audience) =>
  `${VERSION}\nhandshake\n${id}\n${pubB64}\n${expiresAt}\n${audience}`;
const detailsMessage = (state, kid, pubB64, signedAt, audience, paramsStr, exclusions) =>
  `${VERSION}\ndetails\n${state}\n${kid}\n${pubB64}\n${signedAt}\n${audience}\n${paramsStr}\n${exclusions}`;
const PARAM_ORDER = ['block_size', 'segment_size', 'parallel_segments', 'window_minutes', 'nonce_bytes', 'replay_ttl'];
const paramsString = (p) => PARAM_ORDER.map((k) => `${k}=${p[k]}`).join(';');
const exclusionsDigest = (list) => {
  const sorted = [...new Set(list)].sort((a, b) => Buffer.compare(Buffer.from(a), Buffer.from(b)));
  return hex(sha256(utf8(sorted.join('\n')))).slice(0, 32);
};
const sign = (msg, secret) => b64(nacl.sign.detached(utf8(msg), secret));
const sharedSecret = (sk, pk) => nacl.scalarMult(sk, pk);
const bindingKey = (shared, clientPub, serverPub) =>
  blake2b(concat(utf8(`${VERSION}/binding`), clientPub, serverPub), { key: shared, dkLen: 32 });
// dir is "req" (browser to API) or "res" (API to browser).
const minuteKey = (binding, minute, dir) => {
  if (dir !== 'req' && dir !== 'res') throw new Error('direction');
  return blake2b(utf8(`${VERSION}/minute/${dir}/${minute}`), { key: binding, dkLen: 32 });
};
const fileKey = (mk, prefix) => blake2b(concat(utf8(`${VERSION}/file/`), prefix), { key: mk, dkLen: 32 });
const sealPayload = (plain, key, nonce) => b64(concat(nonce, nacl.secretbox(plain, nonce, key)));
const blockNonce = (prefix, index) => {
  const n = new Uint8Array(24);
  n.set(prefix, 0);
  new DataView(n.buffer).setBigUint64(16, BigInt(index), false);
  return n;
};
const sealBlocks = (key, prefix, data, firstBlock, blockSize, final) => {
  const blocks = [];
  let offset = 0;
  let index = firstBlock;
  do {
    const chunk = data.subarray(offset, Math.min(offset + blockSize, data.length));
    offset += chunk.length;
    const last = final && offset >= data.length;
    blocks.push(nacl.secretbox(concat(new Uint8Array([last ? 1 : 0]), chunk), blockNonce(prefix, index++), key));
  } while (offset < data.length);
  return blocks;
};
const routeString = (client, route, method, apiPath, minute, nonceB64) =>
  `${client}\n${route}\n${method.toUpperCase()} ${apiPath}\n${minute}\n${nonceB64}`;
const routeSignature = (secret, str) => b64(hmac(sha256, utf8(secret), utf8(str)));

const J = (v) => JSON.stringify(v);
const requestEnvelope = ({ method, path, query, minute, segment, files, body, dataJson }) =>
  '{"v":' + J(VERSION) +
  ',"method":' + J(method) +
  ',"path":' + J(path) +
  ',"query":' + J(query) +
  ',"minute":' + J(minute) +
  (segment !== undefined ? ',"segment":' + J(segment) : '') +
  (files !== undefined ? ',"files":' + filesJson(files) : '') +
  (body !== undefined ? ',"body":' + bodyJson(body) : '') +
  ',"data":' + dataJson + '}';
const filesJson = (files) =>
  '{' +
  Object.entries(files)
    .map(([part, f]) =>
      J(part) + ':{"field":' + J(f.field) + ',"name":' + J(f.name) + ',"type":' + J(f.type) +
      ',"size":' + J(f.size) + ',"prefix":' + J(f.prefix) + ',"block_size":' + J(f.block_size) + '}')
    .join(',') +
  '}';
const bodyJson = (b) => '{"prefix":' + J(b.prefix) + ',"block_size":' + J(b.block_size) + ',"size":' + J(b.size) + ',"type":' + J(b.type) + '}';
const headersJson = (h) =>
  '{' + Object.keys(h).sort().map((k) => J(k) + ':' + J(h[k])).join(',') + '}';
const descriptorJson = (d) =>
  '{"name":' + J(d.name) + ',"type":' + J(d.type) + ',"size":' + J(d.size) + ',"segment":' + J(d.segment) +
  ',"segments":' + J(d.segments) + ',"segment_size":' + J(d.segment_size) + ',"first_block":' + J(d.first_block) +
  ',"block_size":' + J(d.block_size) + ',"prefix":' + J(d.prefix) + ',"etag":' + J(d.etag) + '}';
const responseEnvelope = ({ rid, method, path, minute, status, headers = {}, file, dataJson }) =>
  '{"v":' + J(VERSION) +
  ',"rid":' + J(rid) +
  ',"method":' + J(method) +
  ',"path":' + J(path) +
  ',"minute":' + J(minute) +
  ',"status":' + J(status) +
  ',"headers":' + headersJson(headers) +
  (file !== undefined ? ',"file":' + descriptorJson(file) : '') +
  ',"data":' + dataJson + '}';

// ---- fixed inputs ----
const T0 = Date.UTC(2026, 10, 29, 12, 34, 56) / 1000;
const AUDIENCE = 'app.example.test';

const transportSecret = det('transport-key', 32);
const transportPublic = nacl.scalarMult.base(transportSecret);
const signingCurrent = nacl.sign.keyPair.fromSeed(det('signing-current', 32));
const signingNext = nacl.sign.keyPair.fromSeed(det('signing-next', 32));
const signingRogue = nacl.sign.keyPair.fromSeed(det('signing-rogue', 32));

const clientSecret = det('client-ephemeral', 32);
const clientPublic = nacl.scalarMult.base(clientSecret);
const serverEphSecret = det('server-ephemeral', 32);
const serverEphPublic = nacl.scalarMult.base(serverEphSecret);
const shared = sharedSecret(clientSecret, serverEphPublic);
const binding = bindingKey(shared, clientPublic, serverEphPublic);
const otherBinding = det('other-binding', 32);

const handshakeId = b64url(det('handshake-id', 32));

const files = {};
const add = (name, content) => (files[name] = content);
const kp = (pair) => ({
  seed_hex: hex(pair.secretKey.subarray(0, 32)),
  secret_key_b64: b64(pair.secretKey),
  public_key_b64: b64(pair.publicKey),
  key_id: keyId(pair.publicKey)
});

// ---- key ids ----
add('key-ids.json', {
  construction: 'key_id = lowercase hex of the first 8 bytes of SHA-256(raw 32-byte public key)',
  spec_section: '6.3',
  cases: [
    {
      name: 'transport_key',
      kind: 'x25519',
      secret_key_b64: b64(transportSecret),
      public_key_b64: b64(transportPublic),
      key_id: keyId(transportPublic)
    },
    { name: 'signing_current', kind: 'ed25519', ...kp(signingCurrent) },
    { name: 'signing_next', kind: 'ed25519', ...kp(signingNext) },
    { name: 'signing_rogue_not_pinned', kind: 'ed25519', ...kp(signingRogue) }
  ]
});

// ---- binding key ----
add('binding.json', {
  construction: 'shared = X25519(sk, pk); binding = BLAKE2b-256(key=shared, msg="sealcomms-v1/binding" || client_public || server_ephemeral_public)',
  spec_section: '6.6',
  cases: [
    {
      name: 'login_binding',
      client_secret_hex: hex(clientSecret),
      client_public_b64: b64(clientPublic),
      server_ephemeral_secret_hex: hex(serverEphSecret),
      server_ephemeral_public_b64: b64(serverEphPublic),
      shared_hex: hex(shared),
      binding_hex: hex(binding)
    }
  ]
});

// ---- minute ids and minute keys ----
const minuteCases = [T0, T0 - 60, T0 + 60, Date.UTC(2026, 0, 1, 0, 0, 0) / 1000, Date.UTC(2026, 0, 1, 0, 0, 59) / 1000].map((t) => ({
  timestamp: t,
  time: timeString(t),
  minute: minuteId(t),
  request_minute_key_hex: hex(minuteKey(binding, minuteId(t), 'req')),
  response_minute_key_hex: hex(minuteKey(binding, minuteId(t), 'res'))
}));
add('minute.json', {
  construction: 'minute = decimal floor(unix_seconds / 60); minute_key = BLAKE2b-256(key=binding, msg="sealcomms-v1/minute/" || dir || "/" || minute), dir = "req" | "res"',
  spec_section: '6.7',
  binding_hex: hex(binding),
  cases: minuteCases
});

// ---- handshake ----
const handshakeCase = (name, audience, expiresAt) => {
  const msg = handshakeMessage(handshakeId, b64(serverEphPublic), timeString(expiresAt), audience);
  return {
    name,
    signing_secret_key_b64: b64(signingCurrent.secretKey),
    handshake: {
      id: handshakeId,
      public_key: b64(serverEphPublic),
      expires_at: timeString(expiresAt),
      signing_key_id: keyId(signingCurrent.publicKey),
      signature: sign(msg, signingCurrent.secretKey)
    },
    audience,
    message: msg,
    message_hex: hex(utf8(msg))
  };
};
const hsMain = handshakeCase('handshake_default_port', AUDIENCE, T0 + 120);
const hsPort = handshakeCase('handshake_custom_port', 'app.example.test:8443', T0 + 120);
add('handshake.json', {
  construction: 'Ed25519 detached signature over "sealcomms-v1\\nhandshake\\n{id}\\n{public_key}\\n{expires_at}\\n{audience}"',
  spec_section: '6.4',
  issued_at: timeString(T0),
  cases: [hsMain, hsPort]
});

// ---- details ----
const params = { block_size: 65536, segment_size: 4194304, parallel_segments: 2, window_minutes: 1, nonce_bytes: 24, replay_ttl: 240 };
const EXCLUDED = ['/api/v1/public/**', '/api/v1/webhooks/*'];
const statementFor = (state, signedAt, audience, signer = signingCurrent, over = {}) => {
  const kid = state === 'secure' ? keyId(transportPublic) : '';
  const pub = state === 'secure' ? b64(transportPublic) : '';
  const ps = over.params ?? (state === 'secure' ? paramsString(params) : '');
  const ex = over.exclusions ?? (state === 'secure' ? exclusionsDigest(EXCLUDED) : '');
  const msg = detailsMessage(state, kid, pub, timeString(signedAt), audience, ps, ex);
  return {
    message: msg,
    statement: {
      state,
      key_id: kid,
      public_key: pub,
      signed_at: timeString(signedAt),
      audience,
      params: ps,
      exclusions: ex,
      signing_key_id: keyId(signer.publicKey),
      signature: sign(msg, signer.secretKey)
    }
  };
};
const detailsBody = (state, statement, at = T0, signer = signingCurrent) => {
  const base = { version: VERSION, state, server_time: timeString(at) };
  if (state === 'secure') {
    Object.assign(base, {
      key_id: keyId(transportPublic),
      public_key: b64(transportPublic),
      signing_key_id: keyId(signer.publicKey),
      signing_keys: signer === signingCurrent
        ? [b64(signingCurrent.publicKey), b64(signingNext.publicKey)]
        : [b64(signer.publicKey), b64(signingCurrent.publicKey)],
      params,
      excluded_routes: EXCLUDED
    });
  }
  if (statement !== undefined) base.statement = statement;
  return { sealcomms: base };
};
const detailsCases = ['secure', 'plain', 'misconfigured'].map((state) => {
  const s = statementFor(state, T0, AUDIENCE);
  return {
    name: `details_${state}`,
    signing_secret_key_b64: b64(signingCurrent.secretKey),
    audience: AUDIENCE,
    message: s.message,
    message_hex: hex(utf8(s.message)),
    response: detailsBody(state, s.statement)
  };
});
add('details.json', {
  construction: 'Ed25519 detached signature over "sealcomms-v1\\ndetails\\n{state}\\n{key_id}\\n{public_key}\\n{signed_at}\\n{audience}\\n{params}\\n{exclusions}"',
  params_order: PARAM_ORDER,
  spec_section: '6.5',
  cases: detailsCases
});

// ---- request envelopes ----
const prefixUpload = det('upload-prefix', 16);
const uploadFile = pattern(100);
const requestCase = (name, carrier, spec) => {
  const minute = minuteId(spec.timestamp);
  const mk = minuteKey(spec.binding ?? binding, minute, 'req');
  const nonce = det(`nonce/${name}`, 24);
  const plaintext = requestEnvelope({ ...spec, minute });
  return {
    name,
    carrier,
    binding_hex: hex(spec.binding ?? binding),
    timestamp: spec.timestamp,
    minute,
    minute_key_hex: hex(mk),
    nonce_b64: b64(nonce),
    method: spec.method,
    path: spec.path,
    query: spec.query,
    ...(spec.segment !== undefined ? { segment: spec.segment } : {}),
    ...(spec.files !== undefined ? { files: spec.files } : {}),
    ...(spec.body !== undefined ? { body: spec.body } : {}),
    data_json: spec.dataJson,
    plaintext,
    payload: sealPayload(utf8(plaintext), mk, nonce)
  };
};
const reqPost = requestCase('post_json', 'json_body', {
  timestamp: T0,
  method: 'POST',
  path: '/api/v1/notes',
  query: '',
  dataJson: J({ title: 'Café crème – naïve', tags: ['a/b', 'c'], amount: 12.5, empty: '', none: null })
});
const reqGet = requestCase('get_with_query', 'proof_header', {
  timestamp: T0,
  method: 'GET',
  path: '/api/v1/notes',
  query: 'page=2&sort=-created_at&filter%5Bstatus%5D=open',
  dataJson: 'null'
});
const reqLogin = requestCase('login_handshake', 'json_body_handshake', {
  timestamp: T0,
  method: 'POST',
  path: '/api/v1/auth/login',
  query: '',
  dataJson: J({ email: 'user@example.test', password: ' secret with spaces ' })
});
const reqUpload = requestCase('multipart_upload', 'multipart', {
  timestamp: T0,
  method: 'POST',
  path: '/api/v1/notes/7/attachments',
  query: '',
  files: {
    f0: { field: 'attachments[]', name: 'résumé.pdf', type: 'application/pdf', size: uploadFile.length, prefix: b64(prefixUpload), block_size: 65536 }
  },
  dataJson: J({ description: 'Attachment' })
});
const reqSegment = requestCase('download_segment_1', 'proof_header', {
  timestamp: T0,
  method: 'GET',
  path: '/api/v1/notes/7/attachments/3',
  query: '',
  segment: 1,
  dataJson: 'null'
});
const prefixBody = det('raw-body-prefix', 16);
const reqRawBody = requestCase('raw_body_upload', 'proof_header_raw_body', {
  timestamp: T0,
  method: 'PUT',
  path: '/api/v1/notes/7/content',
  query: '',
  body: { prefix: b64(prefixBody), block_size: 65536, size: 100, type: 'text/plain;charset=utf-8' },
  dataJson: J({ mode: 'replace' })
});
const handshakeBody = { handshake: { id: handshakeId, public_key: b64(clientPublic) }, request: reqLogin.payload };
reqLogin.http_body = handshakeBody;
add('request-envelope.json', {
  construction: 'payload = base64(nonce[24] || XSalsa20-Poly1305(minute_key, nonce, request_envelope_json))',
  spec_section: '6.8',
  cases: [reqPost, reqGet, reqLogin, reqUpload, reqSegment, reqRawBody]
});

// ---- response envelopes ----
const responseCase = (name, request, spec) => {
  const t = spec.timestamp ?? T0;
  const minute = minuteId(t);
  const mk = minuteKey(binding, minute, 'res');
  const nonce = det(`response-nonce/${name}`, 24);
  const plaintext = responseEnvelope({ rid: request.nonce_b64, method: request.method, path: request.path, minute, ...spec });
  return {
    name,
    binding_hex: hex(binding),
    request_nonce_b64: request.nonce_b64,
    request_method: request.method,
    request_path: request.path,
    timestamp: t,
    minute,
    minute_key_hex: hex(mk),
    nonce_b64: b64(nonce),
    status: spec.status,
    headers: spec.headers ?? {},
    ...(spec.file !== undefined ? { file: spec.file } : {}),
    data_json: spec.dataJson,
    plaintext,
    payload: sealPayload(utf8(plaintext), mk, nonce)
  };
};
const resOk = responseCase('post_json_201', reqPost, { status: 201, timestamp: T0 + 1, headers: { location: '/api/v1/notes/7', 'x-total-count': '1' }, dataJson: J({ id: 7, title: 'Café crème – naïve' }) });
const resErr = responseCase('get_422', reqGet, { status: 422, timestamp: T0 + 1, dataJson: J({ errors: { page: ['invalid'] } }) });
const resEmpty = responseCase('empty_body_204', reqPost, { status: 204, timestamp: T0 + 1, dataJson: 'null' });

// ---- file blocks ----
const DL_SEGMENT = 1048576;
const dlSize = DL_SEGMENT + 70000;
const dlFile = pattern(dlSize, 3);
const dlPrefix = det('download-prefix-1', 16);
const dlRes = responseCase('download_segment_1_descriptor', reqSegment, {
  status: 200,
  timestamp: T0 + 1,
  file: {
    name: 'résumé final.pdf',
    type: 'application/pdf',
    size: dlSize,
    segment: 1,
    segments: 2,
    segment_size: DL_SEGMENT,
    first_block: DL_SEGMENT / 65536,
    block_size: 65536,
    prefix: b64(dlPrefix),
    etag: '5f0c0d6e9a7b4c3d2e1f00112233aabb'
  },
  dataJson: 'null'
});
add('response-envelope.json', {
  construction: 'payload = base64(nonce[24] || XSalsa20-Poly1305(minute_key, nonce, response_envelope_json)); rid = base64 of the request nonce',
  spec_section: '6.9',
  cases: [resOk, resErr, resEmpty, dlRes]
});

const blockCase = (name, spec) => {
  const key = fileKey(unhex(spec.minute_key_hex), spec.prefix);
  const blocks = sealBlocks(key, spec.prefix, spec.data, spec.first_block, spec.block_size, spec.final);
  const wire = concat(...blocks);
  const small = wire.length <= 4096;
  return {
    name,
    purpose: spec.purpose,
    minute_key_hex: spec.minute_key_hex,
    prefix_b64: b64(spec.prefix),
    file_key_hex: hex(key),
    block_size: spec.block_size,
    first_block: spec.first_block,
    final: spec.final,
    plaintext: spec.plaintextSpec,
    plaintext_sha256: hex(sha256(spec.data)),
    plain_length: spec.data.length,
    block_count: blocks.length,
    wire_length: wire.length,
    first_block_nonce_hex: hex(blockNonce(spec.prefix, spec.first_block)),
    ...(small ? { wire_hex: hex(wire) } : {
          first_wire_block_head_hex: hex(blocks[0].subarray(0, 48)),
          first_wire_block_sha256: hex(sha256(blocks[0])),
          last_wire_block_sha256: hex(sha256(blocks[blocks.length - 1]))
        }),
    wire_sha256: hex(sha256(wire)),
    _wire: wire
  };
};
const smallPrefix = det('small-prefix', 16);
const fileCases = [
  blockCase('upload_100_bytes', {
    purpose: 'multipart_upload part f0 of request case multipart_upload',
    minute_key_hex: reqUpload.minute_key_hex,
    prefix: prefixUpload,
    data: uploadFile,
    first_block: 0,
    block_size: 65536,
    final: true,
    plaintextSpec: { pattern: 'byte[i] = (i*31 + 7 + seed) & 0xff', length: 100, seed: 0 }
  }),
  blockCase('empty_file', {
    purpose: 'an empty file is one final block with no data',
    minute_key_hex: reqUpload.minute_key_hex,
    prefix: smallPrefix,
    data: new Uint8Array(0),
    first_block: 0,
    block_size: 65536,
    final: true,
    plaintextSpec: { pattern: 'empty', length: 0, seed: 0 }
  }),
  blockCase('download_segment_0', {
    purpose: 'segment 0 of a 2-segment download (not final, 16 full blocks)',
    minute_key_hex: dlRes.minute_key_hex,
    prefix: det('download-prefix-0', 16),
    data: dlFile.subarray(0, DL_SEGMENT),
    first_block: 0,
    block_size: 65536,
    final: false,
    plaintextSpec: { pattern: 'byte[i] = (i*31 + 7 + seed) & 0xff', length: dlSize, seed: 3, range: [0, DL_SEGMENT] }
  }),
  blockCase('download_segment_1', {
    purpose: 'segment 1 (final) of the same download; descriptor in response case download_segment_1_descriptor',
    minute_key_hex: dlRes.minute_key_hex,
    prefix: dlPrefix,
    data: dlFile.subarray(DL_SEGMENT),
    first_block: DL_SEGMENT / 65536,
    block_size: 65536,
    final: true,
    plaintextSpec: { pattern: 'byte[i] = (i*31 + 7 + seed) & 0xff', length: dlSize, seed: 3, range: [DL_SEGMENT, dlSize] }
  }),
  blockCase('compact_block_size_64', {
    purpose: 'primitive check with block_size 64 (v1 traffic always uses 65536); 150 bytes = 3 blocks',
    minute_key_hex: reqUpload.minute_key_hex,
    prefix: smallPrefix,
    data: pattern(150, 9),
    first_block: 5,
    block_size: 64,
    final: true,
    plaintextSpec: { pattern: 'byte[i] = (i*31 + 7 + seed) & 0xff', length: 150, seed: 9 }
  })
];
const compact = fileCases[4];
add(
  'file-blocks.json',
  {
    construction:
      'file_key = BLAKE2b-256(key=minute_key, msg="sealcomms-v1/file/" || prefix[16]); block_i = XSalsa20-Poly1305(file_key, prefix || u64be(i), flag || data)',
    spec_section: '9',
    cases: fileCases.map(({ _wire, ...rest }) => rest)
  }
);

// ---- BFF route signatures ----
const bffSecrets = {
  web: 'web-bff-secret-0123456789abcdef-0123456789',
  admin: 'admin-bff-secret-fedcba9876543210-98765432'
};
const bffCase = (name, client, route, method, apiPath, t, nonceB64) => {
  const str = routeString(client, route, method, apiPath, minuteId(t), nonceB64);
  return {
    name,
    client,
    secret: bffSecrets[client],
    route,
    api_method: method,
    api_path: apiPath,
    timestamp: t,
    minute: minuteId(t),
    nonce_b64: nonceB64,
    string_to_sign: str,
    signature: routeSignature(bffSecrets[client], str)
  };
};
const bffWeb = bffCase('web_put_via_post', 'web', 'POST /bff/notes/7', 'put', '/api/v1/notes/7', T0, reqPost.nonce_b64);
const bffAdmin = bffCase('admin_get', 'admin', 'GET /admin/notes', 'GET', '/api/v1/notes', T0, reqGet.nonce_b64);
add('bff-route.json', {
  construction: 'signature = base64(HMAC-SHA256(secret, client "\\n" route "\\n" UPPER(method) " " api_path "\\n" minute "\\n" nonce_b64))',
  spec_section: '6.10',
  secrets: bffSecrets,
  cases: [bffWeb, bffAdmin]
});

// ---- query normalization ----
add('query.json', {
  construction: 'query: split on "&", drop empty parts, split at first "=", "+" -> space, percent-decode bytes, stable sort by base name bytes (the part before the first "["), keeping the original order of pairs sharing a base; path: strip every trailing "/" (an all-slash path becomes "/")',
  spec_section: '7.3',
  cases: [
    { name: 'empty', query: '', normalized: [] },
    { name: 'order_insensitive', query: 'b=2&a=1', normalized: [['a', '1'], ['b', '2']] },
    { name: 'duplicates_keep_order', query: 'tag=x&tag=a', normalized: [['tag', 'x'], ['tag', 'a']] },
    { name: 'stable_sort_by_name_only', query: 'b=1&a=2&b=0&a=1', normalized: [['a', '2'], ['a', '1'], ['b', '1'], ['b', '0']] },
    { name: 'stable_sort_by_base_name', query: 'b=1&a[x]=1&a=2&a[]=3', normalized: [['a[x]', '1'], ['a', '2'], ['a[]', '3'], ['b', '1']] },
    { name: 'brackets_encoded', query: 'filter%5Bstatus%5D=open', normalized: [['filter[status]', 'open']] },
    { name: 'plus_is_space', query: 'q=a+b%20c', normalized: [['q', 'a b c']] },
    { name: 'flag_without_value', query: 'debug&x=', normalized: [['debug', ''], ['x', '']] },
    { name: 'empty_parts_dropped', query: '&&a=1&', normalized: [['a', '1']] },
    { name: 'invalid_escape_literal', query: 'p=%zz%4', normalized: [['p', '%zz%4']] },
    { name: 'value_with_equals', query: 'k=a=b', normalized: [['k', 'a=b']] }
  ],
  names: [
    { query: 'page=2&sort=-created_at', valid: true },
    { query: 'filter%5Bstatus%5D=open', valid: true },
    { query: 'filter[status]=open&tags[]=a&tags[]=b', valid: true },
    { query: 'a[b][c]=1&a[]=2', valid: true },
    { query: 'debug', valid: true },
    { query: 'user_id=1', valid: true },
    { query: 'a.b=1', valid: false },
    { query: 'a%2Eb=1', valid: false },
    { query: 'a+b=1', valid: false },
    { query: 'a%20b=1', valid: false },
    { query: 'a[b=1', valid: false },
    { query: 'a]=1', valid: false },
    { query: 'a[b]c=1', valid: false },
    { query: 'a[b][=1', valid: false },
    { query: '[a]=1', valid: false },
    { query: '=1', valid: false },
    { query: 'a[x.y]=1', valid: false },
    { query: 'a%00=1', valid: false }
  ],
  paths: [
    { path: '/', normalized: '/' },
    { path: '/api/v1/notes', normalized: '/api/v1/notes' },
    { path: '/api/v1/notes/', normalized: '/api/v1/notes' },
    { path: '/api/v1/notes//', normalized: '/api/v1/notes' },
    { path: '//', normalized: '/' },
    { path: '/a%2Fb/C/', normalized: '/a%2Fb/C' },
    { path: '/a//b', normalized: '/a//b' }
  ],
  equal: [
    { a: 'b=2&a=1', b: 'a=1&b=2', equal: true },
    { a: 'a=1', b: 'a=1&a=1', equal: false },
    { a: 'q=a+b', b: 'q=a%20b', equal: true },
    { a: 'a=1', b: 'a=2', equal: false },
    { a: 'a=1&a=2', b: 'a=2&a=1', equal: false },
    { a: 'b=1&a=1&a=2', b: 'a=1&b=1&a=2', equal: true },
    { a: 'x[]=1&x[]=2', b: 'x%5B%5D=1&x%5B%5D=2', equal: true },
    { a: 'a=1&a[]=2', b: 'a[]=2&a=1', equal: false },
    { a: 'r[0]=admin&r[]=user', b: 'r[]=user&r[0]=admin', equal: false },
    { a: 'a[x]=1&a=2', b: 'a=2&a[x]=1', equal: false },
    { a: 'b=1&a[x]=1&a=2', b: 'a[x]=1&a=2&b=1', equal: true }
  ]
});

// ---- route patterns ----
const rp = (pattern, subject_type, subject, match) => ({ pattern, subject_type, subject, match });
add('route-patterns.json', {
  construction: 'pattern starting with "/" = path glob (matches paths only); otherwise route-name glob (matches names only). Segments split on "/" (paths) or "." (names); "*" = exactly one non-empty segment, "**" = zero or more segments, "{name}" = one non-empty segment captured; other segments literal',
  spec_section: '4.6',
  cases: [
    rp('/api/v1/public/**', 'path', '/api/v1/public/links', true),
    rp('/api/v1/public/**', 'path', '/api/v1/public', true),
    rp('/api/v1/public/**', 'path', '/api/v1/publicity', false),
    rp('/api/v1/webhooks/*', 'path', '/api/v1/webhooks/stripe', true),
    rp('/api/v1/webhooks/*', 'path', '/api/v1/webhooks/stripe/retry', false),
    rp('/api/v1/webhooks/*', 'path', '/api/v1/webhooks', false),
    rp('/api/*/notes', 'path', '/api/v1/notes', true),
    rp('/api/**/notes', 'path', '/api/notes', true),
    rp('/api/**/notes', 'path', '/api/v1/x/notes', true),
    rp('/api/v1/notes', 'path', '/api/v1/Notes', false),
    rp('/', 'path', '/', true),
    rp('/**', 'path', '/anything/at/all', true),
    rp('auth.login', 'name', 'auth.login', true),
    rp('auth.*', 'name', 'auth.login', true),
    rp('auth.*', 'name', 'auth.password.reset', false),
    rp('auth.**', 'name', 'auth.password.reset', true),
    rp('auth.*', 'path', '/auth/login', false),
    rp('/auth/*', 'name', 'auth.login', false),
    rp('public.*', 'name', 'public', false)
  ],
  invalid: ['/api/v1/note*', '/api/**x/a', 'auth.lo*in', '', '/api/{}/x', '/api/{id}/{id}', '/a/**/b/**', 'auth.**.x.**', '/a\u0001b', '/a\nb', '/' + 'x/'.repeat(64) + 'y'],
  limits: [
    { name: 'path_2048_bytes_ok', subject_type: 'path', subject: '/' + 'a'.repeat(2047), expect: 'ok' },
    { name: 'path_2049_bytes', subject_type: 'path', subject: '/' + 'a'.repeat(2048), expect: 'route_too_long' },
    { name: 'path_64_segments_ok', subject_type: 'path', subject: '/s'.repeat(64), expect: 'ok' },
    { name: 'path_65_segments', subject_type: 'path', subject: '/s'.repeat(65), expect: 'route_too_long' },
    { name: 'name_256_bytes_ok', subject_type: 'name', subject: 'n'.repeat(256), expect: 'ok' },
    { name: 'name_257_bytes', subject_type: 'name', subject: 'n'.repeat(257), expect: 'route_too_long' },
    { name: 'name_65_segments', subject_type: 'name', subject: Array(65).fill('n').join('.'), expect: 'route_too_long' }
  ],
  pathological: [
    { pattern: '/a/**/b', subject_type: 'path', subject: '/a' + '/a'.repeat(62) + '/c', match: false },
    { pattern: '/**/a/a/a/a/b', subject_type: 'path', subject: '/a'.repeat(64), match: false },
    { pattern: '/a/a/**/a/a', subject_type: 'path', subject: '/a'.repeat(64), match: true }
  ],
  captures: [
    { value: '7', valid: true },
    { value: 'report-2026.pdf', valid: true },
    { value: '%41bc', valid: true },
    { value: '.', valid: false },
    { value: '..', valid: false },
    { value: '%2e%2e', valid: false },
    { value: 'a%2Fb', valid: false },
    { value: 'a%2fb', valid: false },
    { value: 'a%5Cb', valid: false },
    { value: 'a%2Eb', valid: false },
    { value: 'a\\b', valid: false },
    { value: 'a\u0000b', valid: false },
    { value: 'a\u007fb', valid: false }
  ]
});

// ---- handshake buckets (5.2) ----
add('handshake-buckets.json', {
  construction: 'bucket keys per prefix; limit = max(1, floor(cap * share / 100)); default shares: v4 /32 2, /24 10; v6 /64 2, /56 10, /48 10',
  spec_section: '5.2',
  cap: 10000,
  shares: { v4: { 32: 2, 24: 10 }, v6: { 64: 2, 56: 10, 48: 10 } },
  limits: { v4: { 32: 200, 24: 1000 }, v6: { 64: 200, 56: 1000, 48: 1000 } },
  cases: [
    { ip: '203.0.113.9', buckets: ['v4/32:203.0.113.9', 'v4/24:203.0.113.0'] },
    { ip: '::ffff:203.0.113.9', buckets: ['v4/32:203.0.113.9', 'v4/24:203.0.113.0'] },
    { ip: '2001:db8:1:2:aaaa::1', buckets: ['v6/64:2001:db8:1:2::', 'v6/56:2001:db8:1::', 'v6/48:2001:db8:1::'] },
    { ip: '2001:db8:1:2ff::1', buckets: ['v6/64:2001:db8:1:2ff::', 'v6/56:2001:db8:1:200::', 'v6/48:2001:db8:1::'] },
    { ip: '2001:db8:abcd:12ab::9', buckets: ['v6/64:2001:db8:abcd:12ab::', 'v6/56:2001:db8:abcd:1200::', 'v6/48:2001:db8:abcd::'] }
  ]
});

// ---- client IP and rate keys ----
const cip = (name, peer, trusted, xff, client_ip, rate_key) => ({ name, peer, trusted_proxies: trusted, x_forwarded_for: xff, expect: { client_ip, rate_key } });
add('client-ip.json', {
  construction: 'peer untrusted -> peer; peer trusted -> walk x-forwarded-for from the right skipping trusted entries; rate key: IPv4 address, IPv6 /64 prefix',
  spec_section: '13.3',
  cases: [
    cip('untrusted_peer_ignores_xff', '203.0.113.9', [], '198.51.100.1', '203.0.113.9', '203.0.113.9'),
    cip('trusted_proxy_uses_xff', '10.0.0.2', ['10.0.0.0/8'], '198.51.100.1', '198.51.100.1', '198.51.100.1'),
    cip('chain_skips_trusted_hops', '10.0.0.2', ['10.0.0.0/8'], '198.51.100.1, 10.0.0.7', '198.51.100.1', '198.51.100.1'),
    cip('spoofed_left_entry_ignored', '10.0.0.2', ['10.0.0.0/8'], '1.1.1.1, 198.51.100.1', '198.51.100.1', '198.51.100.1'),
    cip('all_trusted_uses_leftmost', '10.0.0.2', ['10.0.0.0/8'], '10.0.0.5, 10.0.0.7', '10.0.0.5', '10.0.0.5'),
    cip('trusted_without_xff_uses_peer', '10.0.0.2', ['10.0.0.0/8'], null, '10.0.0.2', '10.0.0.2'),
    cip('invalid_entry_stops_walk', '10.0.0.2', ['10.0.0.0/8'], 'garbage, 198.51.100.1', '198.51.100.1', '198.51.100.1'),
    cip('invalid_rightmost_uses_peer', '10.0.0.2', ['10.0.0.0/8'], '198.51.100.1, garbage', '10.0.0.2', '10.0.0.2'),
    cip('ipv6_keyed_by_64', '2001:db8:1:2:aaaa:bbbb:cccc:dddd', [], null, '2001:db8:1:2:aaaa:bbbb:cccc:dddd', '2001:db8:1:2::/64'),
    cip('ipv6_same_64_same_key', '2001:db8:1:2::1', [], null, '2001:db8:1:2::1', '2001:db8:1:2::/64'),
    cip('ipv4_mapped_is_ipv4', '::ffff:203.0.113.9', [], null, '203.0.113.9', '203.0.113.9'),
    cip('ipv6_trusted_cidr', '2001:db8:ffff::1', ['2001:db8:ffff::/48'], '2001:db8:1:2::9', '2001:db8:1:2::9', '2001:db8:1:2::/64')
  ]
});

// ---- negative and edge vectors ----
const pinned = [b64(signingCurrent.publicKey), b64(signingNext.publicKey)];
const flip = (payload, index) => {
  const raw = unb64(payload);
  raw[index] ^= 0x01;
  return b64(raw);
};
const negatives = [];
const neg = (c) => negatives.push(c);

// Server-side request opening.
const reqContext = (r) => ({ method: r.method, path: r.path, query: r.query });
neg({ name: 'request_ok', kind: 'open_request', binding_hex: hex(binding), payload: reqPost.payload, now: T0 + 30, request: reqContext(reqPost), expect: { ok: true, minute: reqPost.minute } });
neg({ name: 'request_previous_minute_ok', kind: 'open_request', binding_hex: hex(binding), payload: reqPost.payload, now: T0 + 60, request: reqContext(reqPost), expect: { ok: true, minute: reqPost.minute } });
neg({ name: 'request_tampered_ciphertext', kind: 'open_request', binding_hex: hex(binding), payload: flip(reqPost.payload, 40), now: T0, request: reqContext(reqPost), expect: { error: 'invalid_payload' } });
neg({ name: 'request_tampered_nonce', kind: 'open_request', binding_hex: hex(binding), payload: flip(reqPost.payload, 3), now: T0, request: reqContext(reqPost), expect: { error: 'invalid_payload' } });
neg({ name: 'request_wrong_binding', kind: 'open_request', binding_hex: hex(otherBinding), payload: reqPost.payload, now: T0, request: reqContext(reqPost), expect: { error: 'invalid_payload' } });
neg({ name: 'request_not_base64', kind: 'open_request', binding_hex: hex(binding), payload: '***', now: T0, request: reqContext(reqPost), expect: { error: 'invalid_payload' } });
neg({ name: 'request_too_short', kind: 'open_request', binding_hex: hex(binding), payload: b64(new Uint8Array(39)), now: T0, request: reqContext(reqPost), expect: { error: 'invalid_payload' } });
neg({ name: 'request_window_expired_old', kind: 'open_request', binding_hex: hex(binding), payload: reqPost.payload, now: T0 + 5 * 60, request: reqContext(reqPost), expect: { error: 'window_expired' } });
neg({ name: 'request_window_expired_future', kind: 'open_request', binding_hex: hex(binding), payload: reqPost.payload, now: T0 - 3 * 60, request: reqContext(reqPost), expect: { error: 'window_expired' } });
neg({ name: 'request_skew_probe_disabled', kind: 'open_request', skew_probe_minutes: 0, binding_hex: hex(binding), payload: reqPost.payload, now: T0 + 5 * 60, request: reqContext(reqPost), expect: { error: 'invalid_payload' } });
neg({ name: 'request_skew_probe_3_outside', kind: 'open_request', skew_probe_minutes: 3, binding_hex: hex(binding), payload: reqPost.payload, now: T0 + 5 * 60, request: reqContext(reqPost), expect: { error: 'invalid_payload' } });
neg({ name: 'request_skew_probe_3_inside', kind: 'open_request', skew_probe_minutes: 3, binding_hex: hex(binding), payload: reqPost.payload, now: T0 + 3 * 60, request: reqContext(reqPost), expect: { error: 'window_expired' } });
neg({ name: 'require_route_signature_direct_refused', kind: 'open_request', require_route_signature: true, binding_hex: hex(binding), payload: reqPost.payload, now: T0, request: reqContext(reqPost), expect: { error: 'route_signature_required' } });
neg({ name: 'request_far_outside_probe_range', kind: 'open_request', binding_hex: hex(binding), payload: reqPost.payload, now: T0 + 30 * 60, request: reqContext(reqPost), expect: { error: 'invalid_payload' } });
{
  // The minute inside the envelope differs from the minute of the key that opened it.
  const mk = minuteKey(binding, minuteId(T0), 'req');
  const plain = requestEnvelope({ method: 'POST', path: '/api/v1/notes', query: '', minute: minuteId(T0 - 60), dataJson: 'null' });
  neg({ name: 'request_minute_field_mismatch', kind: 'open_request', binding_hex: hex(binding), payload: sealPayload(utf8(plain), mk, det('nonce/minute-mismatch', 24)), now: T0, request: { method: 'POST', path: '/api/v1/notes', query: '' }, expect: { error: 'window_expired' } });
  const wrongVersion = plain.replace(VERSION, 'sealcomms-v0').replace(`"minute":"${minuteId(T0 - 60)}"`, `"minute":"${minuteId(T0)}"`);
  neg({ name: 'request_wrong_version', kind: 'open_request', binding_hex: hex(binding), payload: sealPayload(utf8(wrongVersion), mk, det('nonce/wrong-version', 24)), now: T0, request: { method: 'POST', path: '/api/v1/notes', query: '' }, expect: { error: 'invalid_payload' } });
  neg({ name: 'request_not_json', kind: 'open_request', binding_hex: hex(binding), payload: sealPayload(utf8('not json'), mk, det('nonce/not-json', 24)), now: T0, request: { method: 'POST', path: '/api/v1/notes', query: '' }, expect: { error: 'invalid_payload' } });
}
neg({ name: 'request_route_mismatch_path', kind: 'open_request', binding_hex: hex(binding), payload: reqPost.payload, now: T0, request: { ...reqContext(reqPost), path: '/api/v1/users' }, expect: { error: 'route_mismatch' } });
neg({ name: 'request_route_mismatch_method', kind: 'open_request', binding_hex: hex(binding), payload: reqPost.payload, now: T0, request: { ...reqContext(reqPost), method: 'DELETE' }, expect: { error: 'route_mismatch' } });
neg({ name: 'request_trailing_slash_is_same_route', kind: 'open_request', binding_hex: hex(binding), payload: reqPost.payload, now: T0, request: { ...reqContext(reqPost), path: '/api/v1/notes/' }, expect: { ok: true, minute: reqPost.minute } });
neg({ name: 'request_query_reordered_ok', kind: 'open_request', binding_hex: hex(binding), payload: reqGet.payload, now: T0, request: { ...reqContext(reqGet), query: 'filter%5Bstatus%5D=open&sort=-created_at&page=2' }, expect: { ok: true, minute: reqGet.minute } });
neg({ name: 'request_query_mismatch', kind: 'open_request', binding_hex: hex(binding), payload: reqGet.payload, now: T0, request: { ...reqContext(reqGet), query: 'page=3&sort=-created_at&filter%5Bstatus%5D=open' }, expect: { error: 'route_mismatch' } });

// BFF: request reaches the API with the real method/path and the browser route in the signed headers.
const viaBff = (r, real, client, route, signature) => ({
  method: real.method,
  path: real.path,
  query: r.query,
  headers: { 'x-sealcomms-client': client, 'x-sealcomms-route': route, 'x-sealcomms-route-signature': signature }
});
{
  const bffReq = requestCase('bff_browser_route', 'json_body', { timestamp: T0, method: 'POST', path: '/bff/notes/7', query: '', dataJson: J({ title: 'x' }) });
  const sig = (client, t) => routeSignature(bffSecrets[client], routeString(client, 'POST /bff/notes/7', 'PUT', '/api/v1/notes/7', minuteId(t), bffReq.nonce_b64));
  const real = { method: 'PUT', path: '/api/v1/notes/7' };
  const base = { kind: 'open_request', binding_hex: hex(binding), payload: bffReq.payload, now: T0, bff_secrets: bffSecrets };
  neg({ name: 'bff_route_ok', ...base, request: viaBff(bffReq, real, 'web', 'POST /bff/notes/7', sig('web', T0)), expect: { ok: true, minute: bffReq.minute } });
  neg({ name: 'bff_route_previous_minute_ok', ...base, request: viaBff(bffReq, real, 'web', 'POST /bff/notes/7', sig('web', T0 - 60)), expect: { ok: true, minute: bffReq.minute } });
  neg({ name: 'bff_route_wrong_client', ...base, request: viaBff(bffReq, real, 'admin', 'POST /bff/notes/7', sig('web', T0)), expect: { error: 'route_signature' } });
  neg({ name: 'bff_route_unknown_client', ...base, request: viaBff(bffReq, real, 'mobile', 'POST /bff/notes/7', sig('web', T0)), expect: { error: 'route_signature' } });
  neg({ name: 'bff_route_missing_client', ...base, request: { ...viaBff(bffReq, real, 'web', 'POST /bff/notes/7', sig('web', T0)), headers: { 'x-sealcomms-route': 'POST /bff/notes/7', 'x-sealcomms-route-signature': sig('web', T0) } }, expect: { error: 'route_signature' } });
  neg({ name: 'bff_route_expired_minute', ...base, request: viaBff(bffReq, real, 'web', 'POST /bff/notes/7', sig('web', T0 - 180)), expect: { error: 'route_signature' } });
  neg({ name: 'bff_route_other_api_call', ...base, request: viaBff(bffReq, { method: 'DELETE', path: '/api/v1/notes/7' }, 'web', 'POST /bff/notes/7', sig('web', T0)), expect: { error: 'route_signature' } });
  neg({ name: 'bff_route_header_differs_from_envelope', ...base, request: viaBff(bffReq, real, 'web', 'POST /bff/notes/8', routeSignature(bffSecrets.web, routeString('web', 'POST /bff/notes/8', 'PUT', '/api/v1/notes/7', minuteId(T0), bffReq.nonce_b64))), expect: { error: 'route_mismatch' } });
  neg({ name: 'bff_route_without_headers_compares_real_route', ...base, request: { ...real, query: '' }, expect: { error: 'route_mismatch' } });
  // Per-client allowlist (7.3.1) and session binding to the BFF client (7.7).
  const allow = {
    web: [
      { browser: 'POST /bff/notes/{id}', api: 'PUT /api/v1/notes/{id}' },
      { browser: 'GET /bff/notes', api: 'GET /api/v1/notes' }
    ],
    admin: [{ browser: '* /admin/**', api: '* /api/v1/admin/**' }]
  };
  neg({ name: 'bff_allowlist_ok', ...base, bff_routes: allow, request: viaBff(bffReq, real, 'web', 'POST /bff/notes/7', sig('web', T0)), expect: { ok: true, minute: bffReq.minute } });
  {
    const other = { method: 'PUT', path: '/api/v1/notes/8' };
    const s8 = routeSignature(bffSecrets.web, routeString('web', 'POST /bff/notes/7', 'PUT', '/api/v1/notes/8', minuteId(T0), bffReq.nonce_b64));
    neg({ name: 'bff_allowlist_placeholder_differs', ...base, bff_routes: allow, request: viaBff(bffReq, other, 'web', 'POST /bff/notes/7', s8), expect: { error: 'route_not_allowed' } });
    const del = { method: 'DELETE', path: '/api/v1/notes/7' };
    const sd = routeSignature(bffSecrets.web, routeString('web', 'POST /bff/notes/7', 'DELETE', '/api/v1/notes/7', minuteId(T0), bffReq.nonce_b64));
    neg({ name: 'bff_allowlist_other_method', ...base, bff_routes: allow, request: viaBff(bffReq, del, 'web', 'POST /bff/notes/7', sd), expect: { error: 'route_not_allowed' } });
    const sa = routeSignature(bffSecrets.admin, routeString('admin', 'POST /bff/notes/7', 'PUT', '/api/v1/notes/7', minuteId(T0), bffReq.nonce_b64));
    neg({ name: 'bff_allowlist_other_client', ...base, bff_routes: allow, request: viaBff(bffReq, real, 'admin', 'POST /bff/notes/7', sa), expect: { error: 'route_not_allowed' } });
    for (const [cname, seg] of [['dotdot', '..'], ['encoded_dotdot', '%2E%2E'], ['encoded_slash', '7%2f8']]) {
      const bp = `POST /bff/notes/${seg}`;
      const ap = `/api/v1/notes/${seg}`;
      const reqX = requestCase(`bff_capture_${cname}`, 'json_body', { timestamp: T0, method: 'POST', path: `/bff/notes/${seg}`, query: '', dataJson: 'null' });
      const sx = routeSignature(bffSecrets.web, routeString('web', bp, 'PUT', ap, minuteId(T0), reqX.nonce_b64));
      neg({ name: `bff_allowlist_capture_${cname}`, kind: 'open_request', binding_hex: hex(binding), payload: reqX.payload, now: T0, bff_secrets: bffSecrets, bff_routes: allow, request: viaBff(reqX, { method: 'PUT', path: ap }, 'web', bp, sx), expect: { error: 'route_not_allowed' } });
    }
    neg({ name: 'bff_allowlist_client_without_entries', ...base, bff_routes: { web: [] }, request: viaBff(bffReq, real, 'web', 'POST /bff/notes/7', sig('web', T0)), expect: { error: 'route_not_allowed' } });
    neg({ name: 'session_bound_to_same_client', ...base, session_bff_client: 'web', request: viaBff(bffReq, real, 'web', 'POST /bff/notes/7', sig('web', T0)), expect: { ok: true, minute: bffReq.minute } });
    neg({ name: 'session_bound_to_other_client', ...base, session_bff_client: 'admin', request: viaBff(bffReq, real, 'web', 'POST /bff/notes/7', sig('web', T0)), expect: { error: 'client_mismatch' } });
    neg({ name: 'session_direct_then_bff', ...base, session_bff_client: null, request: viaBff(bffReq, real, 'web', 'POST /bff/notes/7', sig('web', T0)), expect: { error: 'client_mismatch' } });
  }
  neg({ name: 'require_route_signature_bff_ok', ...base, require_route_signature: true, request: viaBff(bffReq, real, 'web', 'POST /bff/notes/7', sig('web', T0)), expect: { ok: true, minute: bffReq.minute } });
  neg({ name: 'require_route_signature_bad_signature', ...base, require_route_signature: true, request: viaBff(bffReq, real, 'admin', 'POST /bff/notes/7', sig('web', T0)), expect: { error: 'route_signature' } });
}

// Client-side response opening.
const resContext = (r) => ({ nonce_b64: r.request_nonce_b64, method: r.request_method, path: r.request_path });
neg({ name: 'response_ok', kind: 'open_response', binding_hex: hex(binding), payload: resOk.payload, now: T0 + 2, http_status: 200, request: resContext(resOk), expect: { ok: true } });
neg({ name: 'response_tampered', kind: 'open_response', binding_hex: hex(binding), payload: flip(resOk.payload, 50), now: T0 + 2, http_status: 200, request: resContext(resOk), expect: { error: 'response_invalid' } });
neg({ name: 'response_rid_mismatch', kind: 'open_response', binding_hex: hex(binding), payload: resOk.payload, now: T0 + 2, http_status: 200, request: { ...resContext(resOk), nonce_b64: reqGet.nonce_b64 }, expect: { error: 'rid_mismatch' } });
neg({ name: 'response_other_route', kind: 'open_response', binding_hex: hex(binding), payload: resOk.payload, now: T0 + 2, http_status: 200, request: { ...resContext(resOk), path: '/api/v1/users' }, expect: { error: 'response_invalid' } });
neg({ name: 'response_http_status_not_200', kind: 'open_response', binding_hex: hex(binding), payload: resOk.payload, now: T0 + 2, http_status: 201, request: resContext(resOk), expect: { error: 'response_invalid' } });
neg({ name: 'response_envelope_204_under_http_200', kind: 'open_response', binding_hex: hex(binding), payload: resEmpty.payload, now: T0 + 2, http_status: 200, request: resContext(resEmpty), expect: { ok: true, status: 204 } });
neg({ name: 'response_envelope_422_under_http_200', kind: 'open_response', binding_hex: hex(binding), payload: resErr.payload, now: T0 + 2, http_status: 200, request: resContext(resErr), expect: { ok: true, status: 422 } });
neg({ name: 'response_outside_window', kind: 'open_response', binding_hex: hex(binding), payload: resOk.payload, now: T0 + 4 * 60, http_status: 200, request: resContext(resOk), expect: { error: 'response_invalid' } });
{
  const mk = minuteKey(binding, minuteId(T0), 'res');
  const plain = responseEnvelope({ rid: reqPost.nonce_b64, method: 'POST', path: '/api/v1/notes', minute: minuteId(T0 + 60), status: 200, dataJson: 'null' });
  neg({ name: 'response_minute_field_mismatch', kind: 'open_response', binding_hex: hex(binding), payload: sealPayload(utf8(plain), mk, det('response-nonce/minute-mismatch', 24)), now: T0, http_status: 200, request: { nonce_b64: reqPost.nonce_b64, method: 'POST', path: '/api/v1/notes' }, expect: { error: 'response_window' } });
}

// Handshake verification by a client with pinned keys.
const hsBase = { kind: 'verify_handshake', dev: false, pinned_keys: pinned, audience: AUDIENCE };
neg({ name: 'handshake_ok', ...hsBase, handshake: hsMain.handshake, now: T0 + 1, expect: { result: 'ok', signing_key_id: keyId(signingCurrent.publicKey) } });
neg({ name: 'handshake_ok_with_next_key_only', ...hsBase, pinned_keys: [b64(signingNext.publicKey), b64(signingCurrent.publicKey)], handshake: hsMain.handshake, now: T0 + 1, expect: { result: 'ok', signing_key_id: keyId(signingCurrent.publicKey) } });
neg({ name: 'handshake_wrong_audience', ...hsBase, audience: 'evil.example.test', handshake: hsMain.handshake, now: T0 + 1, expect: { result: 'invalid' } });
neg({ name: 'handshake_port_is_part_of_audience', ...hsBase, handshake: hsPort.handshake, now: T0 + 1, expect: { result: 'invalid' } });
neg({ name: 'handshake_expired', ...hsBase, handshake: hsMain.handshake, now: T0 + 121, expect: { result: 'invalid' } });
neg({ name: 'handshake_expiry_too_far_ahead', ...hsBase, handshake: hsMain.handshake, now: T0 - 200, expect: { result: 'invalid' } });
neg({ name: 'handshake_not_pinned_signer', ...hsBase, pinned_keys: [b64(signingNext.publicKey)], handshake: hsMain.handshake, now: T0 + 1, expect: { result: 'invalid' } });
neg({ name: 'handshake_public_key_swapped', ...hsBase, handshake: { ...hsMain.handshake, public_key: b64(transportPublic) }, now: T0 + 1, expect: { result: 'invalid' } });
neg({ name: 'handshake_unpinned_dev_mode', ...hsBase, dev: true, pinned_keys: [], handshake: hsMain.handshake, now: T0 + 1, expect: { result: 'unverified' } });
neg({ name: 'handshake_unpinned_without_dev', ...hsBase, pinned_keys: [], handshake: hsMain.handshake, now: T0 + 1, expect: { result: 'invalid' } });
neg({ name: 'handshake_pinned_dev_changes_nothing', ...hsBase, dev: true, audience: 'evil.example.test', handshake: hsMain.handshake, now: T0 + 1, expect: { result: 'invalid' } });

// Binding derivation must refuse low-order points.
neg({ name: 'binding_low_order_point', kind: 'binding', server_ephemeral_secret_hex: hex(serverEphSecret), client_public_b64: b64(new Uint8Array(32)), expect: { error: 'handshake_invalid' } });
neg({ name: 'binding_short_public_key', kind: 'binding', server_ephemeral_secret_hex: hex(serverEphSecret), client_public_b64: b64(new Uint8Array(31).fill(9)), expect: { error: 'handshake_invalid' } });

// Details decisions by a client with pinned keys.
const dBase = { kind: 'details_decision', dev: false, pinned_keys: pinned, audience: AUDIENCE };
const st = (state, signedAt, audience = AUDIENCE, signer = signingCurrent, over = {}) => statementFor(state, signedAt, audience, signer, over).statement;
neg({ name: 'details_secure_verified', ...dBase, response: detailsBody('secure', st('secure', T0)), now: T0 + 10, expect: { outcome: 'secure', verified: true, signing_key_id: keyId(signingCurrent.publicKey), signed_at: T0 } });
neg({ name: 'details_secure_23h_old_ok', ...dBase, response: detailsBody('secure', st('secure', T0 - 23 * 3600)), now: T0, expect: { outcome: 'secure', verified: true, signing_key_id: keyId(signingCurrent.publicKey), signed_at: T0 - 23 * 3600 } });
neg({ name: 'details_secure_25h_old', ...dBase, response: detailsBody('secure', st('secure', T0 - 25 * 3600)), now: T0, expect: { outcome: 'unavailable', verified: false, incident: 'details_signature' } });
neg({ name: 'details_plain_verified', ...dBase, response: detailsBody('plain', st('plain', T0)), now: T0 + 299, expect: { outcome: 'plain', verified: true, signing_key_id: keyId(signingCurrent.publicKey), signed_at: T0 } });
neg({ name: 'details_plain_6min_old', ...dBase, response: detailsBody('plain', st('plain', T0 - 360)), now: T0, expect: { outcome: 'unavailable', verified: false, incident: 'details_signature' } });
neg({ name: 'details_plain_6min_ahead', ...dBase, response: detailsBody('plain', st('plain', T0 + 360)), now: T0, expect: { outcome: 'unavailable', verified: false, incident: 'details_signature' } });
neg({ name: 'details_plain_without_statement', ...dBase, response: detailsBody('plain', undefined), now: T0, expect: { outcome: 'unavailable', verified: false, incident: 'downgrade_attempt' } });
neg({ name: 'details_secure_without_statement', ...dBase, response: detailsBody('secure', undefined), now: T0, expect: { outcome: 'unavailable', verified: false, incident: 'details_signature' } });
neg({ name: 'details_wrong_audience', ...dBase, response: detailsBody('secure', st('secure', T0, 'evil.example.test')), now: T0, expect: { outcome: 'unavailable', verified: false, incident: 'details_signature' } });
neg({ name: 'details_rogue_signer', ...dBase, response: detailsBody('plain', st('plain', T0, AUDIENCE, signingRogue)), now: T0, expect: { outcome: 'unavailable', verified: false, incident: 'details_signature' } });
neg({ name: 'details_state_inconsistent', ...dBase, response: detailsBody('secure', st('plain', T0)), now: T0, expect: { outcome: 'unavailable', verified: false, incident: 'details_signature' } });
neg({ name: 'details_statement_malformed', ...dBase, response: detailsBody('plain', 'signed'), now: T0, expect: { outcome: 'unavailable', verified: false, incident: 'details_signature' } });
{
  const s = st('secure', T0);
  neg({ name: 'details_signing_key_id_not_derived', ...dBase, response: detailsBody('secure', { ...s, signing_key_id: keyId(signingNext.publicKey) }), now: T0, expect: { outcome: 'unavailable', verified: false, incident: 'details_signature' } });
  const top = detailsBody('secure', s);
  top.sealcomms.public_key = b64(clientPublic);
  neg({ name: 'details_top_level_key_differs', ...dBase, response: top, now: T0, expect: { outcome: 'unavailable', verified: false, incident: 'details_signature' } });
}
neg({ name: 'details_misconfigured_verified', ...dBase, response: detailsBody('misconfigured', st('misconfigured', T0)), now: T0, expect: { outcome: 'unavailable', verified: true, signing_key_id: keyId(signingCurrent.publicKey), signed_at: T0 } });
neg({ name: 'details_unknown_state', ...dBase, response: { sealcomms: { version: VERSION, state: 'off', server_time: timeString(T0) } }, now: T0, expect: { outcome: 'unavailable', verified: false } });
neg({ name: 'details_dev_mode_unpinned_plain', ...dBase, dev: true, pinned_keys: [], response: detailsBody('plain', undefined), now: T0, expect: { outcome: 'plain', verified: false } });
neg({ name: 'details_unpinned_without_dev', ...dBase, pinned_keys: [], response: detailsBody('plain', undefined), now: T0, expect: { outcome: 'unavailable', verified: false } });
{
  // A secure server without a signing key (outside production only): empty signing fields, no statement.
  const unsigned = detailsBody('secure', undefined);
  unsigned.sealcomms.signing_key_id = '';
  unsigned.sealcomms.signing_keys = [];
  neg({ name: 'details_secure_unsigned_dev_mode', ...dBase, dev: true, pinned_keys: [], response: unsigned, now: T0, expect: { outcome: 'secure', verified: false } });
  neg({ name: 'details_secure_unsigned_pinned', ...dBase, response: unsigned, now: T0, expect: { outcome: 'unavailable', verified: false, incident: 'details_signature' } });
  const nullId = detailsBody('secure', st('secure', T0));
  nullId.sealcomms.signing_key_id = null;
  neg({ name: 'details_secure_null_signing_key_id', ...dBase, response: nullId, now: T0, expect: { outcome: 'unavailable', verified: false } });
}

// Signing key rotation: after promotion the next key signs; any pinned key is accepted.
neg({ name: 'details_signed_by_promoted_key', ...dBase, response: detailsBody('secure', st('secure', T0, AUDIENCE, signingNext), T0, signingNext), now: T0, expect: { outcome: 'secure', verified: true, signing_key_id: keyId(signingNext.publicKey), signed_at: T0 } });
{
  // The signed parameters and exclusions must match the top level.
  const tamperedParams = detailsBody('secure', st('secure', T0));
  tamperedParams.sealcomms.params = { ...params, segment_size: 1048576 };
  neg({ name: 'details_params_tampered', ...dBase, response: tamperedParams, now: T0, expect: { outcome: 'unavailable', verified: false, incident: 'details_signature' } });
  const tamperedExcl = detailsBody('secure', st('secure', T0));
  tamperedExcl.sealcomms.excluded_routes = [...EXCLUDED, '/api/v1/**'];
  neg({ name: 'details_exclusions_tampered', ...dBase, response: tamperedExcl, now: T0, expect: { outcome: 'unavailable', verified: false, incident: 'details_signature' } });
  const missingParams = detailsBody('secure', st('secure', T0));
  delete missingParams.sealcomms.params;
  neg({ name: 'details_secure_without_params', ...dBase, response: missingParams, now: T0, expect: { outcome: 'unavailable', verified: false } });
  neg({ name: 'details_plain_with_params_signed', ...dBase, response: detailsBody('plain', st('plain', T0, AUDIENCE, signingCurrent, { params: paramsString(params) })), now: T0, expect: { outcome: 'unavailable', verified: false, incident: 'details_signature' } });
}
neg({ name: 'details_promoted_key_not_pinned', ...dBase, pinned_keys: [b64(signingCurrent.publicKey)], response: detailsBody('secure', st('secure', T0, AUDIENCE, signingNext), T0, signingNext), now: T0, expect: { outcome: 'unavailable', verified: false, incident: 'details_signature' } });

// State change against the session snapshot (8.6).
const tKid = keyId(transportPublic);
const sc = (name, snapshot, current, ends) => neg({ name, kind: 'state_change', snapshot, current, expect: { ends_session: ends } });
sc('state_same_secure', { state: 'secure', key_id: tKid }, { outcome: 'secure', key_id: tKid, signing_key_id: keyId(signingCurrent.publicKey) }, false);
sc('state_signing_key_rotated_only', { state: 'secure', key_id: tKid }, { outcome: 'secure', key_id: tKid, signing_key_id: keyId(signingNext.publicKey) }, false);
sc('state_transport_key_rotated', { state: 'secure', key_id: tKid }, { outcome: 'secure', key_id: keyId(clientPublic), signing_key_id: keyId(signingCurrent.publicKey) }, true);
sc('state_secure_to_plain', { state: 'secure', key_id: tKid }, { outcome: 'plain', key_id: '', signing_key_id: keyId(signingCurrent.publicKey) }, true);
sc('state_plain_to_secure', { state: 'plain', key_id: '' }, { outcome: 'secure', key_id: tKid, signing_key_id: keyId(signingCurrent.publicKey) }, true);
sc('state_plain_same', { state: 'plain', key_id: '' }, { outcome: 'plain', key_id: '', signing_key_id: '' }, false);
sc('state_unavailable_keeps_session', { state: 'secure', key_id: tKid }, { outcome: 'unavailable', key_id: '', signing_key_id: '' }, false);

// File blocks.
const compactWire = fileCases[4]._wire;
const step = 64 + 17;
const fBase = { kind: 'open_blocks', file_key_hex: compact.file_key_hex, prefix_b64: compact.prefix_b64, first_block: 5, block_size: 64 };
const cut = (from, to) => hex(compactWire.subarray(from, to));
neg({ name: 'blocks_ok', ...fBase, wire_hex: hex(compactWire), expected_size: 150, final: true, expect: { ok: true, plaintext_sha256: compact.plaintext_sha256 } });
neg({ name: 'blocks_truncated_last_block_missing', ...fBase, wire_hex: cut(0, 2 * step), expected_size: null, final: true, expect: { error: 'file_invalid' } });
neg({ name: 'blocks_truncated_inside_block', ...fBase, wire_hex: cut(0, compactWire.length - 1), expected_size: null, final: true, expect: { error: 'file_invalid' } });
neg({ name: 'blocks_reordered', ...fBase, wire_hex: hex(concat(compactWire.subarray(step, 2 * step), compactWire.subarray(0, step), compactWire.subarray(2 * step))), expected_size: null, final: true, expect: { error: 'file_invalid' } });
{
  const t = new Uint8Array(compactWire);
  t[step + 20] ^= 0x80;
  neg({ name: 'blocks_tampered', ...fBase, wire_hex: hex(t), expected_size: null, final: true, expect: { error: 'file_invalid' } });
}
neg({ name: 'blocks_wrong_first_block', ...fBase, first_block: 0, wire_hex: hex(compactWire), expected_size: null, final: true, expect: { error: 'file_invalid' } });
neg({ name: 'blocks_wrong_declared_size', ...fBase, wire_hex: hex(compactWire), expected_size: 151, final: true, expect: { error: 'file_invalid' } });
{
  const key = unhex(compact.file_key_hex);
  const prefix = unb64(compact.prefix_b64);
  const extra = nacl.secretbox(concat(new Uint8Array([0]), new Uint8Array(4)), blockNonce(prefix, 8), key);
  neg({ name: 'blocks_data_after_last', ...fBase, wire_hex: hex(concat(compactWire, extra)), expected_size: null, final: true, expect: { error: 'file_invalid' } });
  const shortMiddle = sealBlocks(key, prefix, pattern(100, 1), 5, 64, true);
  // A short block that is not flagged as last.
  const shortNotLast = concat(nacl.secretbox(concat(new Uint8Array([0]), pattern(10)), blockNonce(prefix, 5), key), shortMiddle[1]);
  neg({ name: 'blocks_short_block_not_last', ...fBase, wire_hex: hex(shortNotLast), expected_size: null, final: true, expect: { error: 'file_invalid' } });
  const nonFinal = concat(...sealBlocks(key, prefix, pattern(128, 2), 5, 64, false));
  neg({ name: 'blocks_non_final_segment_ok', ...fBase, wire_hex: hex(nonFinal), expected_size: 128, final: false, expect: { ok: true, plaintext_sha256: hex(sha256(pattern(128, 2))) } });
  neg({ name: 'blocks_final_flag_in_non_final_segment', ...fBase, wire_hex: hex(compactWire), expected_size: null, final: false, expect: { error: 'file_invalid' } });
  neg({ name: 'blocks_empty_wire', ...fBase, wire_hex: '', expected_size: null, final: true, expect: { error: 'file_invalid' } });
}

// Query names and route length limits on the server (7.3).
{
  const badQ = requestCase('query_bad_name', 'proof_header', { timestamp: T0, method: 'GET', path: '/api/v1/notes', query: 'a.b=1', dataJson: 'null' });
  neg({ name: 'request_query_name_with_dot', kind: 'open_request', binding_hex: hex(binding), payload: badQ.payload, now: T0, request: { method: 'GET', path: '/api/v1/notes', query: 'a.b=1' }, expect: { error: 'invalid_query' } });
  const longPath = '/api/v1/' + 'x'.repeat(2041);
  const longReq = requestCase('long_path', 'proof_header', { timestamp: T0, method: 'GET', path: longPath, query: '', dataJson: 'null' });
  neg({ name: 'request_path_too_long', kind: 'open_request', binding_hex: hex(binding), payload: longReq.payload, now: T0, request: { method: 'GET', path: longPath, query: '' }, expect: { error: 'route_too_long' } });
}

// Published exclusions must be covered by the server's exclusions when the path spaces are the same (7.8).
const ec = (name, excluded, published, covered) => neg({ name, kind: 'exclusions_cover', excluded, published, expect: { covered } });
ec('cover_identical', ['/api/v1/public/**'], ['/api/v1/public/**'], true);
ec('cover_literal_inside_glob', ['/api/v1/public/**'], ['/api/v1/public/links'], true);
ec('cover_wider_published', ['/api/v1/public/links'], ['/api/v1/public/**'], false);
ec('cover_name_patterns_ignored', ['public.*'], ['/api/v1/public/links'], false);
ec('cover_empty_published', ['/api/v1/public/**'], [], true);

// Body carrier decision on the client (8.5).
const bc = (name, content_type, body, expect) => neg({ name, kind: 'body_carrier', content_type, body, expect });
bc('carrier_form_urlencoded', 'application/x-www-form-urlencoded', 'a=1&b[]=2&b[]=3&c[d]=4', { carrier: 'data', data: { a: '1', b: ['2', '3'], c: { d: '4' } } });
bc('carrier_form_urlencoded_charset', 'application/x-www-form-urlencoded; charset=utf-8', 'q=a+b', { carrier: 'data', data: { q: 'a b' } });
bc('carrier_form_bad_name', 'application/x-www-form-urlencoded', 'a.b=1', { carrier: 'refuse' });
bc('carrier_json_declared', 'application/json', '{"x":1}', { carrier: 'data', data: { x: 1 } });
bc('carrier_json_declared_invalid', 'application/json', '{"x":', { carrier: 'refuse' });
bc('carrier_untyped_json', null, '{"x":[1,2]}', { carrier: 'data', data: { x: [1, 2] } });
bc('carrier_untyped_not_json', null, 'hello', { carrier: 'refuse' });
bc('carrier_untyped_duplicate_keys', null, '{"x":1,"x":2}', { carrier: 'refuse' });
bc('carrier_text_plain', 'text/plain;charset=utf-8', '{"x":1}', { carrier: 'raw', type: 'text/plain;charset=utf-8' });
bc('carrier_text_csv', 'text/csv', 'a,b', { carrier: 'raw', type: 'text/csv' });
bc('carrier_octet_stream', 'application/octet-stream', 'AAEC', { carrier: 'raw', type: 'application/octet-stream' });

// Plain sending decision (8.5): local and published exclusion lists must both match.
// Both lists are relative to the API mount path; the client strips the path of its apiBase first.
const pa = (name, local, path, allowed, api_base = 'https://app.example.test', published = EXCLUDED) =>
  neg({ name, kind: 'plain_allowed', api_base, published, local, path, expect: { allowed } });
pa('plain_allowed_both_lists', ['/api/v1/public/**'], '/api/v1/public/links', true);
pa('plain_refused_not_published', ['/api/v1/**'], '/api/v1/notes', false);
pa('plain_refused_not_local', [], '/api/v1/public/links', false);
const BASE = 'https://app.example.test/api';
pa('plain_base_prefix_stripped', ['/public/**'], '/api/public/hook', true, BASE, ['/public/**']);
pa('plain_base_trailing_slash', ['/public/**'], '/api/public/hook', true, BASE + '/', ['/public/**']);
pa('plain_base_absolute_pattern_never_matches', ['/api/public/**'], '/api/public/hook', false, BASE, ['/api/public/**']);
pa('plain_outside_base', ['/public/**'], '/public/hook', false, BASE, ['/public/**']);
pa('plain_base_is_not_a_string_prefix', ['/**'], '/apiary/public/hook', false, BASE, ['/**']);
pa('plain_base_root_is_slash', ['/'], '/api', true, BASE, ['/']);
pa('plain_base_nested', ['/hooks/*'], '/bff/api/hooks/stripe', true, 'https://app.example.test/bff/api', ['/hooks/*']);

// Direction separation (6.7): a key of one direction never opens the other.
{
  const resKey = minuteKey(binding, minuteId(T0), 'res');
  const plain = requestEnvelope({ method: 'POST', path: '/api/v1/notes', query: '', minute: minuteId(T0), dataJson: 'null' });
  neg({ name: 'request_sealed_with_response_key', kind: 'open_request', binding_hex: hex(binding), payload: sealPayload(utf8(plain), resKey, det('nonce/direction-req', 24)), now: T0, request: { method: 'POST', path: '/api/v1/notes', query: '' }, expect: { error: 'invalid_payload' } });
  const reqKey = minuteKey(binding, minuteId(T0), 'req');
  const rplain = responseEnvelope({ rid: reqPost.nonce_b64, method: 'POST', path: '/api/v1/notes', minute: minuteId(T0), status: 200, dataJson: 'null' });
  neg({ name: 'response_sealed_with_request_key', kind: 'open_response', binding_hex: hex(binding), payload: sealPayload(utf8(rplain), reqKey, det('nonce/direction-res', 24)), now: T0, http_status: 200, request: { nonce_b64: reqPost.nonce_b64, method: 'POST', path: '/api/v1/notes' }, expect: { error: 'response_invalid' } });
}

// Strict JSON (6.11): duplicate keys, lone surrogates, invalid UTF-8, non-integer transport numbers.
{
  const reqKey = minuteKey(binding, minuteId(T0), 'req');
  const resKey = minuteKey(binding, minuteId(T0), 'res');
  const ctx = { method: 'POST', path: '/api/v1/notes', query: '' };
  const head = `{"v":"${VERSION}","method":"POST","path":"/api/v1/notes","query":"","minute":"${minuteId(T0)}"`;
  const jr = (name, bytes, error) => neg({ name, kind: 'open_request', binding_hex: hex(binding), payload: sealPayload(bytes, reqKey, det(`nonce/${name}`, 24)), now: T0, request: ctx, expect: error ? { error } : { ok: true, minute: minuteId(T0) } });
  jr('json_duplicate_top_level_key', utf8(head + ',"path":"/api/v1/users","data":null}'), 'invalid_payload');
  jr('json_duplicate_nested_key', utf8(head + ',"data":{"role":"user","role":"admin"}}'), 'invalid_payload');
  jr('json_lone_surrogate', utf8(head + ',"data":"\\ud800"}'), 'invalid_payload');
  jr('json_paired_surrogate_ok', utf8(head + ',"data":"\\ud83d\\ude00"}'), null);
  jr('json_invalid_utf8', concat(utf8(head + ',"data":"'), new Uint8Array([0xc3, 0x28]), utf8('"}')), 'invalid_payload');
  jr('json_trailing_garbage', utf8(head + ',"data":null}x'), 'invalid_payload');
  jr('json_depth_500_ok', utf8(head + ',"data":' + '['.repeat(499) + ']'.repeat(499) + '}'), null);
  jr('json_depth_501', utf8(head + ',"data":' + '['.repeat(500) + ']'.repeat(500) + '}'), 'invalid_payload');
  const rhead = `{"v":"${VERSION}","rid":"${reqPost.nonce_b64}","method":"POST","path":"/api/v1/notes","minute":"${minuteId(T0)}"`;
  const js = (name, text, error) => neg({ name, kind: 'open_response', binding_hex: hex(binding), payload: sealPayload(utf8(text), resKey, det(`response-nonce/${name}`, 24)), now: T0, http_status: 200, request: { nonce_b64: reqPost.nonce_b64, method: 'POST', path: '/api/v1/notes' }, expect: error ? { error } : { ok: true, status: 200 } });
  js('json_status_integer_ok', rhead + ',"status":200,"headers":{},"data":null}', null);
  js('json_status_fraction', rhead + ',"status":200.0,"headers":{},"data":null}', 'response_invalid');
  js('json_status_exponent', rhead + ',"status":2e2,"headers":{},"data":null}', 'response_invalid');
  js('json_status_string', rhead + ',"status":"200","headers":{},"data":null}', 'response_invalid');
  js('json_status_duplicate', rhead + ',"status":500,"status":200,"headers":{},"data":null}', 'response_invalid');
  js('json_headers_not_strings', rhead + ',"status":200,"headers":{"location":7},"data":null}', 'response_invalid');
  js('json_headers_uppercase_name', rhead + ',"status":200,"headers":{"Location":"/x"},"data":null}', 'response_invalid');
  js('json_headers_missing', rhead + ',"status":200,"data":null}', 'response_invalid');
}

// Segment bounds (9.5).
const sb = (name, size, segment, expect) => neg({ name, kind: 'segment_bounds', size, segment_size: DL_SEGMENT, block_size: 65536, ...(segment === undefined ? {} : { segment }), expect });
sb('segment_empty_file', 0, 0, { segments: 1, offset: 0, length: 0, first_block: 0, final: true });
sb('segment_first_of_two', dlSize, 0, { segments: 2, offset: 0, length: DL_SEGMENT, first_block: 0, final: false });
sb('segment_last_of_two', dlSize, 1, { segments: 2, offset: DL_SEGMENT, length: 70000, first_block: 16, final: true });
sb('segment_exact_multiple', 2 * DL_SEGMENT, 1, { segments: 2, offset: DL_SEGMENT, length: DL_SEGMENT, first_block: 16, final: true });
sb('segment_missing_means_zero', 100, undefined, { segments: 1, offset: 0, length: 100, first_block: 0, final: true });
sb('segment_past_end', dlSize, 2, { error: 'segment_out_of_range' });
sb('segment_negative', dlSize, -1, { error: 'segment_out_of_range' });
sb('segment_not_integer', dlSize, '1', { error: 'segment_out_of_range' });
sb('segment_fractional', dlSize, 0.5, { error: 'segment_out_of_range' });

// Manifest and carrier consistency (9.3, 7.2.1).
const entry = reqUpload.files.f0;
const mc = (name, carrier, parts, envelope, expect) => neg({ name, kind: 'manifest_check', carrier, parts, envelope, expect });
mc('manifest_ok', 'multipart', ['f0'], { files: { f0: entry } }, { ok: true });
mc('manifest_extra_part', 'multipart', ['f0', 'f1'], { files: { f0: entry } }, { error: 'file_manifest' });
mc('manifest_missing_part', 'multipart', [], { files: { f0: entry } }, { error: 'file_manifest' });
mc('manifest_no_files_with_part', 'multipart', ['f0'], {}, { error: 'file_manifest' });
mc('manifest_no_files_no_parts', 'multipart', [], {}, { ok: true });
mc('manifest_wrong_block_size', 'multipart', ['f0'], { files: { f0: { ...entry, block_size: 4096 } } }, { error: 'file_manifest' });
mc('manifest_short_prefix', 'multipart', ['f0'], { files: { f0: { ...entry, prefix: b64(new Uint8Array(15)) } } }, { error: 'file_manifest' });
mc('manifest_empty_field', 'multipart', ['f0'], { files: { f0: { ...entry, field: '' } } }, { error: 'file_manifest' });
mc('manifest_negative_size', 'multipart', ['f0'], { files: { f0: { ...entry, size: -1 } } }, { error: 'file_manifest' });
mc('manifest_string_size', 'multipart', ['f0'], { files: { f0: { ...entry, size: '100' } } }, { error: 'file_manifest' });
mc('manifest_files_outside_multipart', 'json_body', [], { files: { f0: entry } }, { error: 'file_manifest' });
mc('raw_body_ok', 'proof_with_body', [], { body: reqRawBody.body }, { ok: true });
mc('raw_body_descriptor_without_body', 'proof', [], { body: reqRawBody.body }, { error: 'file_manifest' });
mc('raw_body_missing_descriptor', 'proof_with_body', [], {}, { error: 'plain_body' });
mc('raw_body_wrong_block_size', 'proof_with_body', [], { body: { ...reqRawBody.body, block_size: 1 } }, { error: 'file_manifest' });
mc('raw_body_missing_type', 'proof_with_body', [], { body: { prefix: reqRawBody.body.prefix, block_size: 65536, size: 100 } }, { error: 'file_manifest' });

add('negative.json', {
  description: 'Verification vectors: each case runs one procedure of the spec and states the expected outcome (success or error code).',
  spec_section: '6-9',
  kinds: {
    open_request: 'server opens a request payload (section 7.2) and checks the route (7.3, 6.10)',
    open_response: 'client opens a response payload and binds it to its request (7.5)',
    verify_handshake: 'client verifies a signed handshake (8.4)',
    binding: 'server derives the binding key from a client public key (6.6)',
    details_decision: 'client decides on a details answer (8.2)',
    open_blocks: 'receiver opens a run of file blocks (9.4)',
    state_change: 'client compares a verified details outcome with the session snapshot (8.6)',
    segment_bounds: 'server computes the segment of a download, or refuses it (9.5)',
    manifest_check: 'server checks envelope file fields against the carrier and parts (7.2.1, 9.3)',
    plain_allowed: 'client decides whether a route may be sent in plain on SECURE: path made relative to the apiBase path, then both lists must match (8.5)',
    exclusions_cover: 'server checks that published exclusions are covered by its exclusions (7.8)',
    body_carrier: 'client decides how a string body is sealed: data, raw body or refusal (8.5)'
  },
  cases: negatives
});

// ---- write or check ----
mkdirSync(OUT, { recursive: true });
let differ = 0;
for (const [name, content] of Object.entries(files)) {
  const body = JSON.stringify({ spec: VERSION, file: name, ...content }, null, 2) + '\n';
  const path = join(OUT, name);
  if (CHECK) {
    let current = '';
    try {
      current = readFileSync(path, 'utf8');
    } catch {}
    if (current !== body) {
      console.error(`DIFFERS ${name}`);
      differ++;
    }
  } else {
    writeFileSync(path, body);
  }
}
const count = Object.values(files).reduce((n, f) => n + (f.cases?.length ?? 0) + (f.equal?.length ?? 0) + (f.paths?.length ?? 0) + (f.invalid?.length ?? 0) + (f.limits?.length ?? 0) + (f.pathological?.length ?? 0) + (f.captures?.length ?? 0) + (f.names?.length ?? 0), 0);
if (CHECK && differ) {
  console.error(`${differ} vector file(s) differ from the generator output`);
  process.exit(1);
}
console.log(`${CHECK ? 'checked' : 'wrote'} ${Object.keys(files).length} files, ${count} vectors`);
