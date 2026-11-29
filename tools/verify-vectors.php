<?php

// Independent verifier of the sealcomms-v1 vectors, written against SPEC.md with ext-sodium only.
// Usage: php tools/verify-vectors.php [vectors-dir]

declare(strict_types=1);

const V = 'sealcomms-v1';
const NONCE_BYTES = 24;
const MAC_BYTES = 16;
const BLOCK_OVERHEAD = 17;
const JSON_FLAGS = JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_LINE_TERMINATORS;

final class ProtocolError extends RuntimeException
{
}

$dir = $argv[1] ?? __DIR__ . '/../vectors';
$passed = 0;
$failures = [];

function check(string $label, bool $ok, string $detail = ''): void
{
    global $passed, $failures;
    if ($ok) {
        $passed++;
    } else {
        $failures[] = $label . ($detail !== '' ? " ({$detail})" : '');
    }
}

function load(string $dir, string $name): array
{
    $data = json_decode((string) file_get_contents("{$dir}/{$name}"), true, 512, JSON_THROW_ON_ERROR);
    if (($data['spec'] ?? null) !== V) {
        throw new RuntimeException("{$name}: wrong spec tag");
    }

    return $data;
}

// ---- primitives (SPEC.md section 6) ----

function b64(string $raw): string
{
    return base64_encode($raw);
}

// Strict standard base64 with padding: anything else is not a valid encoding.
function unb64(string $value): ?string
{
    if ($value === '' || strlen($value) % 4 !== 0 || !preg_match('/^[A-Za-z0-9+\/]+={0,2}$/', $value)) {
        return $value === '' ? '' : null;
    }
    $raw = base64_decode($value, true);

    return $raw === false || base64_encode($raw) !== $value ? null : $raw;
}

function timeString(int $t): string
{
    return gmdate('Y-m-d\TH:i:s\Z', $t);
}

function parseTime(mixed $value): ?int
{
    if (!is_string($value) || !preg_match('/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/', $value)) {
        return null;
    }
    $dt = DateTimeImmutable::createFromFormat('!Y-m-d\TH:i:s\Z', $value, new DateTimeZone('UTC'));

    return $dt !== false && timeString($dt->getTimestamp()) === $value ? $dt->getTimestamp() : null;
}

function minuteId(int $t): string
{
    return (string) intdiv($t, 60);
}

function keyId(string $publicKey): string
{
    return substr(hash('sha256', $publicKey), 0, 16);
}

function handshakeMessage(string $id, string $pub, string $expiresAt, string $audience): string
{
    return V . "\nhandshake\n{$id}\n{$pub}\n{$expiresAt}\n{$audience}";
}

function detailsMessage(string $state, string $kid, string $pub, string $signedAt, string $audience, string $params, string $exclusions): string
{
    return V . "\ndetails\n{$state}\n{$kid}\n{$pub}\n{$signedAt}\n{$audience}\n{$params}\n{$exclusions}";
}

const PARAM_ORDER = ['block_size', 'segment_size', 'parallel_segments', 'window_minutes', 'nonce_bytes', 'replay_ttl'];

function paramsString(mixed $p): ?string
{
    if (!is_array($p)) {
        return null;
    }
    $parts = [];
    foreach (PARAM_ORDER as $k) {
        if (!is_int($p[$k] ?? null) || $p[$k] < 1) {
            return null;
        }
        $parts[] = "{$k}={$p[$k]}";
    }

    return implode(';', $parts);
}

function exclusionsDigest(mixed $list): ?string
{
    if (!is_array($list) || !array_is_list($list) || array_filter($list, fn ($x) => !is_string($x)) !== []) {
        return null;
    }
    $list = array_values(array_unique($list));
    sort($list, SORT_STRING);

    return substr(hash('sha256', implode("\n", $list)), 0, 32);
}

function bindingKey(string $secret, string $peerPublic, bool $serverSide): string
{
    if (strlen($peerPublic) !== SODIUM_CRYPTO_BOX_PUBLICKEYBYTES) {
        throw new ProtocolError('handshake_invalid');
    }
    try {
        $shared = sodium_crypto_scalarmult($secret, $peerPublic);
    } catch (SodiumException) {
        throw new ProtocolError('handshake_invalid');
    }
    if (hash_equals(str_repeat("\0", 32), $shared)) {
        throw new ProtocolError('handshake_invalid');
    }
    $own = sodium_crypto_scalarmult_base($secret);
    [$client, $server] = $serverSide ? [$peerPublic, $own] : [$own, $peerPublic];

    return sodium_crypto_generichash(V . '/binding' . $client . $server, $shared, 32);
}

function minuteKey(string $binding, string $minute, string $dir): string
{
    if ($dir !== 'req' && $dir !== 'res') {
        throw new LogicException('direction');
    }

    return sodium_crypto_generichash(V . "/minute/{$dir}/" . $minute, $binding, 32);
}

function fileKey(string $minuteKey, string $prefix): string
{
    return sodium_crypto_generichash(V . '/file/' . $prefix, $minuteKey, 32);
}

function blockNonce(string $prefix, int $index): string
{
    return $prefix . pack('J', $index);
}

function seal(string $plain, string $key, string $nonce): string
{
    return b64($nonce . sodium_crypto_secretbox($plain, $nonce, $key));
}

function routeString(string $client, string $route, string $method, string $apiPath, string $minute, string $nonceB64): string
{
    return "{$client}\n{$route}\n" . strtoupper($method) . " {$apiPath}\n{$minute}\n{$nonceB64}";
}

function routeSignature(string $secret, string $string): string
{
    return b64(hash_hmac('sha256', $string, $secret, true));
}

function j(mixed $value): string
{
    return json_encode($value, JSON_FLAGS | JSON_THROW_ON_ERROR);
}

function requestEnvelope(array $c): string
{
    $files = '';
    if (isset($c['files'])) {
        $parts = [];
        foreach ($c['files'] as $part => $f) {
            $parts[] = j($part) . ':{"field":' . j($f['field']) . ',"name":' . j($f['name']) . ',"type":' . j($f['type'])
                . ',"size":' . j($f['size']) . ',"prefix":' . j($f['prefix']) . ',"block_size":' . j($f['block_size']) . '}';
        }
        $files = ',"files":{' . implode(',', $parts) . '}';
    }
    $body = isset($c['body'])
        ? ',"body":{"prefix":' . j($c['body']['prefix']) . ',"block_size":' . j($c['body']['block_size']) . ',"size":' . j($c['body']['size']) . ',"type":' . j($c['body']['type']) . '}'
        : '';

    return '{"v":' . j(V) . ',"method":' . j($c['method']) . ',"path":' . j($c['path']) . ',"query":' . j($c['query'])
        . ',"minute":' . j($c['minute'])
        . (isset($c['segment']) ? ',"segment":' . j($c['segment']) : '')
        . $files . $body
        . ',"data":' . $c['data_json'] . '}';
}

function responseEnvelope(array $c): string
{
    $file = '';
    if (isset($c['file'])) {
        $d = $c['file'];
        $file = ',"file":{"name":' . j($d['name']) . ',"type":' . j($d['type']) . ',"size":' . j($d['size'])
            . ',"segment":' . j($d['segment']) . ',"segments":' . j($d['segments']) . ',"segment_size":' . j($d['segment_size'])
            . ',"first_block":' . j($d['first_block']) . ',"block_size":' . j($d['block_size'])
            . ',"prefix":' . j($d['prefix']) . ',"etag":' . j($d['etag']) . '}';
    }

    return '{"v":' . j(V) . ',"rid":' . j($c['request_nonce_b64']) . ',"method":' . j($c['request_method'])
        . ',"path":' . j($c['request_path']) . ',"minute":' . j($c['minute']) . ',"status":' . j($c['status'])
        . ',"headers":' . headersJson($c['headers']) . $file . ',"data":' . $c['data_json'] . '}';
}

function headersJson(array $h): string
{
    ksort($h, SORT_STRING);
    $parts = [];
    foreach ($h as $k => $v) {
        $parts[] = j((string) $k) . ':' . j($v);
    }

    return '{' . implode(',', $parts) . '}';
}

// Strict JSON (6.11): valid UTF-8, no duplicate keys, no lone surrogates, nothing after the value.
function strictJson(string $text): mixed
{
    if (!mb_check_encoding($text, 'UTF-8')) {
        throw new ProtocolError('json');
    }
    try {
        $value = json_decode($text, true, 1024, JSON_THROW_ON_ERROR);
    } catch (JsonException) {
        throw new ProtocolError('json');
    }
    $i = 0;
    scanValue($text, $i);
    skipWs($text, $i);
    if ($i !== strlen($text)) {
        throw new ProtocolError('json');
    }

    return $value;
}

function skipWs(string $t, int &$i): void
{
    while ($i < strlen($t) && strpos(" \t\r\n", $t[$i]) !== false) {
        $i++;
    }
}

function scanString(string $t, int &$i): string
{
    $start = $i++;
    while ($t[$i] !== '"') {
        $i += $t[$i] === '\\' ? 2 : 1;
    }
    $i++;

    return json_decode(substr($t, $start, $i - $start));
}

function scanValue(string $t, int &$i, int $depth = 1): void
{
    skipWs($t, $i);
    $c = $t[$i];
    if (($c === '{' || $c === '[') && $depth > 500) {
        throw new ProtocolError('json');
    }
    if ($c === '{') {
        $i++;
        $keys = [];
        skipWs($t, $i);
        if ($t[$i] === '}') {
            $i++;

            return;
        }
        while (true) {
            skipWs($t, $i);
            $k = scanString($t, $i);
            if (isset($keys[$k])) {
                throw new ProtocolError('json');
            }
            $keys[$k] = true;
            skipWs($t, $i);
            $i++; // ':'
            scanValue($t, $i, $depth + 1);
            skipWs($t, $i);
            if ($t[$i++] === '}') {
                return;
            }
        }
    }
    if ($c === '[') {
        $i++;
        skipWs($t, $i);
        if ($t[$i] === ']') {
            $i++;

            return;
        }
        while (true) {
            scanValue($t, $i, $depth + 1);
            skipWs($t, $i);
            if ($t[$i++] === ']') {
                return;
            }
        }
    }
    if ($c === '"') {
        scanString($t, $i);

        return;
    }
    while ($i < strlen($t) && strpos(",]} \t\r\n", $t[$i]) === false) {
        $i++;
    }
}

function pattern(int $n, int $seed): string
{
    $out = '';
    for ($i = 0; $i < $n; $i++) {
        $out .= chr(($i * 31 + 7 + $seed) & 0xff);
    }

    return $out;
}

// ---- procedures (SPEC.md sections 7-9) ----

function normalizePath(string $path): string
{
    return $path === '/' ? $path : (rtrim($path, '/') === '' ? '/' : rtrim($path, '/'));
}

function normalizeQuery(string $query): array
{
    $pairs = [];
    foreach (explode('&', $query) as $part) {
        if ($part === '') {
            continue;
        }
        [$name, $value] = array_pad(explode('=', $part, 2), 2, '');
        $pairs[] = [percentDecode($name), percentDecode($value)];
    }
    // Stable sort by base name (before the first "["): pairs sharing a base keep their order (usort is stable since PHP 8.0).
    $base = fn (string $n) => explode('[', $n, 2)[0];
    usort($pairs, fn ($a, $b) => strcmp($base($a[0]), $base($b[0])));

    return $pairs;
}

function percentDecode(string $s): string
{
    $s = str_replace('+', ' ', $s);

    return preg_replace_callback('/%([0-9A-Fa-f]{2})/', fn ($m) => chr(hexdec($m[1])), $s);
}

/** @return array{envelope: array, nonce: string, minute: string, key: string} */
function tryOpen(string $binding, string $box, string $nonce, int $at, string $mismatchCode, string $invalidCode, string $dir): ?array
{
    $minute = minuteId($at);
    $key = minuteKey($binding, $minute, $dir);
    $plain = sodium_crypto_secretbox_open($box, $nonce, $key);
    if ($plain === false) {
        return null;
    }
    try {
        $envelope = strictJson($plain);
    } catch (ProtocolError) {
        throw new ProtocolError($invalidCode);
    }
    if (!is_array($envelope) || array_is_list($envelope) || ($envelope['v'] ?? null) !== V) {
        throw new ProtocolError($invalidCode);
    }
    if (($envelope['minute'] ?? null) !== $minute) {
        throw new ProtocolError($mismatchCode);
    }

    return ['envelope' => $envelope, 'nonce' => $nonce, 'minute' => $minute, 'key' => $key];
}

function splitPayload(string $payload, string $code): array
{
    $raw = unb64($payload);
    if ($raw === null || strlen($raw) < NONCE_BYTES + MAC_BYTES) {
        throw new ProtocolError($code);
    }

    return [substr($raw, 0, NONCE_BYTES), substr($raw, NONCE_BYTES)];
}

function openRequestPayload(string $binding, string $payload, int $now, int $probe = 10): array
{
    [$nonce, $box] = splitPayload($payload, 'invalid_payload');
    foreach ([0, -60, 60] as $delta) {
        $opened = tryOpen($binding, $box, $nonce, $now + $delta, 'window_expired', 'invalid_payload', 'req');
        if ($opened !== null) {
            $e = $opened['envelope'];
            if (!is_string($e['method'] ?? null) || !is_string($e['path'] ?? null) || !is_string($e['query'] ?? null)) {
                throw new ProtocolError('invalid_payload');
            }

            return $opened;
        }
    }
    for ($offset = -$probe; $offset <= $probe; $offset++) {
        if (abs($offset) > 1 && sodium_crypto_secretbox_open($box, $nonce, minuteKey($binding, minuteId($now + $offset * 60), 'req')) !== false) {
            throw new ProtocolError('window_expired');
        }
    }
    throw new ProtocolError('invalid_payload');
}

function verifyRoute(array $secrets, ?string $client, string $route, string $method, string $path, string $nonceB64, ?string $signature, int $now): bool
{
    if ($client === null || $signature === null || !isset($secrets[$client])) {
        return false;
    }
    foreach ([0, -60, 60] as $delta) {
        $expected = routeSignature($secrets[$client], routeString($client, $route, $method, normalizePath($path), minuteId($now + $delta), $nonceB64));
        if (hash_equals($expected, $signature)) {
            return true;
        }
    }

    return false;
}

function openRequest(array $c): array
{
    $binding = hex2bin($c['binding_hex']);
    routeLimits('path', normalizePath($c['request']['path']));
    $opened = openRequestPayload($binding, $c['payload'], $c['now'], $c['skew_probe_minutes'] ?? 10);
    $e = $opened['envelope'];
    $req = $c['request'];
    $method = $req['method'];
    $path = $req['path'];
    $headers = $req['headers'] ?? [];
    routeLimits('path', normalizePath($path));
    if (isset($headers['x-sealcomms-route'])) {
        routeLimits('path', normalizePath(explode(' ', $headers['x-sealcomms-route'], 2)[1] ?? ''));
    }

    if (($c['require_route_signature'] ?? false) && !isset($headers['x-sealcomms-route'])) {
        throw new ProtocolError('route_signature_required');
    }
    if (isset($headers['x-sealcomms-route'])) {
        $ok = verifyRoute(
            $c['bff_secrets'] ?? [],
            $headers['x-sealcomms-client'] ?? null,
            $headers['x-sealcomms-route'],
            $method,
            $path,
            b64($opened['nonce']),
            $headers['x-sealcomms-route-signature'] ?? null,
            $c['now']
        );
        if (!$ok) {
            throw new ProtocolError('route_signature');
        }
        if (isset($c['bff_routes']) && !routeAllowed($c['bff_routes'][$headers['x-sealcomms-client']] ?? [], $headers['x-sealcomms-route'], $method, normalizePath($path))) {
            throw new ProtocolError('route_not_allowed');
        }
        [$method, $path] = array_pad(explode(' ', $headers['x-sealcomms-route'], 2), 2, '');
    }
    if (array_key_exists('session_bff_client', $c)) {
        $client = isset($headers['x-sealcomms-route']) ? $headers['x-sealcomms-client'] : null;
        if ($client !== $c['session_bff_client']) {
            throw new ProtocolError('client_mismatch');
        }
    }

    if (!queryNamesValid($req['query'])) {
        throw new ProtocolError('invalid_query');
    }
    if (strtoupper($e['method']) !== strtoupper($method)
        || normalizePath($e['path']) !== normalizePath($path)
        || normalizeQuery($e['query']) !== normalizeQuery($req['query'])) {
        throw new ProtocolError('route_mismatch');
    }

    return $opened;
}

// Route patterns (4.6): returns captures, or null when there is no match; throws on an invalid pattern.
const MAX_PATH_BYTES = 2048;
const MAX_NAME_BYTES = 256;
const MAX_SEGMENTS = 64;

function splitSubject(string $type, string $subject): array
{
    return $type === 'path' ? ($subject === '/' ? [] : explode('/', substr($subject, 1))) : explode('.', $subject);
}

function routeLimits(string $type, string $subject): void
{
    $max = $type === 'path' ? MAX_PATH_BYTES : MAX_NAME_BYTES;
    if (strlen($subject) > $max || count(splitSubject($type, $subject)) > MAX_SEGMENTS) {
        throw new ProtocolError('route_too_long');
    }
}

function patternSegments(string $pattern): array
{
    if ($pattern === '' || preg_match('/[\x00-\x1f\x7f]/', $pattern)) {
        throw new InvalidArgumentException('empty or control');
    }
    $isPath = $pattern[0] === '/';
    try {
        routeLimits($isPath ? 'path' : 'name', $pattern);
    } catch (ProtocolError) {
        throw new InvalidArgumentException('too long');
    }
    $segments = splitSubject($isPath ? 'path' : 'name', $pattern);
    $names = [];
    $globs = 0;
    foreach ($segments as $seg) {
        if (preg_match('/^\{([a-z_][a-z0-9_]*)\}$/', $seg, $m)) {
            if (isset($names[$m[1]])) {
                throw new InvalidArgumentException('duplicate placeholder');
            }
            $names[$m[1]] = true;
        } elseif ($seg === '**') {
            $globs++;
        } elseif ($seg !== '*' && (str_contains($seg, '*') || str_contains($seg, '{') || str_contains($seg, '}'))) {
            throw new InvalidArgumentException('segment');
        }
    }
    if ($globs > 1) {
        throw new InvalidArgumentException('more than one **');
    }

    return [$isPath, $segments];
}

function captureValid(string $v): bool
{
    return $v !== '' && $v !== '.' && $v !== '..' && !preg_match('/%(2f|5c|2e)|[\x00-\x1f\x7f\\\\]/i', $v);
}

function matchPattern(string $pattern, string $subjectType, string $subject): ?array
{
    [$isPath, $pats] = patternSegments($pattern);
    if ($isPath !== ($subjectType === 'path')) {
        return null;
    }
    routeLimits($subjectType, $subject);
    $subs = splitSubject($subjectType, $subject);
    $glob = array_search('**', $pats, true);
    if ($glob === false) {
        return count($pats) === count($subs) ? matchFixed($pats, $subs) : null;
    }
    $head = array_slice($pats, 0, $glob);
    $tail = array_slice($pats, $glob + 1);
    if (count($subs) < count($head) + count($tail)) {
        return null;
    }
    $a = matchFixed($head, array_slice($subs, 0, count($head)));
    $b = matchFixed($tail, array_slice($subs, count($subs) - count($tail)));

    return $a === null || $b === null ? null : $a + $b;
}

// Linear: one pass over equally long segment lists.
function matchFixed(array $pats, array $subs): ?array
{
    $captures = [];
    foreach ($pats as $i => $p) {
        $s = $subs[$i];
        if ($p === '*') {
            if ($s === '') {
                return null;
            }
        } elseif (preg_match('/^\{(.+)\}$/', $p, $m)) {
            if (!captureValid($s)) {
                return null;
            }
            $captures[$m[1]] = $s;
        } elseif ($p !== $s) {
            return null;
        }
    }

    return $captures;
}

function routeAllowed(array $entries, string $browserRoute, string $apiMethod, string $apiPath): bool
{
    [$bMethod, $bPath] = array_pad(explode(' ', $browserRoute, 2), 2, '');
    foreach ($entries as $e) {
        [$pbm, $pbp] = explode(' ', $e['browser'], 2);
        [$pam, $pap] = explode(' ', $e['api'], 2);
        if (($pbm !== '*' && $pbm !== strtoupper($bMethod)) || ($pam !== '*' && $pam !== strtoupper($apiMethod))) {
            continue;
        }
        $bc = matchPattern($pbp, 'path', normalizePath($bPath));
        $ac = matchPattern($pap, 'path', $apiPath);
        if ($bc === null || $ac === null) {
            continue;
        }
        $same = true;
        foreach ($ac as $name => $value) {
            if (!array_key_exists($name, $bc) || $bc[$name] !== $value) {
                $same = false;
            }
        }
        if ($same) {
            return true;
        }
    }

    return false;
}

function exclusionsCovered(array $excluded, array $published): bool
{
    $paths = array_values(array_filter($excluded, fn ($p) => $p !== '' && $p[0] === '/'));
    foreach ($published as $p) {
        $wild = preg_match('/(^|\/)(\*|\*\*|\{[^}]*\})(\/|$)/', $p);
        $ok = in_array($p, $paths, true)
            || (!$wild && array_filter($paths, fn ($e) => matchPattern($e, 'path', $p) !== null) !== []);
        if (!$ok) {
            return false;
        }
    }

    return true;
}

function queryNamesValid(string $query): bool
{
    foreach (explode('&', $query) as $part) {
        if ($part === '') {
            continue;
        }
        $name = percentDecode(explode('=', $part, 2)[0]);
        if (!preg_match('/^[^ - .\[\]]+(\[[^ - .\[\]]*\])*$/', $name)) {
            return false;
        }
    }

    return true;
}

// Form fields with the bracket grammar of 7.3: "a[]" appends, "a[k]" nests.
function parseForm(string $body): array
{
    if (!queryNamesValid($body)) {
        throw new ProtocolError('refuse');
    }
    $out = [];
    foreach (explode('&', $body) as $part) {
        if ($part === '') {
            continue;
        }
        [$name, $value] = array_pad(explode('=', $part, 2), 2, '');
        $name = percentDecode($name);
        $value = percentDecode($value);
        preg_match_all('/\[([^\]]*)\]/', $name, $m);
        $keys = array_merge([explode('[', $name, 2)[0]], $m[1]);
        $node = &$out;
        $lastIndex = count($keys) - 1;
        foreach ($keys as $i => $k) {
            if ($k === '') {
                $node[] = $i === $lastIndex ? $value : [];
                $k = array_key_last($node);
            } elseif ($i === $lastIndex) {
                $node[$k] = $value;
            } else {
                $node[$k] ??= [];
            }
            $node = &$node[$k];
        }
        unset($node);
    }

    return $out;
}

function bodyCarrier(?string $type, string $body): array
{
    $media = $type === null ? null : strtolower(trim(explode(';', $type, 2)[0]));
    try {
        if ($media === 'application/x-www-form-urlencoded') {
            return ['carrier' => 'data', 'data' => parseForm($body)];
        }
        if ($media === null || $media === 'application/json' || str_ends_with($media, '+json')) {
            return ['carrier' => 'data', 'data' => strictJson($body)];
        }
    } catch (ProtocolError) {
        return ['carrier' => 'refuse'];
    }

    return ['carrier' => 'raw', 'type' => $type];
}

function relativeToBase(string $apiBase, string $path): ?string
{
    $base = rtrim((string) parse_url($apiBase, PHP_URL_PATH), '/');
    if ($base === '') {
        return $path;
    }
    if ($path === $base) {
        return '/';
    }

    return str_starts_with($path, $base . '/') ? substr($path, strlen($base)) : null;
}

function plainAllowed(array $published, array $local, string $path): bool
{
    $hit = fn (array $list) => array_filter($list, fn ($p) => matchPattern($p, 'path', $path) !== null) !== [];

    return $hit($published) && $hit($local);
}

// Client IP and rate key (13.3).
function inCidr(string $ip, string $cidr): bool
{
    [$net, $bits] = array_pad(explode('/', $cidr, 2), 2, null);
    $a = @inet_pton($ip);
    $b = @inet_pton($net);
    if ($a === false || $b === false || strlen($a) !== strlen($b)) {
        return false;
    }
    $bits = $bits === null ? strlen($a) * 8 : (int) $bits;
    $bytes = intdiv($bits, 8);
    if (substr($a, 0, $bytes) !== substr($b, 0, $bytes)) {
        return false;
    }
    $rem = $bits % 8;

    return $rem === 0 || ((ord($a[$bytes]) ^ ord($b[$bytes])) & (0xff << (8 - $rem)) & 0xff) === 0;
}

function canonicalIp(string $ip): ?string
{
    $raw = @inet_pton(trim($ip));
    if ($raw === false) {
        return null;
    }
    if (strlen($raw) === 16 && substr($raw, 0, 12) === str_repeat("\0", 10) . "\xff\xff") {
        return inet_ntop(substr($raw, 12));
    }

    return inet_ntop($raw);
}

function clientIp(string $peer, array $trusted, ?string $xff): string
{
    $peer = canonicalIp($peer);
    $isTrusted = fn (string $ip) => array_filter($trusted, fn ($c) => inCidr($ip, $c)) !== [];
    if (!$isTrusted($peer) || $xff === null) {
        return $peer;
    }
    $client = $peer;
    $entries = array_reverse(array_map('trim', explode(',', $xff)));
    foreach ($entries as $entry) {
        $ip = canonicalIp($entry);
        if ($ip === null) {
            return $client;
        }
        $client = $ip;
        if (!$isTrusted($ip)) {
            return $ip;
        }
    }

    return $client;
}

function rateKey(string $ip): string
{
    $raw = inet_pton($ip);
    if (strlen($raw) === 4) {
        return $ip;
    }

    return inet_ntop(substr($raw, 0, 8) . str_repeat("\0", 8)) . '/64';
}

function openResponse(array $c): array
{
    $binding = hex2bin($c['binding_hex']);
    [$nonce, $box] = splitPayload($c['payload'], 'response_invalid');
    foreach ([0, -60, 60] as $delta) {
        $opened = tryOpen($binding, $box, $nonce, $c['now'] + $delta, 'response_window', 'response_invalid', 'res');
        if ($opened === null) {
            continue;
        }
        $e = $opened['envelope'];
        if (($e['rid'] ?? null) !== $c['request']['nonce_b64']) {
            throw new ProtocolError('rid_mismatch');
        }
        // Sealed JSON always travels as HTTP 200; the status inside the envelope is the authoritative one.
        if (($e['method'] ?? null) !== $c['request']['method'] || ($e['path'] ?? null) !== $c['request']['path']
            || $c['http_status'] !== 200 || !is_int($e['status'] ?? null) || $e['status'] < 100 || $e['status'] > 599
            || !validHeaders($e['headers'] ?? null)) {
            throw new ProtocolError('response_invalid');
        }

        return $opened;
    }
    throw new ProtocolError('response_invalid');
}

function validHeaders(mixed $h): bool
{
    if (!is_array($h) || ($h !== [] && array_is_list($h))) {
        return false;
    }
    foreach ($h as $k => $v) {
        if (!is_string($k) || !preg_match('/^[a-z0-9!#$%&\'*+.^_`|~-]+$/', $k) || !is_string($v)) {
            return false;
        }
    }

    return true;
}

function pinnedKeys(array $list): array
{
    return array_values(array_filter(array_map(fn ($k) => ($raw = unb64($k)) !== null && strlen($raw) === 32 ? $raw : null, $list)));
}

function findSigner(string $message, mixed $signatureB64, array $pinned): ?string
{
    $sig = is_string($signatureB64) ? unb64($signatureB64) : null;
    if ($sig === null || strlen($sig) !== SODIUM_CRYPTO_SIGN_BYTES) {
        return null;
    }
    foreach ($pinned as $key) {
        if (sodium_crypto_sign_verify_detached($sig, $message, $key)) {
            return $key;
        }
    }

    return null;
}

function verifyHandshake(array $h, array $pinnedList, string $audience, int $now, bool $dev): array
{
    $invalid = ['result' => 'invalid'];
    foreach (['id', 'public_key', 'expires_at'] as $field) {
        if (!is_string($h[$field] ?? null)) {
            return $invalid;
        }
    }
    $expires = parseTime($h['expires_at']);
    if ($expires === null || $expires <= $now || $expires > $now + 300) {
        return $invalid;
    }
    $pub = unb64($h['public_key']);
    if ($pub === null || strlen($pub) !== 32) {
        return $invalid;
    }
    $pinned = pinnedKeys($pinnedList);
    if ($pinned === []) {
        return $dev ? ['result' => 'unverified'] : $invalid;
    }
    $signer = findSigner(handshakeMessage($h['id'], $h['public_key'], $h['expires_at'], $audience), $h['signature'] ?? null, $pinned);

    return $signer === null ? $invalid : ['result' => 'ok', 'signing_key_id' => keyId($signer)];
}

function decideDetails(array $response, array $pinnedList, string $audience, int $now, bool $dev): array
{
    $unavailable = ['outcome' => 'unavailable', 'verified' => false];
    $d = $response['sealcomms'] ?? null;
    if (!is_array($d) || ($d['version'] ?? null) !== V || !in_array($d['state'] ?? null, ['secure', 'plain', 'misconfigured'], true)) {
        return $unavailable;
    }
    $state = $d['state'];
    if ($state === 'secure') {
        $pub = is_string($d['public_key'] ?? null) ? unb64($d['public_key']) : null;
        if ($pub === null || strlen($pub) !== 32 || !is_string($d['key_id'] ?? null) || !is_string($d['signing_key_id'] ?? null)
            || paramsString($d['params'] ?? null) === null || exclusionsDigest($d['excluded_routes'] ?? null) === null) {
            return $unavailable;
        }
    }
    $outcome = $state === 'misconfigured' ? 'unavailable' : $state;
    $pinned = pinnedKeys($pinnedList);
    if ($pinned === []) {
        return $dev ? ['outcome' => $outcome, 'verified' => false] : $unavailable;
    }

    $statement = $d['statement'] ?? null;
    if ($statement === null) {
        return $unavailable + ['incident' => $state === 'plain' ? 'downgrade_attempt' : 'details_signature'];
    }
    $refused = $unavailable + ['incident' => 'details_signature'];
    $fields = ['state', 'key_id', 'public_key', 'signed_at', 'audience', 'params', 'exclusions', 'signing_key_id', 'signature'];
    if (!is_array($statement) || array_filter($fields, fn ($f) => !is_string($statement[$f] ?? null)) !== []) {
        return $refused;
    }
    if ($statement['audience'] !== $audience || $statement['state'] !== $state) {
        return $refused;
    }
    $signedAt = parseTime($statement['signed_at']);
    $window = $state === 'secure' ? 86400 : 300;
    if ($signedAt === null || abs($now - $signedAt) > $window) {
        return $refused;
    }
    $consistent = $state === 'secure'
        ? $statement['key_id'] === $d['key_id'] && $statement['public_key'] === $d['public_key']
            && $statement['params'] === paramsString($d['params']) && $statement['exclusions'] === exclusionsDigest($d['excluded_routes'])
        : $statement['key_id'] === '' && $statement['public_key'] === '' && $statement['params'] === '' && $statement['exclusions'] === '';
    if (!$consistent) {
        return $refused;
    }
    $message = detailsMessage($state, $statement['key_id'], $statement['public_key'], $statement['signed_at'], $statement['audience'], $statement['params'], $statement['exclusions']);
    $signer = findSigner($message, $statement['signature'], $pinned);
    if ($signer === null) {
        return $refused;
    }
    $id = keyId($signer);
    if ($statement['signing_key_id'] !== $id || ($state === 'secure' && $d['signing_key_id'] !== $id)) {
        return $refused;
    }

    return ['outcome' => $outcome, 'verified' => true, 'signing_key_id' => $id, 'signed_at' => $signedAt];
}

function openBlocks(string $wire, string $key, string $prefix, int $firstBlock, int $blockSize, ?int $expectedSize, bool $final): string
{
    $step = $blockSize + BLOCK_OVERHEAD;
    $out = '';
    $index = $firstBlock;
    $ended = false;
    $count = 0;
    for ($offset = 0; $offset < strlen($wire); $offset += $step) {
        if ($ended) {
            throw new ProtocolError('file_invalid');
        }
        $cipher = substr($wire, $offset, $step);
        $plain = sodium_crypto_secretbox_open($cipher, blockNonce($prefix, $index++), $key);
        if ($plain === false || $plain === '' || ($plain[0] !== "\x00" && $plain[0] !== "\x01")) {
            throw new ProtocolError('file_invalid');
        }
        $last = $plain[0] === "\x01";
        $data = substr($plain, 1);
        if (strlen($data) > $blockSize || (!$last && strlen($cipher) !== $step) || ($last && !$final)) {
            throw new ProtocolError('file_invalid');
        }
        $out .= $data;
        $ended = $last;
        $count++;
    }
    if ($count === 0 || ($final && !$ended) || ($expectedSize !== null && strlen($out) !== $expectedSize)) {
        throw new ProtocolError('file_invalid');
    }

    return $out;
}

function sealBlocks(string $key, string $prefix, string $data, int $firstBlock, int $blockSize, bool $final): array
{
    $blocks = [];
    $offset = 0;
    $index = $firstBlock;
    do {
        $chunk = substr($data, $offset, $blockSize);
        $offset += strlen($chunk);
        $last = $final && $offset >= strlen($data);
        $blocks[] = sodium_crypto_secretbox(($last ? "\x01" : "\x00") . $chunk, blockNonce($prefix, $index++), $key);
    } while ($offset < strlen($data));

    return $blocks;
}

function segmentBounds(int $size, int $segmentSize, int $blockSize, mixed $segment, bool $present): array
{
    $n = $present ? $segment : 0;
    $segments = max(1, (int) ceil($size / $segmentSize));
    if (!is_int($n) || $n < 0 || $n >= $segments) {
        throw new ProtocolError('segment_out_of_range');
    }
    $offset = $n * $segmentSize;

    return [
        'segments' => $segments,
        'offset' => $offset,
        'length' => max(0, min($segmentSize, $size - $offset)),
        'first_block' => intdiv($offset, $blockSize),
        'final' => $n === $segments - 1,
    ];
}

function manifestCheck(string $carrier, array $parts, array $envelope): void
{
    if (isset($envelope['files']) && $carrier !== 'multipart') {
        throw new ProtocolError('file_manifest');
    }
    if ($carrier === 'multipart') {
        $files = $envelope['files'] ?? [];
        $names = array_keys(is_array($files) ? $files : []);
        sort($names);
        sort($parts);
        if (!is_array($files) || $names !== $parts) {
            throw new ProtocolError('file_manifest');
        }
        foreach ($files as $entry) {
            fileDescriptorCheck($entry);
            if (!is_string($entry['field'] ?? null) || $entry['field'] === '') {
                throw new ProtocolError('file_manifest');
            }
        }
    }
    if ($carrier === 'proof_with_body' && !isset($envelope['body'])) {
        throw new ProtocolError('plain_body');
    }
    if (isset($envelope['body'])) {
        if ($carrier !== 'proof_with_body') {
            throw new ProtocolError('file_manifest');
        }
        bodyDescriptorCheck($envelope['body']);
    }
}

function fileDescriptorCheck(mixed $d): void
{
    $prefix = is_array($d) && is_string($d['prefix'] ?? null) ? unb64($d['prefix']) : null;
    if ($prefix === null || strlen($prefix) !== 16 || ($d['block_size'] ?? null) !== 65536 || !is_int($d['size'] ?? null) || $d['size'] < 0) {
        throw new ProtocolError('file_manifest');
    }
}

function bodyDescriptorCheck(mixed $d): void
{
    fileDescriptorCheck($d);
    if (!is_string($d['type'] ?? null) || $d['type'] === '') {
        throw new ProtocolError('file_manifest');
    }
}

function errorOf(callable $fn): ?string
{
    try {
        $fn();
    } catch (ProtocolError $e) {
        return $e->getMessage();
    }

    return null;
}

// ---- key ids ----
$keyIds = load($dir, 'key-ids.json');
$pub = [];
foreach ($keyIds['cases'] as $c) {
    if ($c['kind'] === 'x25519') {
        $p = sodium_crypto_scalarmult_base(unb64($c['secret_key_b64']));
    } else {
        $pair = sodium_crypto_sign_seed_keypair(hex2bin($c['seed_hex']));
        $secret = sodium_crypto_sign_secretkey($pair);
        check("key-ids/{$c['name']}/secret", b64($secret) === $c['secret_key_b64']);
        check("key-ids/{$c['name']}/secret-consistent", substr($secret, 32) === sodium_crypto_sign_publickey($pair));
        $p = sodium_crypto_sign_publickey($pair);
    }
    check("key-ids/{$c['name']}/public", b64($p) === $c['public_key_b64']);
    check("key-ids/{$c['name']}/id", keyId($p) === $c['key_id']);
    $pub[$c['name']] = $p;
}

// ---- binding ----
foreach (load($dir, 'binding.json')['cases'] as $c) {
    $client = hex2bin($c['client_secret_hex']);
    $server = hex2bin($c['server_ephemeral_secret_hex']);
    check("binding/{$c['name']}/client-public", b64(sodium_crypto_scalarmult_base($client)) === $c['client_public_b64']);
    check("binding/{$c['name']}/server-public", b64(sodium_crypto_scalarmult_base($server)) === $c['server_ephemeral_public_b64']);
    check("binding/{$c['name']}/shared", bin2hex(sodium_crypto_scalarmult($server, unb64($c['client_public_b64']))) === $c['shared_hex']);
    check("binding/{$c['name']}/server-side", bin2hex(bindingKey($server, unb64($c['client_public_b64']), true)) === $c['binding_hex']);
    check("binding/{$c['name']}/client-side", bin2hex(bindingKey($client, unb64($c['server_ephemeral_public_b64']), false)) === $c['binding_hex']);
}

// ---- minute ----
$minute = load($dir, 'minute.json');
foreach ($minute['cases'] as $c) {
    check("minute/{$c['time']}/id", minuteId($c['timestamp']) === $c['minute'] && timeString($c['timestamp']) === $c['time']);
    check("minute/{$c['time']}/req-key", bin2hex(minuteKey(hex2bin($minute['binding_hex']), $c['minute'], 'req')) === $c['request_minute_key_hex']);
    check("minute/{$c['time']}/res-key", bin2hex(minuteKey(hex2bin($minute['binding_hex']), $c['minute'], 'res')) === $c['response_minute_key_hex']);
    check("minute/{$c['time']}/directions-differ", $c['request_minute_key_hex'] !== $c['response_minute_key_hex']);
}

// ---- handshake ----
foreach (load($dir, 'handshake.json')['cases'] as $c) {
    $h = $c['handshake'];
    $msg = handshakeMessage($h['id'], $h['public_key'], $h['expires_at'], $c['audience']);
    $secret = unb64($c['signing_secret_key_b64']);
    check("handshake/{$c['name']}/message", $msg === $c['message'] && bin2hex($msg) === $c['message_hex']);
    check("handshake/{$c['name']}/signature", b64(sodium_crypto_sign_detached($msg, $secret)) === $h['signature']);
    check("handshake/{$c['name']}/key-id", keyId(sodium_crypto_sign_publickey_from_secretkey($secret)) === $h['signing_key_id']);
    check("handshake/{$c['name']}/id-format", (bool) preg_match('/^[A-Za-z0-9_-]{43}$/', $h['id']));
}

// ---- details ----
foreach (load($dir, 'details.json')['cases'] as $c) {
    $d = $c['response']['sealcomms'];
    $s = $d['statement'];
    $msg = detailsMessage($s['state'], $s['key_id'], $s['public_key'], $s['signed_at'], $s['audience'], $s['params'], $s['exclusions']);
    $secret = unb64($c['signing_secret_key_b64']);
    check("details/{$c['name']}/message", $msg === $c['message'] && bin2hex($msg) === $c['message_hex']);
    check("details/{$c['name']}/signature", b64(sodium_crypto_sign_detached($msg, $secret)) === $s['signature']);
    check("details/{$c['name']}/state", $s['state'] === $d['state']);
    if ($d['state'] === 'secure') {
        check("details/{$c['name']}/key-id", keyId(unb64($d['public_key'])) === $d['key_id'] && $s['key_id'] === $d['key_id']);
    } else {
        check("details/{$c['name']}/empty-keys", $s['key_id'] === '' && $s['public_key'] === '' && !isset($d['public_key']));
    }
}

// ---- request envelopes ----
$requests = [];
foreach (load($dir, 'request-envelope.json')['cases'] as $c) {
    $requests[$c['name']] = $c;
    $mk = minuteKey(hex2bin($c['binding_hex']), minuteId($c['timestamp']), 'req');
    check("request/{$c['name']}/minute", minuteId($c['timestamp']) === $c['minute'] && bin2hex($mk) === $c['minute_key_hex']);
    $plain = requestEnvelope($c);
    check("request/{$c['name']}/plaintext", $plain === $c['plaintext'], $plain);
    check("request/{$c['name']}/seal", seal($plain, $mk, unb64($c['nonce_b64'])) === $c['payload']);
    $opened = openRequestPayload(hex2bin($c['binding_hex']), $c['payload'], $c['timestamp']);
    check("request/{$c['name']}/open", $opened['envelope']['method'] === $c['method'] && $opened['envelope']['data'] === json_decode($c['data_json'], true));
}

// ---- response envelopes ----
foreach (load($dir, 'response-envelope.json')['cases'] as $c) {
    $mk = minuteKey(hex2bin($c['binding_hex']), minuteId($c['timestamp']), 'res');
    check("response/{$c['name']}/minute-key", bin2hex($mk) === $c['minute_key_hex']);
    $plain = responseEnvelope($c);
    check("response/{$c['name']}/plaintext", $plain === $c['plaintext'], $plain);
    check("response/{$c['name']}/seal", seal($plain, $mk, unb64($c['nonce_b64'])) === $c['payload']);
    $opened = openResponse([
        'binding_hex' => $c['binding_hex'],
        'payload' => $c['payload'],
        'now' => $c['timestamp'],
        'http_status' => 200,
        'request' => ['nonce_b64' => $c['request_nonce_b64'], 'method' => $c['request_method'], 'path' => $c['request_path']],
    ]);
    check("response/{$c['name']}/open", $opened['envelope']['status'] === $c['status']);
}

// ---- file blocks ----
foreach (load($dir, 'file-blocks.json')['cases'] as $c) {
    $prefix = unb64($c['prefix_b64']);
    $key = fileKey(hex2bin($c['minute_key_hex']), $prefix);
    check("file/{$c['name']}/key", bin2hex($key) === $c['file_key_hex']);
    $p = $c['plaintext'];
    $data = $p['pattern'] === 'empty' ? '' : pattern($p['length'], $p['seed']);
    if (isset($p['range'])) {
        $data = substr($data, $p['range'][0], $p['range'][1] - $p['range'][0]);
    }
    check("file/{$c['name']}/plaintext", hash('sha256', $data) === $c['plaintext_sha256'] && strlen($data) === $c['plain_length']);
    check("file/{$c['name']}/nonce", bin2hex(blockNonce($prefix, $c['first_block'])) === $c['first_block_nonce_hex']);
    $blocks = sealBlocks($key, $prefix, $data, $c['first_block'], $c['block_size'], $c['final']);
    $wire = implode('', $blocks);
    $expectedLength = strlen($data) + max(1, (int) ceil(strlen($data) / $c['block_size'])) * BLOCK_OVERHEAD;
    check("file/{$c['name']}/length", strlen($wire) === $c['wire_length'] && $expectedLength === $c['wire_length'] && count($blocks) === $c['block_count']);
    check("file/{$c['name']}/wire", hash('sha256', $wire) === $c['wire_sha256'] && (!isset($c['wire_hex']) || bin2hex($wire) === $c['wire_hex']));
    if (isset($c['first_wire_block_sha256'])) {
        check("file/{$c['name']}/edges", hash('sha256', $blocks[0]) === $c['first_wire_block_sha256']
            && bin2hex(substr($blocks[0], 0, 48)) === $c['first_wire_block_head_hex']
            && hash('sha256', end($blocks)) === $c['last_wire_block_sha256']);
    }
    check("file/{$c['name']}/open", openBlocks($wire, $key, $prefix, $c['first_block'], $c['block_size'], strlen($data), $c['final']) === $data);
}

// ---- BFF route ----
$bff = load($dir, 'bff-route.json');
check('bff/secrets-differ', count(array_unique($bff['secrets'])) === count($bff['secrets']) && min(array_map('strlen', $bff['secrets'])) >= 32);
foreach ($bff['cases'] as $c) {
    $str = routeString($c['client'], $c['route'], $c['api_method'], $c['api_path'], minuteId($c['timestamp']), $c['nonce_b64']);
    check("bff/{$c['name']}/string", $str === $c['string_to_sign'] && $c['minute'] === minuteId($c['timestamp']));
    check("bff/{$c['name']}/signature", routeSignature($bff['secrets'][$c['client']], $str) === $c['signature']);
    check("bff/{$c['name']}/verify", verifyRoute($bff['secrets'], $c['client'], $c['route'], $c['api_method'], $c['api_path'], $c['nonce_b64'], $c['signature'], $c['timestamp'] + 59));
}

// ---- query ----
$query = load($dir, 'query.json');
foreach ($query['cases'] as $c) {
    check("query/{$c['name']}", normalizeQuery($c['query']) === $c['normalized'], j(normalizeQuery($c['query'])));
}
foreach ($query['paths'] as $c) {
    check("path/{$c['path']}", normalizePath($c['path']) === $c['normalized'], normalizePath($c['path']));
}
foreach ($query['names'] as $c) {
    check("query-name/{$c['query']}", queryNamesValid($c['query']) === $c['valid']);
}
foreach ($query['equal'] as $i => $c) {
    check("query/equal-{$i}", (normalizeQuery($c['a']) === normalizeQuery($c['b'])) === $c['equal']);
}

// ---- route patterns ----
$patterns = load($dir, 'route-patterns.json');
foreach ($patterns['cases'] as $i => $c) {
    check("pattern/{$i}/{$c['pattern']}", (matchPattern($c['pattern'], $c['subject_type'], $c['subject']) !== null) === $c['match']);
}
foreach ($patterns['invalid'] as $i => $p) {
    $invalid = false;
    try {
        patternSegments($p);
    } catch (InvalidArgumentException) {
        $invalid = true;
    }
    check("pattern/invalid-{$i}", $invalid, $p);
}

foreach ($patterns['limits'] as $c) {
    $r = errorOf(fn () => routeLimits($c['subject_type'], $c['subject']));
    check("pattern/limit/{$c['name']}", ($r ?? 'ok') === $c['expect'], (string) $r);
}
foreach ($patterns['pathological'] as $i => $c) {
    $t = hrtime(true);
    $m = matchPattern($c['pattern'], $c['subject_type'], $c['subject']) !== null;
    check("pattern/pathological-{$i}", $m === $c['match'] && hrtime(true) - $t < 50_000_000);
}
foreach ($patterns['captures'] as $i => $c) {
    check("pattern/capture-{$i}", captureValid($c['value']) === $c['valid'], $c['value']);
}

// ---- handshake buckets ----
$hb = load($dir, 'handshake-buckets.json');
foreach (['v4', 'v6'] as $fam) {
    foreach ($hb['shares'][$fam] as $bits => $share) {
        check("buckets/limit/{$fam}/{$bits}", max(1, intdiv($hb['cap'] * $share, 100)) === $hb['limits'][$fam][$bits]);
    }
}
foreach ($hb['cases'] as $c) {
    $ip = canonicalIp($c['ip']);
    $raw = inet_pton($ip);
    $keys = [];
    $mask = function (string $raw, int $bits): string {
        $out = '';
        for ($i = 0; $i < strlen($raw); $i++) {
            $keep = max(0, min(8, $bits - 8 * $i));
            $out .= chr(ord($raw[$i]) & ((0xff << (8 - $keep)) & 0xff));
        }

        return inet_ntop($out);
    };
    if (strlen($raw) === 4) {
        foreach ([32, 24] as $b) {
            $keys[] = "v4/{$b}:" . $mask($raw, $b);
        }
    } else {
        foreach ([64, 56, 48] as $b) {
            $keys[] = "v6/{$b}:" . $mask($raw, $b);
        }
    }
    check("buckets/{$c['ip']}", $keys === $c['buckets'], j($keys));
}

// ---- client IP ----
foreach (load($dir, 'client-ip.json')['cases'] as $c) {
    $ip = clientIp($c['peer'], $c['trusted_proxies'], $c['x_forwarded_for']);
    check("client-ip/{$c['name']}", $ip === $c['expect']['client_ip'] && rateKey($ip) === $c['expect']['rate_key'], $ip . ' ' . rateKey($ip));
}

// ---- negative and edge cases ----
foreach (load($dir, 'negative.json')['cases'] as $c) {
    $label = "negative/{$c['name']}";
    $expect = $c['expect'];
    switch ($c['kind']) {
        case 'open_request':
        case 'open_response':
            $result = null;
            $error = errorOf(function () use ($c, &$result) {
                $result = $c['kind'] === 'open_request' ? openRequest($c) : openResponse($c);
            });
            if (isset($expect['error'])) {
                check($label, $error === $expect['error'], (string) $error);
            } else {
                check($label, $error === null && (!isset($expect['minute']) || $result['minute'] === $expect['minute'])
                    && (!isset($expect['status']) || $result['envelope']['status'] === $expect['status']), (string) $error);
            }
            break;
        case 'verify_handshake':
            $r = verifyHandshake($c['handshake'], $c['pinned_keys'], $c['audience'], $c['now'], $c['dev']);
            check($label, $r === $expect, j($r));
            break;
        case 'binding':
            $error = errorOf(fn () => bindingKey(hex2bin($c['server_ephemeral_secret_hex']), (string) unb64($c['client_public_b64']), true));
            check($label, $error === $expect['error'], (string) $error);
            break;
        case 'details_decision':
            $r = decideDetails($c['response'], $c['pinned_keys'], $c['audience'], $c['now'], $c['dev']);
            check($label, $r === $expect, j($r));
            break;
        case 'state_change':
            // Only a verified secure/plain outcome can change the state; the signing key is not part of it.
            $cur = $c['current'];
            $snap = $c['snapshot'];
            $ends = in_array($cur['outcome'], ['secure', 'plain'], true)
                && ($cur['outcome'] !== $snap['state'] || ($cur['outcome'] === 'secure' && $cur['key_id'] !== $snap['key_id']));
            check($label, $ends === $expect['ends_session']);
            break;
        case 'body_carrier':
            $r = bodyCarrier($c['content_type'], $c['body']);
            check($label, $r === $expect, j($r));
            break;
        case 'exclusions_cover':
            check($label, exclusionsCovered($c['excluded'], $c['published']) === $expect['covered']);
            break;
        case 'plain_allowed':
            $rel = relativeToBase($c['api_base'], normalizePath($c['path']));
            check($label, ($rel !== null && plainAllowed($c['published'], $c['local'], $rel)) === $expect['allowed']);
            break;
        case 'segment_bounds':
            $r = errorOf(function () use ($c, &$out) {
                $out = segmentBounds($c['size'], $c['segment_size'], $c['block_size'], array_key_exists('segment', $c) ? $c['segment'] : null, array_key_exists('segment', $c));
            });
            check($label, isset($expect['error']) ? $r === $expect['error'] : ($r === null && $out === $expect), (string) $r);
            break;
        case 'manifest_check':
            $r = errorOf(fn () => manifestCheck($c['carrier'], $c['parts'], $c['envelope']));
            check($label, isset($expect['error']) ? $r === $expect['error'] : $r === null, (string) $r);
            break;
        case 'open_blocks':
            $out = null;
            $error = errorOf(function () use ($c, &$out) {
                $out = openBlocks(hex2bin($c['wire_hex']), hex2bin($c['file_key_hex']), unb64($c['prefix_b64']), $c['first_block'], $c['block_size'], $c['expected_size'], $c['final']);
            });
            check($label, isset($expect['error']) ? $error === $expect['error'] : ($error === null && hash('sha256', $out) === $expect['plaintext_sha256']), (string) $error);
            break;
        default:
            check($label, false, 'unknown kind');
    }
}

if ($failures !== []) {
    fwrite(STDERR, "FAILED " . count($failures) . " check(s):\n  " . implode("\n  ", $failures) . "\n");
    exit(1);
}
echo "OK {$passed} checks passed\n";
