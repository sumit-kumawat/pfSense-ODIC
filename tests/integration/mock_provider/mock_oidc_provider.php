<?php
/**
 * tests/integration/mock_provider/mock_oidc_provider.php
 *
 * Mock OpenID Connect provider for integration testing.
 *
 * Simulates a minimal OIDC provider sufficient to exercise the
 * pfSense-pkg-oauth2 flow:
 *   - Discovery document
 *   - JWKS (real RSA key, generated on first run; persisted to disk)
 *   - /authorize: auto-approves and redirects to redirect_uri with a code
 *   - /token: validates Basic auth + PKCE, returns a signed ID token
 *   - /logout: RP-initiated logout (redirect to post_logout_redirect_uri)
 *
 * Run with:
 *   php -S 127.0.0.1:8099 mock_oidc_provider.php
 *
 * The provider issues codes for any user that requests authorization.
 * This is TEST ONLY — not suitable for production.
 *
 * Security note: the mock generates a persistent RSA keypair on first
 * run, stored in .mock_oidc_key.pem in the same directory. The private
 * key is used to sign ID tokens; the public components are served in
 * the JWKS.
 */

$base_dir = __DIR__;

// --- Generate or load the mock RSA keypair ---
$key_file = $base_dir . '/.mock_oidc_key.pem';
if (!file_exists($key_file)) {
    $res = openssl_pkey_new([
        'private_key_bits' => 2048,
        'private_key_type' => OPENSSL_KEYTYPE_RSA,
    ]);
    openssl_pkey_export($res, $pem);
    file_put_contents($key_file, $pem, LOCK_EX);
    chmod($key_file, 0600);
} else {
    $pem = file_get_contents($key_file);
}

$key_details = openssl_pkey_get_details(openssl_pkey_get_private($pem));
$n = $key_details['rsa']['n'];
$e = $key_details['rsa']['e'];

function b64url(string $data): string {
    return rtrim(strtr(base64_encode($data), '+/', '-_'), '=');
}

// --- Configuration (must match the test authserver config) ---
$issuer = 'http://127.0.0.1:8099';
$client_id = 'pfsense-mock-client';
$client_secret = 'mock-secret-do-not-use-in-prod';
$allowed_redirect = 'http://127.0.0.1:9090/oauth2/callback';
// In tests, redirect URIs may differ; allow any registered URI via a file.
$redirects_file = $base_dir . '/.mock_redirects.txt';
$redirects = is_file($redirects_file) ? array_map('trim', file($redirects_file, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES)) : [$allowed_redirect];

// --- Issue store: code → [challenge, nonce, claims, exp] ---
// The mock provider must remember the PKCE challenge + nonce for each
// issued code to validate the token request. Store in a JSON file keyed
// by code hash.
$store_file = $base_dir . '/.mock_codes.json';
$codes = is_file($store_file) ? (json_decode(file_get_contents($store_file), true) ?: []) : [];
// Prune expired codes
$now = time();
$codes = array_filter($codes, fn($c) => $c['exp'] > $now);

function save_codes(array $codes, string $file): void {
    file_put_contents($file, json_encode($codes), LOCK_EX);
}

$uri = parse_url($_SERVER['REQUEST_URI'], PHP_URL_PATH);
$method = $_SERVER['REQUEST_METHOD'];

// ---------- Discovery ----------
if ($uri === '/.well-known/openid-configuration') {
    header('Content-Type: application/json');
    echo json_encode([
        'issuer' => $issuer,
        'authorization_endpoint' => $issuer . '/authorize',
        'token_endpoint' => $issuer . '/token',
        'jwks_uri' => $issuer . '/jwks',
        'end_session_endpoint' => $issuer . '/logout',
        'scopes_supported' => ['openid', 'profile', 'email'],
        'response_types_supported' => ['code'],
        'code_challenge_methods_supported' => ['S256'],
        'id_token_signing_alg_values_supported' => ['RS256'],
    ]);
    exit;
}

// ---------- JWKS ----------
if ($uri === '/jwks') {
    header('Content-Type: application/json');
    echo json_encode([
        'keys' => [[
            'kty' => 'RSA',
            'kid' => 'mock-key-1',
            'use' => 'sig',
            'alg' => 'RS256',
            'n' => b64url($n),
            'e' => b64url($e),
        ]],
    ]);
    exit;
}

// ---------- Authorize ----------
if ($uri === '/authorize') {
    // Validate required params
    if (($_GET['response_type'] ?? '') !== 'code') {
        http_response_code(400);
        echo 'invalid request: response_type must be code';
        exit;
    }
    if (!in_array($_GET['redirect_uri'] ?? '', $redirects, true)) {
        http_response_code(400);
        echo 'invalid redirect_uri (not registered)';
        exit;
    }
    if (!isset($_GET['code_challenge']) || ($_GET['code_challenge_method'] ?? '') !== 'S256') {
        http_response_code(400);
        echo 'PKCE S256 required';
        exit;
    }

    // Auto-approve (mock: no consent screen)
    $code = 'mock-' . bin2hex(random_bytes(16));
    $codes[$code] = [
        'challenge' => $_GET['code_challenge'],
        'nonce' => $_GET['nonce'] ?? '',
        'client_id' => $_GET['client_id'] ?? '',
        'redirect_uri' => $_GET['redirect_uri'],
        'exp' => time() + 120,
        'claims' => [
            'sub' => 'mockuser@conzex.com',
            'preferred_username' => 'mockuser',
            'name' => 'Mock User',
            'email' => 'mockuser@conzex.com',
            'groups' => ['conzrex-users', 'conzrex-devs'],
        ],
    ];
    save_codes($codes, $store_file);

    $q = http_build_query([
        'code' => $code,
        'state' => $_GET['state'] ?? '',
    ]);
    header('Location: ' . $_GET['redirect_uri'] . '?' . $q);
    exit;
}

// ---------- Token ----------
if ($uri === '/token') {
    // Read the POST body
    $post = $_POST ?: [];
    if (($_POST['grant_type'] ?? '') !== 'authorization_code') {
        header('Content-Type: application/json');
        echo json_encode(['error' => 'unsupported_grant_type']);
        exit;
    }

    // Validate Basic auth (constant-time compare; test-only)
    $basic = $_SERVER['PHP_AUTH_PW'] ?? '';
    $expected = $client_id . ':' . $client_secret;
    if (!hash_equals($expected, $_SERVER['PHP_AUTH_USER'] . ':' . $basic)) {
        header('HTTP/1.1 401 Unauthorized');
        header('Content-Type: application/json');
        echo json_encode(['error' => 'invalid_client']);
        exit;
    }

    $code = $post['code'] ?? '';
    $verifier = $post['code_verifier'] ?? '';
    if (!isset($codes[$code])) {
        header('HTTP/1.1 400 Bad Request');
        header('Content-Type: application/json');
        echo json_encode(['error' => 'invalid_grant', 'error_description' => 'unknown or expired code']);
        exit;
    }
    $entry = $codes[$code];
    // Validate PKCE S256
    $computed = b64url(hash('sha256', $verifier, true));
    if (!hash_equals($entry['challenge'], $computed)) {
        header('HTTP/1.1 400 Bad Request');
        header('Content-Type: application/json');
        echo json_encode(['error' => 'invalid_grant', 'error_description' => 'PKCE verification failed']);
        exit;
    }
    unset($codes[$code]); // codes are single-use
    save_codes($codes, $store_file);

    // Build and sign the ID token
    $payload = array_merge($entry['claims'], [
        'iss' => $issuer,
        'aud' => $entry['client_id'],
        'exp' => time() + 300,
        'iat' => time(),
        'nonce' => $entry['nonce'],
    ]);
    $jwt_header = b64url(json_encode(['alg' => 'RS256', 'kid' => 'mock-key-1', 'typ' => 'JWT']));
    $jwt_payload = b64url(json_encode($payload));
    $signing_input = $jwt_header . '.' . $jwt_payload;
    openssl_sign($signing_input, $sig, $pem, OPENSSL_ALGO_SHA256);
    $id_token = $signing_input . '.' . b64url($sig);

    header('Content-Type: application/json');
    echo json_encode([
        'access_token' => 'mock-access-' . bin2hex(random_bytes(8)),
        'token_type' => 'Bearer',
        'expires_in' => 3600,
        'refresh_token' => 'mock-refresh-' . bin2hex(random_bytes(8)),
        'id_token' => $id_token,
        'scope' => 'openid profile email',
    ]);
    exit;
}

// ---------- Logout (RP-initiated) ----------
if ($uri === '/logout') {
    $post = $_GET['post_logout_redirect_uri'] ?? '';
    // In a real provider, we would validate post_logout_redirect_uri
    // against the registered post-logout URIs. Mock accepts it.
    header('Location: ' . ($post !== '' ? $post : $issuer));
    exit;
}

http_response_code(404);
echo "mock provider: not found ($uri)\n";
