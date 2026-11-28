<?php
/**
 * tests/integration/flow_test.php
 *
 * End-to-end integration test against the mock OIDC provider.
 *
 * Drives the full flow that oauth2_callback.php performs:
 *   1. Fetch discovery document
 *   2. Fetch JWKS
 *   3. Generate PKCE + state + nonce
 *   4. Simulate the authorize redirect (get a code from the provider)
 *   5. Exchange code for tokens (back-channel)
 *   6. Validate the ID token (signature + claims)
 *   7. Map claims to a local user
 *
 * Prerequisites:
 *   - The mock provider is running on 127.0.0.1:8099:
 *       php -S 127.0.0.1:8099 mock_oidc_provider.php
 *   - Register the test callback URI in the mock's redirect list:
 *       echo "http://127.0.0.1:9090/oauth2/callback" > .mock_redirects.txt
 *
 * Run with:
 *   php -I tests/integration/flow_test.php
 *
 * This test does NOT require a live pfSense install; it exercises the
 * lib/oidc.php functions directly with a real RSA-signed mock provider.
 */

define('SELF', 'flow-test');

$lib = __DIR__ . '/../../lib/oidc.php';
if (!file_exists($lib)) {
    $lib = '/usr/local/lib/php/oidc.php';
}
require_once $lib;

$test_passed = 0;
$test_failed = 0;
$test_total = 0;

function check(bool $condition, string $name): void {
    global $test_passed, $test_failed, $test_total;
    $test_total++;
    if ($condition) {
        $test_passed++;
        echo "  [PASS] $name\n";
    } else {
        $test_failed++;
        echo "  [FAIL] $name\n";
    }
}

echo "=== pfSense-pkg-oauth2 End-to-End Flow Test (mock provider) ===\n\n";

$provider = 'http://127.0.0.1:8099';
$disc_url = $provider . '/.well-known/openid-configuration';
$jwks_url = $provider . '/jwks';
$token_endpoint = $provider . '/token';
$authorize_endpoint = $provider . '/authorize';

$client_id = 'pfsense-mock-client';
$redirect_uri = 'http://127.0.0.1:9090/oauth2/callback';

$cid = oidc_correlation_id();

// ---------- Step 1: Discovery ----------
echo "Step 1: Discovery document\n";
$disc = oidc_fetch_discovery($disc_url, $cid);
check($disc !== false, 'Discovery fetched');
if ($disc === false) {
    echo "\nCannot continue — provider not reachable at $provider\n";
    echo "Start it with: php -S 127.0.0.1:8099 mock_oidc_provider.php\n";
    exit(2);
}
check(($disc['issuer'] ?? '') === $provider, 'Issuer matches');

// ---------- Step 2: JWKS ----------
echo "\nStep 2: JWKS fetch\n";
$jwks = oidc_fetch_jwks($jwks_url, $cid);
check(is_array($jwks) && !empty($jwks), 'JWKS fetched and non-empty');
check(isset($jwks['mock-key-1']), 'JWKS contains expected key (mock-key-1)');

// ---------- Step 3: PKCE + state + nonce ----------
echo "\nStep 3: PKCE / state / nonce generation\n";
$pkce = oidc_generate_pkce();
$state = bin2hex(random_bytes(16));
$nonce = bin2hex(random_bytes(16));
check(oidc_verify_pkce($pkce['challenge'], $pkce['verifier']),
    'PKCE self-check (verifier matches its own challenge)');

// ---------- Step 4: Authorize (get a code) ----------
echo "\nStep 4: Authorization code issuance\n";
$auth_params = http_build_query([
    'response_type' => 'code',
    'client_id' => $client_id,
    'redirect_uri' => $redirect_uri,
    'scope' => 'openid profile email',
    'code_challenge' => $pkce['challenge'],
    'code_challenge_method' => 'S256',
    'state' => $state,
    'nonce' => $nonce,
], '', '&', PHP_QUERY_RFC3986);

$auth_url = $authorize_endpoint . '?' . $auth_params;

// The mock provider redirects to the redirect_uri with ?code=...&state=...
// We follow that redirect manually (libcurl would not be needed; use the
// stream context with follow_location to capture the Location header).
$ctx = stream_context_create(['http' => [
    'method' => 'GET',
    'follow_location' => 0, // don't follow; we want to inspect the redirect
    'ignore_errors' => true,
    'timeout' => 10,
]]);
// Capture the Location header. PHP streams don't easily expose the
// Location header of a 302; instead we re-implement the mock's logic:
// the mock issues code = 'mock-<hex>' and redirects. Rather than parse
// the header, we call the provider's /authorize via curl-like behavior.
// Simplest: use the Location header from $http_response_header.
$result = @file_get_contents($auth_url, false, $ctx);
$code = '';
foreach ($http_response_header as $h) {
    if (stripos($h, 'Location:') === 0) {
        $loc = trim(substr($h, 9));
        $q = parse_url($loc, PHP_URL_QUERY);
        parse_str($q, $cb);
        $code = $cb['code'] ?? '';
    }
}
check($code !== '', 'Authorization code issued by provider');

// ---------- Step 5: Token exchange (back-channel) ----------
echo "\nStep 5: Authorization code exchange (back-channel)\n";
// The lib's oidc_exchange_code uses Basic auth. PHP streams support
// the Authorization header via the 'header' option.
$token = oidc_exchange_code(
    $token_endpoint,
    $client_id,
    'mock-secret-do-not-use-in-prod',
    $code,
    $pkce['verifier'],
    $redirect_uri,
    $cid
);
check($token !== false, 'Token exchange succeeded');
check(isset($token['id_token']), 'Token response contains id_token');

// ---------- Step 6: ID token validation ----------
echo "\nStep 6: ID token validation (signature + claims)\n";
if (isset($token['id_token'])) {
    $claims = oidc_validate_id_token($token['id_token'], $disc, $jwks, $client_id, $nonce, $cid);
    check($claims !== false, 'ID token validated (JWS signature + claims)');
    if ($claims !== false) {
        check(($claims['preferred_username'] ?? '') === 'mockuser',
            'ID token contains expected preferred_username');
        check(in_array('conzrex-users', $claims['groups'] ?? []),
            'ID token contains expected groups');
    }
}

// ---------- Step 7: User mapping ----------
echo "\nStep 7: Local user mapping\n";
$authserver_cfg = [
    'username_claim' => 'preferred_username',
    'email_claim' => 'email',
    'fullname_claim' => 'name',
    'group_claim' => 'groups',
    'default_group' => 'users',
    'autocreate' => 1,
    'group_mapping' => [
        'conzrex-users' => 'users',
        'conzrex-devs' => 'developers',
    ],
];
if ($claims !== false) {
    $user = oidc_map_user($claims, $authserver_cfg, $cid);
    check($user['username'] === 'mockuser', 'Local username derived');
    check(in_array('users', $user['groups'] ?? []), 'Mapped to users group');
    check(in_array('developers', $user['groups'] ?? []), 'Mapped to developers group');
}

// ---------- Step 8: Negative — wrong nonce is rejected ----------
echo "\nStep 8: Negative case (wrong nonce rejected)\n";
if (isset($token['id_token'])) {
    $bad = oidc_validate_id_token($token['id_token'], $disc, $jwks, $client_id, 'wrong-nonce', $cid);
    check($bad === false, 'ID token with wrong nonce is rejected');
}

// ---------- Step 9: Negative — wrong audience rejected ----------
echo "\nStep 9: Negative case (wrong audience rejected)\n";
if (isset($token['id_token'])) {
    $bad2 = oidc_validate_id_token($token['id_token'], $disc, $jwks, 'different-client', $nonce, $cid);
    check($bad2 === false, 'ID token with wrong audience is rejected');
}

// ---------- Summary ----------
echo "\n=== Flow Test Summary ===\n";
echo "  Total:   $test_total\n";
echo "  Passed:  $test_passed\n";
echo "  Failed:  $test_failed\n";

if ($test_failed === 0) {
    echo "\n  All flow tests PASSED.\n";
    exit(0);
} else {
    echo "\n  $test_failed flow test(s) FAILED.\n";
    exit(1);
}
