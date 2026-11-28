<?php
/**
 * tests/unit/oidc_test.php
 *
 * Unit tests for the pfSense-pkg-oauth2 OIDC library.
 *
 * Run with: php -I tests/unit/oidc_test.php
 *
 * Note: -I flag isolates the process (no CWD auto-prepend) so that the
 * test bootstrap doesn't accidentally include a local json.php.
 *
 * Tests cover:
 *   - PKCE S256 code verifier/challenge generation and verification
 *   - Constant-time state/nonce comparison
 *   - ID token claim validation (iss, aud, exp, iat, nonce, alg pinning)
 *   - JWS signature verification with RSA keys
 *   - User mapping (autocreate, group mapping, admins exclusion)
 *   - Correlation ID generation
 */

// Bootstrap: define SELF and load the OIDC lib under test
define('SELF', 'test');

// The lib path — in production this is /usr/local/lib/php/oidc.php.
// For the test harness, we use the local relative path.
$lib = __DIR__ . '/../../lib/oidc.php';
if (!file_exists($lib)) {
    // Fallback: try the installed path
    $lib = '/usr/local/lib/php/oidc.php';
}
require_once $lib;

// --- Test framework (no external deps) ---
$test_passed = 0;
$test_failed = 0;
$test_total = 0;

function assert_true(bool $condition, string $test_name): void {
    global $test_passed, $test_failed, $test_total;
    $test_total++;
    if ($condition) {
        $test_passed++;
        echo "  [PASS] $test_name\n";
    } else {
        $test_failed++;
        echo "  [FAIL] $test_name\n";
    }
}

function assert_equals(mixed $expected, mixed $actual, string $test_name): void {
    global $test_passed, $test_failed, $test_total;
    $test_total++;
    if ($expected === $actual) {
        $test_passed++;
        echo "  [PASS] $test_name\n";
    } else {
        $test_failed++;
        echo "  [FAIL] $test_name\n";
        echo "    Expected: " . var_export($expected, true) . "\n";
        echo "    Actual:   " . var_export($actual, true) . "\n";
    }
}

function assert_true_strict(bool $condition, string $test_name): void {
    assert_true($condition, $test_name);
}

echo "=== pfSense-pkg-oauth2 Unit Tests ===\n\n";

// -------------------------------------------------------
// Test 1: PKCE code verifier generation
// -------------------------------------------------------
echo "Test 1: PKCE code verifier generation\n";
$pkce = oidc_generate_pkce();
assert_true(isset($pkce['verifier']) && isset($pkce['challenge']),
    'PKCE returns both verifier and challenge');
assert_true(strlen($pkce['verifier']) >= 43 && strlen($pkce['verifier']) <= 128,
    'PKCE verifier length is within 43-128 bytes');
assert_true(strlen($pkce['challenge']) === 43,
    'PKCE challenge is exactly 43 characters (S256 base64url)');
assert_true(preg_match('/^[A-Za-z0-9._-]+$/', $pkce['challenge']) === 1,
    'PKCE challenge contains only base64url characters');

// -------------------------------------------------------
// Test 2: PKCE verification (positive case)
// -------------------------------------------------------
echo "\nTest 2: PKCE verification (positive case)\n";
$pkce2 = oidc_generate_pkce();
assert_true(oidc_verify_pkce($pkce2['challenge'], $pkce2['verifier']) === true,
    'PKCE challenge matches its own verifier');

// -------------------------------------------------------
// Test 3: PKCE verification (negative case)
// -------------------------------------------------------
echo "\nTest 3: PKCE verification (negative case)\n";
$pkce3 = oidc_generate_pkce();
$wrong_verifier = 'A' . str_repeat('B', 127);
assert_true(oidc_verify_pkce($pkce3['challenge'], $wrong_verifier) === false,
    'PKCE verification fails with wrong verifier');

// -------------------------------------------------------
// Test 4: Constant-time comparison for state
// -------------------------------------------------------
echo "\nTest 4: Constant-time state comparison\n";
$state_a = bin2hex(random_bytes(16));
assert_true(hash_equals($state_a, $state_a) === true,
    'hash_equals returns true for matching strings');
assert_true(hash_equals($state_a, strrev($state_a)) === false,
    'hash_equals returns false for different strings');

// -------------------------------------------------------
// Test 5: Correlation ID generation
// -------------------------------------------------------
echo "\nTest 5: Correlation ID generation\n";
$cid1 = oidc_correlation_id();
$cid2 = oidc_correlation_id();
assert_true($cid1 !== $cid2, 'Correlation IDs are unique');
assert_true(preg_match('/^oidc-[a-f0-9]{16}$/', $cid1) === 1,
    'Correlation ID matches expected format oidc-<16 hex chars>');

// -------------------------------------------------------
// Test 6: Base64url encoding/decoding round-trip
// -------------------------------------------------------
echo "\nTest 6: Base64url encode/decode round-trip\n";
$test_data = "Hello, World! \x00\x01\x02";
$encoded = b64url_encode($test_data);
$decoded = b64url_decode($encoded);
assert_true($decoded === $test_data, 'b64url encode/decode round-trip is lossless');
assert_true(str_contains($encoded, '+') === false && str_contains($encoded, '/') === false,
    'b64url encoded string contains no + or / characters');

// -------------------------------------------------------
// Test 7: ID token validation — happy path with RSA key
// -------------------------------------------------------
echo "\nTest 7: ID token validation (happy path with RSA signature)\n";

// Generate a throwaway RSA key for testing
$res = openssl_pkey_new([
    'private_key_bits' => 2048,
    'private_key_type' => OPENSSL_KEYTYPE_RSA,
]);
$public_key = openssl_pkey_get_details($res)['key']; // PEM public key
openssl_pkey_export($res, $private_pem);

// Extract n and e from the public key to build a JWK
// (For testing, we use the PEM directly; in production the JWKS would
//  contain the n/e components)
// For a real test, we'd sign the token with the private key and verify
// with the public key. Let's do that.

$iss = 'https://auth.conzex.com';
$aud = 'pfsense-client-id';
$now = time();
$payload = [
    'iss'   => $iss,
    'aud'   => $aud,
    'exp'   => $now + 300,
    'iat'   => $now - 30,
    'nonce' => 'test-nonce-abc123',
    'sub'   => 'user@example.com',
    'preferred_username' => 'jdoe',
];

$header = ['alg' => 'RS256', 'kid' => 'test-key-1', 'typ' => 'JWT'];
$header_b64 = b64url_encode(json_encode($header));
$payload_b64 = b64url_encode(json_encode($payload));
$signing_input = $header_b64 . '.' . $payload_b64;

$signature = '';
openssl_sign($signing_input, $signature, $private_pem, OPENSSL_ALGO_SHA256);
$sig_b64 = b64url_encode($signature);

$test_token = $header_b64 . '.' . $payload_b64 . '.' . $sig_b64;

// Build JWKS with the actual key components
// We need to extract n and e from the PEM to build a proper JWK
$key_details = openssl_pkey_get_details(openssl_pkey_get_private($private_pem));
$jwk = [
    'kty' => 'RSA',
    'kid' => 'test-key-1',
    'use' => 'sig',
    'alg' => 'RS256',
    'n'   => b64url_encode($key_details['rsa']['n']),
    'e'   => b64url_encode($key_details['rsa']['e']),
];

$jwks_indexed = ['test-key-1' => $jwk];
$disc = ['issuer' => $iss, 'token_endpoint' => 'https://auth.conzex.com/token',
         'authorization_endpoint' => 'https://auth.conzex.com/authorize',
         'jwks_uri' => 'https://auth.conzex.com/jwks'];

$validated = oidc_validate_id_token($test_token, $disc, $jwks_indexed,
    $aud, 'test-nonce-abc123', 'test-corr');

assert_true($validated !== false, 'Validly signed ID token passes validation');
if ($validated !== false) {
    assert_equals('user@example.com', $validated['sub'] ?? '', 'sub claim matches');
    assert_equals($iss, $validated['iss'] ?? '', 'iss claim matches');
}

// -------------------------------------------------------
// Test 8: ID token validation — expired
// -------------------------------------------------------
echo "\nTest 8: ID token validation (expired token)\n";
$payload_expired = $payload;
$payload_expired['exp'] = $now - 10; // expired
$payload_expired_b64 = b64url_encode(json_encode($payload_expired));
$signing_input_exp = $header_b64 . '.' . $payload_expired_b64;
$signature_exp = '';
openssl_sign($signing_input_exp, $signature_exp, $private_pem, OPENSSL_ALGO_SHA256);
$test_token_expired = $header_b64 . '.' . $payload_expired_b64 . '.' . b64url_encode($signature_exp);

$validated_expired = oidc_validate_id_token($test_token_expired, $disc, $jwks_indexed,
    $aud, 'test-nonce-abc123', 'test-corr-exp');
assert_true($validated_expired === false, 'Expired ID token is rejected');

// -------------------------------------------------------
// Test 9: ID token validation — wrong audience
// -------------------------------------------------------
echo "\nTest 9: ID token validation (wrong audience)\n";
$payload_wrong_aud = $payload;
$payload_wrong_aud['aud'] = 'some-other-client';
$payload_wrong_aud_b64 = b64url_encode(json_encode($payload_wrong_aud));
$signing_input_waud = $header_b64 . '.' . $payload_wrong_aud_b64;
$signature_waud = '';
openssl_sign($signing_input_waud, $signature_waud, $private_pem, OPENSSL_ALGO_SHA256);
$test_token_waud = $header_b64 . '.' . $payload_wrong_aud_b64 . '.' . b64url_encode($signature_waud);

$validated_waud = oidc_validate_id_token($test_token_waud, $disc, $jwks_indexed,
    $aud, 'test-nonce-abc123', 'test-corr-aud');
assert_true($validated_waud === false, 'ID token with wrong audience is rejected');

// -------------------------------------------------------
// Test 10: ID token validation — nonce mismatch
// -------------------------------------------------------
echo "\nTest 10: ID token validation (nonce mismatch)\n";
$validated_mnonce = oidc_validate_id_token($test_token, $disc, $jwks_indexed,
    $aud, 'different-nonce', 'test-corr-nonce');
assert_true($validated_mnonce === false, 'ID token with mismatched nonce is rejected');

// -------------------------------------------------------
// Test 11: ID token validation — alg=none rejected
// -------------------------------------------------------
echo "\nTest 11: ID token validation (alg=none rejected)\n";
$header_none = ['alg' => 'none', 'kid' => 'test-key-1', 'typ' => 'JWT'];
$header_none_b64 = b64url_encode(json_encode($header_none));
$test_token_none = $header_none_b64 . '.' . $payload_b64 . '.' . $sig_b64;

$validated_none = oidc_validate_id_token($test_token_none, $disc, $jwks_indexed,
    $aud, 'test-nonce-abc123', 'test-corr-none');
assert_true($validated_none === false, 'ID token with alg=none is rejected');

// -------------------------------------------------------
// Test 12: ID token validation — disallowed alg (HS256)
// -------------------------------------------------------
echo "\nTest 12: ID token validation (disallowed alg HS256)\n";
$header_hs256 = ['alg' => 'HS256', 'kid' => 'test-key-1', 'typ' => 'JWT'];
$header_hs256_b64 = b64url_encode(json_encode($header_hs256));
$test_token_hs256 = $header_hs256_b64 . '.' . $payload_b64 . '.' . $sig_b64;

$validated_hs256 = oidc_validate_id_token($test_token_hs256, $disc, $jwks_indexed,
    $aud, 'test-nonce-abc123', 'test-corr-alg');
assert_true($validated_hs256 === false, 'ID token with alg=HS256 is rejected');

// -------------------------------------------------------
// Test 13: ID token validation — bad signature
// -------------------------------------------------------
echo "\nTest 13: ID token validation (bad signature)\n";
// Use a different key for signing
$res2 = openssl_pkey_new([
    'private_key_bits' => 2048,
    'private_key_type' => OPENSSL_KEYTYPE_RSA,
]);
openssl_pkey_export($res2, $private_pem2);
$signature_bad = '';
openssl_sign($signing_input, $signature_bad, $private_pem2, OPENSSL_ALGO_SHA256);
$test_token_badsig = $header_b64 . '.' . $payload_b64 . '.' . b64url_encode($signature_bad);

$validated_badsig = oidc_validate_id_token($test_token_badsig, $disc, $jwks_indexed,
    $aud, 'test-nonce-abc123', 'test-corr-sig');
assert_true($validated_badsig === false, 'ID token signed with wrong key is rejected');

// -------------------------------------------------------
// Test 14: User mapping — autocreate with group mapping
// -------------------------------------------------------
echo "\nTest 14: User mapping (autocreate enabled, group mapping)\n";
$claims_14 = [
    'preferred_username' => 'jdoe',
    'email' => 'jdoe@example.com',
    'name' => 'Jane Doe',
    'groups' => ['conzrex-users', 'conzrex-devs', 'conzrex-admins'],
];
$authserver_cfg_14 = [
    'username_claim' => 'preferred_username',
    'email_claim' => 'email',
    'fullname_claim' => 'name',
    'group_claim' => 'groups',
    'default_group' => 'users',
    'autocreate' => 1,
    'group_mapping' => [
        'conzrex-users' => 'users',
        'conzrex-devs' => 'developers',
        'conzrex-admins' => 'admins', // This should be BLOCKED
    ],
];
$map14 = oidc_map_user($claims_14, $authserver_cfg_14, 'test-corr-map14');
assert_equals('jdoe', $map14['username'], 'User mapping derives username');
assert_true(in_array('users', $map14['groups'] ?? []), 'User mapping assigns users group');
assert_true(in_array('developers', $map14['groups'] ?? []), 'User mapping assigns developers group');
// Admins should be blocked even if the mapping table includes them
assert_true(!in_array('admins', $map14['groups'] ?? []),
    'User mapping excludes "admins" group even when in mapping table');
assert_true($map14['autocreate'] === true, 'Autocreate flag is set');

// -------------------------------------------------------
// Test 15: User mapping — autocreate disabled
// -------------------------------------------------------
echo "\nTest 15: User mapping (autocreate disabled)\n";
$authserver_cfg_15 = $authserver_cfg_14;
$authserver_cfg_15['autocreate'] = 0;
$map15 = oidc_map_user($claims_14, $authserver_cfg_15, 'test-corr-map15');
assert_equals('jdoe', $map15['username'], 'User mapping still derives username');
assert_true($map15['autocreate'] === false, 'Autocreate flag is unset');

// -------------------------------------------------------
// Test 16: User mapping — empty username claim
// -------------------------------------------------------
echo "\nTest 16: User mapping (empty username claim)\n";
$claims_16 = ['preferred_username' => '', 'email' => ''];
$map16 = oidc_map_user($claims_16, $authserver_cfg_14, 'test-corr-map16');
assert_equals('', $map16['username'], 'User mapping fails with empty username claim');
assert_true($map16['error'] !== null, 'User mapping includes error message');

// -------------------------------------------------------
// Test 17: jwk_to_pem_rsa (key reconstruction)
// -------------------------------------------------------
echo "\nTest 17: JWK to PEM RSA key reconstruction\n";
$test_jwk = [
    'kty' => 'RSA',
    'kid' => 'test',
    'n' => b64url_encode($key_details['rsa']['n']),
    'e' => b64url_encode($key_details['rsa']['e']),
];
$pem = jwk_to_pem_rsa($test_jwk);
assert_true($pem !== false, 'JWK to PEM reconstruction succeeds');
if ($pem !== false) {
    $reconstructed = openssl_pkey_get_public($pem);
    assert_true($reconstructed !== false, 'Reconstructed PEM is a valid public key');
}

// -------------------------------------------------------
// Summary
// -------------------------------------------------------
echo "\n=== Test Summary ===\n";
echo "  Total:   $test_total\n";
echo "  Passed:  $test_passed\n";
echo "  Failed:  $test_failed\n";

if ($test_failed === 0) {
    echo "\n  All tests PASSED.\n";
    exit(0);
} else {
    echo "\n  $test_failed test(s) FAILED.\n";
    exit(1);
}
