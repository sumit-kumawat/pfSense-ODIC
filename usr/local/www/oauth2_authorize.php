<?php
/**
 * /usr/local/www/oauth2_authorize.php
 *
 * OIDC Authorization initiator for pfSense-pkg-oauth2.
 *
 * When the admin clicks "Sign in with <provider>" on the login page,
 * this endpoint is called. It performs the following:
 *
 *   1. Validate that an OAuth2 authserver of type "oauth2" is configured.
 *   2. Generate PKCE code verifier + challenge.
 *   3. Generate a nonce (used for ID token validation).
 *   4. Store code_verifier, state, and nonce in the session.
 *   5. Fetch the discovery document (to get the authorization endpoint).
 *   6. Redirect the user's browser to the provider's authorization endpoint
 *      with response_type=code, PKCE S256, and the state parameter.
 *
 * Security:
 *   - state is generated with random_bytes() and stored in session for CSRF.
 *   - nonce is a random 32-byte hex string, stored in session for ID token
 *     validation.
 *   - code_verifier is never exposed to the browser (stays in session only).
 *   - Fail-closed: any error redirects back to login with a generic error.
 *   - Rate-limited to prevent abuse.
 */

// In a real pfSense deployment, this file is loaded inside the pfSense
// bootstrap which defines $config and $g.

require_once '/usr/local/lib/php/oidc.php';

// --- Rate limit the authorize endpoint ---
if (!oidc_rate_limit_allowed('authorize')) {
    header('Location: /login.php?err=rate_limited');
    exit;
}

// --- Correlation ID ---
$cid = oidc_correlation_id();

// --- Load authserver config ---
$authserver = null;
if (isset($config['system']['authserver'])) {
    foreach ($config['system']['authserver'] as $type => $entry) {
        if ($type === 'oauth2' && is_array($entry)) {
            $authserver = $entry;
            break;
        }
    }
}

if ($authserver === null || !is_array($authserver)) {
    oidc_log('authz_no_config', '', 'anon', 'error', $cid,
        'no oauth2 authserver found in config');
    header('Location: /login.php?err=oauth2_not_configured');
    exit;
}

$disc_url = $authserver['discovery_url'] ?? '';
if ($disc_url === '') {
    oidc_log('authz_no_disc_url', '', 'anon', 'error', $cid,
        'authserver config missing discovery_url');
    header('Location: /login.php?err=bad_config');
    exit;
}

// --- Circuit breaker check ---
$provider_hash = substr(md5($disc_url), 0, 16);
if (oidc_circuit_breaker_open($provider_hash)) {
    oidc_log('authz_provider_down', $disc_url, 'anon', 'denied', $cid,
        'circuit breaker open; cannot initiate OIDC flow');
    header('Location: /login.php?err=provider_unavailable');
    exit;
}

// --- Fetch discovery document ---
$disc = oidc_fetch_discovery($disc_url, $cid);
if ($disc === false) {
    oidc_circuit_breaker_failure($provider_hash);
    header('Location: /login.php?err=discovery_failed');
    exit;
}
oidc_circuit_breaker_success($provider_hash);

$authorize_endpoint = $disc['authorization_endpoint'] ?? '';
if ($authorize_endpoint === '') {
    oidc_log('authz_no_authz_endpoint', $disc_url, 'anon', 'error', $cid,
        'discovery document missing authorization_endpoint');
    header('Location: /login.php?err=no_authz_endpoint');
    exit;
}

// --- Generate PKCE, state, and nonce ---
$pkce = oidc_generate_pkce();
$code_verifier = $pkce['verifier'];
$code_challenge = $pkce['challenge'];

$state = bin2hex(random_bytes(16));  // 128-bit CSRF token
$nonce = bin2hex(random_bytes(16));  // 128-bit nonce for ID token

// Store in session (for callback validation)
$_SESSION['oidc_state']    = $state;
$_SESSION['oidc_verifier'] = $code_verifier;
$_SESSION['oidc_nonce']    = $nonce;
$_SESSION['oidc_cid']      = $cid;
$_SESSION['oidc_authserver_name'] = $authserver['name'] ?? 'OIDC';

// --- Build authorization URL ---
$client_id    = $authserver['client_id']    ?? '';
$redirect_uri = $authserver['redirect_uri']  ?? '';
$scopes       = $authserver['scopes']        ?? 'openid profile email';

$params = [
    'response_type'         => 'code',
    'client_id'             => $client_id,
    'redirect_uri'          => $redirect_uri,
    'scope'                 => $scopes,
    'code_challenge'        => $code_challenge,
    'code_challenge_method' => 'S256',
    'state'                 => $state,
    'nonce'                 => $nonce,
];

// Optional: prompt parameter for forced re-authentication
if (!empty($authserver['prompt'])) {
    $params['prompt'] = $authserver['prompt'];
}

$query = http_build_query($params, '', '&', PHP_QUERY_RFC3986);
$auth_url = $authorize_endpoint . '?' . $query;

// --- Log and redirect ---
oidc_log('authz_initiated', $disc_url, 'anon', 'ok', $cid,
    'client=' . $client_id);

header('Location: ' . $auth_url);
exit;
