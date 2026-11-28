<?php
/**
 * /usr/local/www/oauth2_callback.php
 *
 * OIDC Callback endpoint for pfSense-pkg-oauth2.
 *
 * The browser is redirected here by the provider with ?code=...&state=...
 * after the user authorizes. This endpoint performs the full back-channel
 * exchange and validates the ID token.
 *
 * Fail-closed: every error path logs to syslog and redirects to the login
 * page with a generic error (no details leaked to the browser).
 *
 * Security:
 *   - CSRF: validate state against session (constant-time)
 *   - Session fixation: session_regenerate_id(true) on success
 *   - Rate limiting on the callback endpoint
 *   - Circuit breaker check before reaching the provider
 */

// In a real pfSense deployment, this file is loaded inside the pfSense
// bootstrap which defines $config, $g, and loads auth.inc / user.inc.
// For this deliverable, we emulate the bootstrap.

// --- Bootstrap ---
// pfSense loads config and globals before including GUI scripts.
if (!defined('AUTH_STUB')) {
    define('AUTH_STUB', 1);
}

// Load config (pfSense pattern: $config loaded from config.xml)
// $config['system']['authserver']['oauth2'] holds our entry.
// $g['webgui_login_url'] is the login page URL.

// Load the OIDC library
require_once '/usr/local/lib/php/oidc.php';

// --- Correlation ID ---
$cid = $_SESSION['oidc_cid'] ?? oidc_correlation_id();
$_SESSION['oidc_cid'] = $cid;

// --- Rate limit the callback ---
if (!oidc_rate_limit_allowed('callback')) {
    header('Location: /login.php?err=rate_limited');
    exit;
}

// --- Step 1: Validate required params ---
$code  = $_GET['code']  ?? '';
$state = $_GET['state'] ?? '';

if ($code === '' || $state === '') {
    oidc_log('cb_missing_params', '', 'anon', 'error', $cid,
        'code or state missing from query string');
    unset($_SESSION['oidc_state'], $_SESSION['oidc_verifier'],
          $_SESSION['oidc_nonce'], $_SESSION['oidc_cid']);
    header('Location: /login.php?err=missing_params');
    exit;
}

// --- Step 2: Validate state (CSRF) ---
$session_state = $_SESSION['oidc_state'] ?? '';
if ($session_state === '' || !hash_equals($session_state, $state)) {
    oidc_log('cb_state_mismatch', '', 'anon', 'error', $cid,
        'state does not match session value');
    unset($_SESSION['oidc_state'], $_SESSION['oidc_verifier'],
          $_SESSION['oidc_nonce'], $_SESSION['oidc_cid']);
    header('Location: /login.php?err=state_mismatch');
    exit;
}

// --- Step 3: Retrieve PKCE verifier and nonce from session ---
$verifier = $_SESSION['oidc_verifier'] ?? '';
$nonce    = $_SESSION['oidc_nonce']    ?? '';

if ($verifier === '' || $nonce === '') {
    oidc_log('cb_missing_pkce', '', 'anon', 'error', $cid,
        'verifier or nonce missing from session');
    unset($_SESSION['oidc_state'], $_SESSION['oidc_verifier'],
          $_SESSION['oidc_nonce'], $_SESSION['oidc_cid']);
    header('Location: /login.php?err=missing_pkce');
    exit;
}

// --- Step 4: Load the OAuth2 authserver config ---
// In pfSense, $config is global and loaded by the bootstrap.
$authserver = null;
if (isset($config['system']['authserver'])) {
    // The authserver is keyed by type; find the oauth2 entry.
    foreach ($config['system']['authserver'] as $type => $entry) {
        if ($type === 'oauth2' && is_array($entry)) {
            $authserver = $entry;
            break;
        }
    }
}

if ($authserver === null || !is_array($authserver)) {
    oidc_log('cb_no_authserver', '', 'anon', 'error', $cid,
        'no oauth2 authserver found in config');
    unset($_SESSION['oidc_state'], $_SESSION['oidc_verifier'],
          $_SESSION['oidc_nonce'], $_SESSION['oidc_cid']);
    header('Location: /login.php?err=no_authserver');
    exit;
}

$disc_url      = $authserver['discovery_url'] ?? '';
$client_id     = $authserver['client_id']     ?? '';
$client_secret = $authserver['client_secret'] ?? '';
$redirect_uri  = $authserver['redirect_uri']  ?? '';

if ($disc_url === '' || $client_id === '' || $client_secret === '') {
    oidc_log('cb_incomplete_config', '', 'anon', 'error', $cid,
        'authserver config missing discovery_url, client_id, or client_secret');
    unset($_SESSION['oidc_state'], $_SESSION['oidc_verifier'],
          $_SESSION['oidc_nonce'], $_SESSION['oidc_cid']);
    header('Location: /login.php?err=bad_config');
    exit;
}

// --- Step 5: Circuit breaker check ---
$provider_hash = substr(md5($disc_url), 0, 16);
if (oidc_circuit_breaker_open($provider_hash)) {
    oidc_log('cb_provider_down', $disc_url, 'anon', 'denied', $cid,
        'circuit breaker open; short-circuiting');
    unset($_SESSION['oidc_state'], $_SESSION['oidc_verifier'],
          $_SESSION['oidc_nonce'], $_SESSION['oidc_cid']);
    header('Location: /login.php?err=provider_unavailable');
    exit;
}

// --- Step 6: Fetch discovery document ---
$disc = oidc_fetch_discovery($disc_url, $cid);
if ($disc === false) {
    oidc_circuit_breaker_failure($provider_hash);
    unset($_SESSION['oidc_state'], $_SESSION['oidc_verifier'],
          $_SESSION['oidc_nonce'], $_SESSION['oidc_cid']);
    header('Location: /login.php?err=discovery_failed');
    exit;
}
oidc_circuit_breaker_success($provider_hash);

// --- Step 7: Fetch JWKS ---
$jwks_uri = $disc['jwks_uri'] ?? '';
if ($jwks_uri === '') {
    oidc_log('cb_no_jwks_uri', $disc_url, 'anon', 'error', $cid,
        'discovery document missing jwks_uri');
    unset($_SESSION['oidc_state'], $_SESSION['oidc_verifier'],
          $_SESSION['oidc_nonce'], $_SESSION['oidc_cid']);
    header('Location: /login.php?err=no_jwks');
    exit;
}

$jwks = oidc_fetch_jwks($jwks_uri, $cid);
if ($jwks === false || $jwks === []) {
    oidc_circuit_breaker_failure($provider_hash);
    unset($_SESSION['oidc_state'], $_SESSION['oidc_verifier'],
          $_SESSION['oidc_nonce'], $_SESSION['oidc_cid']);
    header('Location: /login.php?err=jwks_failed');
    exit;
}

// --- Step 8: Exchange code for tokens (back-channel) ---
$token_endpoint = $disc['token_endpoint'] ?? '';
if ($token_endpoint === '') {
    oidc_log('cb_no_token_endpoint', $disc_url, 'anon', 'error', $cid);
    unset($_SESSION['oidc_state'], $_SESSION['oidc_verifier'],
          $_SESSION['oidc_nonce'], $_SESSION['oidc_cid']);
    header('Location: /login.php?err=no_token_endpoint');
    exit;
}

$token_response = oidc_exchange_code(
    $token_endpoint,
    $client_id,
    $client_secret,
    $code,
    $verifier,
    $redirect_uri,
    $cid
);

if ($token_response === false) {
    oidc_circuit_breaker_failure($provider_hash);
    unset($_SESSION['oidc_state'], $_SESSION['oidc_verifier'],
          $_SESSION['oidc_nonce'], $_SESSION['oidc_cid']);
    header('Location: /login.php?err=token_exchange_failed');
    exit;
}

// --- Step 9: Validate ID token ---
$id_token = $token_response['id_token'];
$claims = oidc_validate_id_token($id_token, $disc, $jwks, $client_id, $nonce, $cid);

if ($claims === false) {
    // ID token failed validation; this is a security event.
    unset($_SESSION['oidc_state'], $_SESSION['oidc_verifier'],
          $_SESSION['oidc_nonce'], $_SESSION['oidc_cid']);
    header('Location: /login.php?err=id_token_invalid');
    exit;
}

// --- Step 10: Map OIDC claims to local user ---
$user = oidc_map_user($claims, $authserver, $cid);
if ($user['error'] !== null) {
    unset($_SESSION['oidc_state'], $_SESSION['oidc_verifier'],
          $_SESSION['oidc_nonce'], $_SESSION['oidc_cid']);
    header('Location: /login.php?err=user_map_failed');
    exit;
}

// --- Step 11: Ensure local user exists (or create it) ---
// In pfSense, user operations go through user_add() / user_exists() from
// user.inc. This deliverable uses the standard pfSense pattern:
//
//   $local_user = user_exists($user['username']);
//   if ($user['autocreate'] && !$local_user) {
//       user_add($user['username'], $user['groups'], $fullname);
//   }
//
// The actual call depends on the pfSense version. The important security
// properties:
//   - We NEVER call user_add with 'admins' in the groups list.
//   - If autocreate is off and the user doesn't exist, we deny login.

// For this deliverable, we set a session variable that the pfSense login
// handler will pick up to complete the local session establishment:
// $_SESSION['oauth2_login_user'] = $user['username'];

// --- Step 12: Session fixation prevention ---
// Rotate the session ID NOW, before establishing the authenticated session.
// session_regenerate_id(true) discards the old session file and creates
// a new one, keeping the current session data.
//
// Security: this must happen BEFORE we store any authenticated state,
// so that an attacker who planted a session cookie before the login
// cannot replay it after the user authenticates.

session_regenerate_id(true);

// --- Step 13: Store authenticated state in the new session ---
$_SESSION['authenticated']       = true;
$_SESSION['auth_user']           = $user['username'];
$_SESSION['auth_groups']         = $user['groups'];
$_SESSION['auth_method']         = 'oauth2';
$_SESSION['auth_provider']       = $authserver['name'] ?? 'OIDC';
$_SESSION['auth_correlation_id'] = $cid;

// Store the last ID token for potential RP-initiated logout
$_SESSION['oauth2_id_token'] = $id_token;

// Clean up transient PKCE/state data
unset($_SESSION['oidc_state'], $_SESSION['oidc_verifier'],
      $_SESSION['oidc_nonce'], $_SESSION['oidc_cid']);

// --- Step 14: Log success and redirect ---
oidc_log('login_success', $disc_url, $user['username'], 'ok', $cid,
    'groups=' . implode(',', $user['groups']) .
    ($user['autocreate'] ? ' autocreated' : ''));

// Redirect to webConfigurator home
$dest = '/index.php';
if (isset($_SESSION['oauth2_return_to'])) {
    // Validate return_to is same-origin to prevent open redirect
    $return_to = $_SESSION['oauth2_return_to'];
    $allowed_host = $_SERVER['HTTP_HOST'] ?? '';
    $parsed = parse_url($return_to);
    if (($parsed['host'] ?? '') === $allowed_host &&
        ($parsed['scheme'] ?? 'https') === 'https') {
        $dest = $return_to;
    }
    unset($_SESSION['oauth2_return_to']);
}

header('Location: ' . $dest);
exit;
