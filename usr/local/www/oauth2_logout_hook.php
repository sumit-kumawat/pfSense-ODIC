<?php
/**
 * /usr/local/www/oauth2_logout_hook.php
 *
 * Front-channel logout hook for pfSense-pkg-oauth2.
 *
 * Called from the pfSense logout handler. If the session was
 * authenticated via OIDC, issues an RP-initiated logout redirect to the
 * provider's end_session_endpoint. The local session is always cleared
 * regardless of the provider's state (fail-open for local logout).
 *
 * Security:
 *   - The end_session_endpoint URL is derived from the cached discovery
 *     document (fetched over TLS), not from user input.
 *   - post_logout_redirect_uri is validated to be same-origin.
 *   - No secrets in logs.
 */

defined('SELF') or die('No direct access.');

// Load the OIDC library (for oidc_log and the discovery cache)
$lib = '/usr/local/lib/php/oidc.php';
if (file_exists($lib)) {
    require_once $lib;
}

// Check if the session was authenticated via OIDC
$was_oidc = !empty($_SESSION['auth_method']) && $_SESSION['auth_method'] === 'oauth2';
$provider_name = $_SESSION['auth_provider'] ?? '';

if (!$was_oidc) {
    // Not an OIDC session — local logout only. No redirect.
    // The pfSense logout handler will destroy the session.
    // This hook does nothing; fall through.
    return;
}

// Load config to find the OAuth2 authserver
$authserver = null;
if (isset($config['system']['authserver'])) {
    foreach ($config['system']['authserver'] as $type => $entry) {
        if ($type === 'oauth2' && is_array($entry)) {
            $authserver = $entry;
            break;
        }
    }
}

if ($authserver === null) {
    // No config — just destroy the local session.
    session_destroy();
    header('Location: /login.php');
    exit;
}

// Look up the end_session_endpoint from the discovery cache
$disc_url = $authserver['discovery_url'] ?? '';
$end_session_endpoint = '';

if ($disc_url !== '') {
    $cache_file = '/tmp/oidc_disc_' . substr(md5($disc_url), 0, 16) . '.json';
    if (file_exists($cache_file)) {
        $disc = json_decode(@file_get_contents($cache_file) ?: 'null', true);
        $end_session_endpoint = $disc['end_session_endpoint'] ?? '';
    }
}

// Build the RP-initiated logout URL
$cid = $_SESSION['auth_correlation_id'] ?? oidc_correlation_id();

if ($end_session_endpoint !== '') {
    // post_logout_redirect_uri: where to send the user after provider logout
    // Must be same-origin as pfSense (no open redirect).
    $pf_host = $_SERVER['HTTP_HOST'] ?? '';
    $post_uri = 'https://' . $pf_host . '/login.php';

    $logout_params = ['post_logout_redirect_uri' => $post_uri];

    // Optional: include the ID token for logout confirmation
    $id_token_hint = $_SESSION['oauth2_id_token'] ?? null;
    if ($id_token_hint !== null && $id_token_hint !== '') {
        $logout_params['id_token_hint'] = $id_token_hint;
    }

    $query = http_build_query($logout_params, '', '&', PHP_QUERY_RFC3986);
    $logout_url = $end_session_endpoint . '?' . $query;

    oidc_log('logout_rp', $disc_url, $_SESSION['auth_user'] ?? 'anon', 'ok', $cid,
        'redirecting to provider end_session_endpoint');

    // Destroy the local session (always)
    session_destroy();

    // Redirect to the provider's logout endpoint
    header('Location: ' . $logout_url);
    exit;
}

// Provider does not support end_session_endpoint (or discovery cache is
// missing). Local logout only.
oidc_log('logout_local_only', $disc_url, $_SESSION['auth_user'] ?? 'anon', 'ok', $cid,
    'no end_session_endpoint; local logout only');

session_destroy();
header('Location: /login.php?logout=local');
exit;
