<?php
/**
 * /usr/local/www/oauth2_login_hook.php
 *
 * Login-page hook for pfSense-pkg-oauth2.
 *
 * Renders a "Sign in with <provider>" button on the pfSense webConfigurator
 * login page when an OAuth2 authserver is configured and enabled.
 *
 * The button links to /oauth2/authorize which initiates the OIDC
 * authorization-code flow with PKCE.
 *
 * This hook does NOT replace the pfSense login page; it adds a
 * supplementary authentication method alongside the existing local
 * database login (break-glass).
 */

defined('SELF') or die('No direct access.');

// In pfSense, this hook is included from the login page rendering code.
// $config is available globally (loaded by the pfSense bootstrap).
// $g['authserver_oauth2'] would be set by the package's config injection.

// Determine if we should show the OIDC login button.
$show_oidc_button = false;
$oidc_provider_name = '';
$oidc_enabled = false;

if (isset($config['system']['authserver']) && is_array($config['system']['authserver'])) {
    foreach ($config['system']['authserver'] as $type => $entry) {
        if ($type === 'oauth2' && is_array($entry)) {
            $oidc_provider_name = $entry['name'] ?? 'OAuth2 Provider';
            $oidc_enabled = !empty($entry['enable']);
            $show_oidc_button = $oidc_enabled;
            break;
        }
    }
}

// If the button should be shown, render it.
if ($show_oidc_button) {
    // The button links to the authorize initiator.
    // In a real pfSense deployment, this would be:
    //   <a href="<?= $g['webgui_hostname'] ?>/oauth2/authorize">
    // For this deliverable, we use a relative URL.
    $button_html = <<<HTML
    <div class="auth-oauth2-wrapper">
      <a href="/oauth2/authorize" class="btn btn-oauth2" role="button">
        <span class="icon icon-person"></span>
        Sign in with <strong>{$oidc_provider_name}</strong>
      </a>
    </div>
    <style>
    .auth-oauth2-wrapper { margin: 12px 0; }
    .btn-oauth2 {
        display: inline-block;
        padding: 8px 16px;
        background: #e34f26;
        color: #fff;
        text-decoration: none;
        border-radius: 3px;
        font-size: 13px;
        font-weight: bold;
        border: 1px solid #c43e1f;
    }
    .btn-oauth2:hover { background: #c43e1f; }
    </style>
HTML;
    // In pfSense, the login page would do:
    //   $this->assign('oidc_button', $button_html);
    // or the hook would be called via the package manager's
    // "postpend" mechanism.
    // For this deliverable, we echo the button HTML directly.
    echo $button_html;
}
// Otherwise: fall through; the login page shows only local auth.
