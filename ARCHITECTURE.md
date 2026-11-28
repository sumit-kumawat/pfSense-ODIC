# pfSense-pkg-oauth2 — Architecture Document

## 1. Components

| Layer | Responsibility | Key Files |
|-------|---------------|-----------|
| **Authserver type registration** | Adds "OAuth2 / OpenID Connect" as a new type under `$config['system']['authserver']` with type key `oauth2`. Appears in System > User Manager > Authentication Servers > Add. | `pfSense-pkg-oauth2.xml`, `pkg-plist` |
| **Login-page integration** | Renders a "Sign in with <provider>" button on the existing login page when the OIDC authserver is enabled. Does NOT replace the login page. | `oauth2_login_hook.php` |
| **Authorization initiator** | Generates PKCE S256, state, nonce; stores them in session; redirects to the provider's authorization endpoint. | `oauth2_authorize.php` |
| **Callback endpoint** | Receives the provider's redirect, validates state, exchanges the code for tokens (back-channel), validates the ID token, maps claims to a local user, rotates the session ID, and establishes the authenticated session. | `oauth2_callback.php` |
| **Front-channel logout** | On pfSense logout, redirects to the provider's `end_session_endpoint` (RP-initiated logout) if available. | `oauth2_logout_hook.php` |
| **OIDC client library** | Discovery fetch + cache, JWKS fetch + cache, PKCE S256, token exchange, ID token validation (iss/aud/exp/iat/nonce/JWS signature), user mapping, rate limiting, circuit breaker. | `lib/oidc.php` |
| **Circuit breaker** | Prevents a dead provider from hanging login. Opens after 3 consecutive failures; half-open probe after 5-minute cooldown. | `lib/circuit_breaker.php` |
| **Structured logger** | Writes `[OIDC] event=... user=... result=... cid=...` lines to syslog. No PII beyond username. No secrets. | `lib/logger.php` |
| **Config storage** | Under `$config['system']['authserver']` with type key `oauth2`. Survives config backup/restore. | `config.xml` (package-injected) |
| **Package manager** | Install/upgrade/uninstall via `pkg`. Conflict detection against the official OIDC package. | `Makefile`, `pkg-plist`, `pkg-descr` |

## 2. Flow Diagram (text)

```
Browser                    pfSense webConfigurator              Authentik Provider
   |                              |                                    |
   | 1. User opens /login.php    |                                    |
   |<────────────────────────────|                                    |
   |   (shows "Sign in with     |                                    |
   |    Authentik" button)      |                                    |
   |                              |                                    |
   | 2. User clicks button       |                                    |
   |────────────────────────────>|                                    |
   |   (GET /oauth2/authorize)  |                                    |
   |                              |                                    |
   |                              | 3. Generate PKCE, state, nonce     |
   |                              |    Store in session                |
   |                              |    Fetch discovery (cached)        |
   |                              |    Check circuit breaker           |
   |                              |                                    |
   | 4. 302 Redirect to provider |                                    |
   |─────────────────────────────────────────────────────────────────>|
   |   ?response_type=code                                            |
   |    &client_id=...&code_challenge=...&state=...&nonce=...        |
   |                              |                                    |
   |                              |                          5. User authenticates
   |                              |                             at provider (MFA, etc.)
   |                              |                                    |
   | 6. 302 Redirect back to     |                                    |
   |    /oauth2/callback?code=..&state=..                             |
   |<─────────────────────────────────────────────────────────────────|
   |                              |                                    |
   | 7. Browser hits callback     |                                    |
   |────────────────────────────>|                                    |
   |                              |                                    |
   |                              | 8. Validate state (CSRF)          |
   |                              |    Retrieve PKCE verifier, nonce   |
   |                              |    from session                    |
   |                              |                                    |
   |                              | 9. POST to token_endpoint         |
   |                              |    (back-channel, TLS-only)       |
   |                              |    with code + verifier +         |
   |                              |    client credentials (Basic)     |
   |                              |──────────────────────────────────>|
   |                              |<──────────────────────────────────|
   |                              | 10. {access_token, id_token, ...} |
   |                              |                                    |
   |                              | 11. Fetch JWKS (cached)          |
   |                              |    Validate id_token:             |
   |                              |      iss, aud, exp, iat, nonce    |
   |                              |      JWS signature (RSA/ES)       |
   |                              |      reject alg=none              |
   |                              |                                    |
   |                              | 12. Map claims → local user       |
   |                              |    (autocreate or pre-provision)  |
   |                              |    group mapping table            |
   |                              |    NEVER assign 'admins'          |
   |                              |                                    |
   |                              | 13. session_regenerate_id(true)   |
   |                              |     (fixation prevention)        |
   |                              |    Establish authenticated session|
   |                              |                                    |
   | 14. 302 to /index.php       |                                    |
   |<────────────────────────────|                                    |
   |   (logged in)               |                                    |
   |                              |                                    |
   | 15. User clicks "Log out"   |                                    |
   |────────────────────────────>|                                    |
   |                              | 16. Clear local session            |
   |                              |     302 to end_session_endpoint    |
   |                              |──────────────────────────────────>|
   |                              |    (RP-initiated logout)          |
```

## 3. Data Model (config.xml)

The OAuth2 authserver is stored under `$config['system']['authserver']` with type key
`oauth2`. The schema:

```xml
<authserver>
  <type>oauth2</type>
  <name>Authentik</name>
  <discovery_url>https://auth.conzex.com/application/o/pfsense/.well-known/openid-configuration</discovery_url>
  <client_id>pfsense-conzrex-...</client_id>
  <client_secret>...</client_secret>
  <scopes>openid profile email</scopes>
  <redirect_uri>https://pfsense.example.com/oauth2/callback</redirect_uri>
  <username_claim>preferred_username</username_claim>
  <email_claim>email</email_claim>
  <fullname_claim>name</fullname_claim>
  <group_claim>groups</group_claim>
  <default_group>users</default_group>
  <autocreate>1</autocreate>
  <group_mapping>
    <oidc_group name="conzrex-admins">admins</oidc_group>
    <oidc_group name="conzrex-users">users</oidc_group>
  </group_mapping>
  <enable>1</enable>
</authserver>
```

Key fields:

- `type`: Always `oauth2`. This is the key that identifies the authserver
  type in the GUI and in the config.
- `discovery_url`: The OIDC discovery document URL. The package fetches this
  to discover `authorization_endpoint`, `token_endpoint`, `jwks_uri`,
  `end_session_endpoint`.
- `client_id` / `client_secret`: OIDC confidential client credentials.
  The secret is stored in config.xml and used server-side only.
- `redirect_uri`: Must match exactly the redirect URI registered with the
  provider. No wildcards.
- `username_claim`: The OIDC claim to use for the local username
  (default: `preferred_username`).
- `group_claim`: The OIDC claim containing group memberships
  (default: `groups`).
- `default_group`: The pfSense local group assigned when autocreate is
  enabled and no mapping matches.
- `autocreate`: Whether to automatically create the local user on first
  successful login. If off, the user must be pre-provisioned.
- `group_mapping`: Explicit table of OIDC group → pfSense group.
  `admins` is always blocked from auto-assignment.
- `enable`: 1 = active, 0 = disabled. When disabled, the login button
  is hidden but the config entry persists.

## 4. Security Boundaries

### 4.1 Trust boundaries

```
┌─────────────────────────────────────────────────────────────────┐
│  Untrusted: User's browser, OIDC provider (Authentik)           │
├─────────────────────────────────────────────────────────────────┤
│  Trusted: pfSense webConfigurator (this package)                │
│  - OIDC client library (lib/oidc.php)                          │
│  - Callback endpoint (oauth2_callback.php)                     │
│  - Local user database (pfSense auth.inc)                      │
│  - config.xml (authserver entry)                               │
└─────────────────────────────────────────────────────────────────┘
```

### 4.2 Key security properties

| Property | Mechanism |
|----------|-----------|
| **No client secret in browser** | Token exchange is back-channel (server-side POST with Basic auth). The secret is in config.xml and never rendered in HTML. |
| **CSRF on callback** | `state` is a 128-bit random value stored in the session and validated with `hash_equals()` (constant-time). |
| **PKCE S256** | Code verifier (43–128 random chars) is stored in session; the challenge is sent to the provider. The verifier is sent back-channel during token exchange. |
| **ID token validation** | `iss`, `aud`, `exp`, `iat`, `nonce` all validated. JWS signature verified against JWKS. `alg` pinned to {RS256, ES256}; `none` explicitly rejected. |
| **Session fixation** | `session_regenerate_id(true)` on successful login, BEFORE storing authenticated state. |
| **No privilege escalation** | Group mapping is explicit. `admins` is never auto-assigned from OIDC claims. Autocreated users get only the `default_group`. |
| **Fail-closed** | Every validation error denies login and logs the reason. No fallback to "allow". |
| **Provider outage resilience** | Circuit breaker: 3 consecutive failures → open for 5 minutes. Login button shows "Provider unavailable". Local login unaffected. |
| **Rate limiting** | Callback and authorize endpoints are rate-limited (5 requests/60s/IP) via file-backed counters. |
| **No secrets in logs** | Client secret, ID token, access token are never logged. Only correlation IDs, event types, and usernames. |

## 5. STRIDE Threat Model Summary

| Threat | Attack | Mitigation | Residual Risk |
|--------|--------|------------|---------------|
| **S**poofing | Attacker impersonates the OIDC provider | TLS-only outbound; discovery/JWKS fetched over HTTPS with cert validation; JWS signature verified against pinned JWKS keys | Provider's CA compromise (out of scope) |
| **T**ampering | Attacker tampers with the ID token or redirect | JWS signature verification; state/nonce CSRF; `redirect_uri` must match exactly | Provider-side tampering (out of scope) |
| **R**epudiation | Attacker denies performing an action | Structured syslog with correlation IDs; event timestamps | Log retention policy (ops concern) |
| **I**nformation disclosure | Attacker learns client secret or token values | Secret in config.xml (0600); never in browser or logs; ID token only in session (encrypted at rest via PHP session) | config.xml backup exposure (ops concern) |
| **D**enial of service | Attacker overwhelms the OIDC flow or provider | 5s bounded timeouts; circuit breaker; rate limiting; provider outage does not affect local login | Provider DDoS (out of scope) |
| **E**levation of privilege | Attacker gains admin via OIDC claims | `admins` never auto-assigned; group mapping is explicit; autocreate only assigns `default_group` | Manual misconfiguration of group mapping (ops concern) |

## 6. Dependencies

- **PHP 8.2+** with `openssl`, `filter`, `json` extensions
- **pfSense 2.7.x or 2.9.x** with the standard `config.xml` schema
- **Outbound HTTPS (TCP/443)** to the Authentik provider
- **No external PHP packages** (no Composer dependencies); all OIDC logic
  is implemented natively

## 7. Versioned Migration Strategy

Config schema changes between package versions are handled by:

1. **Version key** in the authserver config: `<schema_version>1</schema_version>`.
2. **Post-upgrade script** in the package's `Makefile` (or `post-install`
   hook) checks the current `schema_version`. If it's older than the
   package's expected version, it migrates the config (e.g. adds new
   fields with defaults).
3. **Uninstall** does NOT remove the authserver entry from config.xml
   (it preserves user configuration). The operator manually deletes it
   if desired.

This ensures that upgrading from 1.0.0 to 1.1.0 (e.g. adding a
new field) does not break existing configurations.
