# Test Plan — pfSense-pkg-oauth2

## Test Strategy

Three tiers of testing, from fastest to slowest:

| Tier | What | How often | Tool |
|------|------|-----------|------|
| **Unit** | PKCE, state/nonce, claim validation, JWS sig, user mapping | Every commit | `tests/unit/oidc_test.php` |
| **Integration (mock)** | Full flow against the mock OIDC provider | Every commit | `tests/integration/flow_test.php` |
| **Integration (live)** | Full flow against real Authentik | Before each release | Manual QA checklist below |

---

## 1. Unit Tests

**File:** `tests/unit/oidc_test.php`

Run:
```bash
php -I tests/unit/oidc_test.php
```

Coverage:

| Test ID | What it verifies |
|---------|-----------------|
| T1 | PKCE S256: verifier is 43–128 chars, challenge is exactly 43 base64url chars |
| T2 | PKCE self-check: challenge matches its own verifier |
| T3 | PKCE negative: a different verifier produces a mismatch |
| T4 | `hash_equals` (constant-time) returns true/false correctly |
| T5 | Correlation ID format: `oidc-<16 hex>` and uniqueness |
| T6 | b64url encode/decode round-trip is lossless |
| T7 | ID token happy path: RSA-signed token with correct claims passes validation |
| T8 | Expired ID token (`exp` in the past) is rejected |
| T9 | Wrong-audience ID token is rejected |
| T10 | Nonce-mismatched ID token is rejected |
| T11 | `alg=none` ID token is rejected |
| T12 | `alg=HS256` ID token is rejected (not in pinned set {RS256, ES256}) |
| T13 | ID token signed with the wrong key is rejected |
| T14 | User mapping: autocreate + group mapping table assigns mapped groups; `admins` is blocked |
| T15 | User mapping: autocreate off still derives username but does not create |
| T16 | User mapping: empty username claim produces an error |
| T17 | JWK → PEM RSA key reconstruction produces a valid public key |

Exit code: `0` = all pass, `1` = failures.

---

## 2. Integration Tests (Mock Provider)

**Files:**
- `tests/integration/mock_provider/mock_oidc_provider.php`
- `tests/integration/flow_test.php`

### Setup

```bash
# Register the test callback URI
echo "http://127.0.0.1:9090/oauth2/callback" > \
  tests/integration/mock_provider/.mock_redirects.txt

# Start the mock provider
php -S 127.0.0.1:8099 tests/integration/mock_provider/mock_oidc_provider.php &
MOCK_PID=$!

# Run the flow test
php -I tests/integration/flow_test.php

# Cleanup
kill $MOCK_PID
```

### What the flow test exercises

| Step | Function called | Verifies |
|------|----------------|----------|
| 1 | `oidc_fetch_discovery()` | Discovery document is fetched and has required fields |
| 2 | `oidc_fetch_jwks()` | JWKS is fetched and contains the expected key |
| 3 | `oidc_generate_pkce()` | PKCE S256 self-check passes |
| 4 | GET `/authorize` (mock) | Provider issues a code and redirects with `state` |
| 5 | `oidc_exchange_code()` | Back-channel token exchange returns an `id_token` |
| 6 | `oidc_validate_id_token()` | JWS signature verified; iss/aud/exp/iat/nonce all pass |
| 7 | `oidc_map_user()` | Local username and groups derived correctly |
| 8 | `oidc_validate_id_token()` (negative) | Wrong nonce → rejected |
| 9 | `oidc_validate_id_token()` (negative) | Wrong audience → rejected |

Exit code: `0` = all pass, `1` = failures, `2` = provider not reachable.

---

## 3. Manual QA Checklist (Live Authentik)

Run this on a staging pfSense box before promoting to production.

### 3.1 Pre-condition checks

- [ ] `php -v` matches the build host's PHP version
- [ ] `curl -v https://auth.conzex.com/application/o/pfsense/.well-known/openid-configuration` returns 200 with valid JSON
- [ ] Outbound firewall rule allows TCP/443 from the pfSense box to the Authentik IP range
- [ ] config.xml is backed up (`cp /flash/etc/config.xml /flash/etc/config.xml.pre-oauth2`)
- [ ] Local `admin` login (Local Database) works on a clean session

### 3.2 Package installation

- [ ] `pkg add /path/to/pfSense-pkg-oauth2-1.0.0.pkg` completes without error
- [ ] `pkg info pfSense-pkg-oauth2` shows version 1.0.0
- [ ] `System > Package Manager` shows the package as installed
- [ ] `System > User Manager > Authentication Servers > Add` shows "OAuth2 / OpenID Connect" as a type
- [ ] The official OIDC package (if present) is NOT installed (or was uninstalled first)

### 3.3 Configuration

- [ ] Create an authserver entry of type "OAuth2 / OpenID Connect"
- [ ] Discovery URL: `https://auth.conzex.com/application/o/pfsense/.well-known/openid-configuration`
- [ ] Client ID and Secret match the Authentik application
- [ ] Redirect URI matches the one registered in Authentik
- [ ] Username claim: `preferred_username`
- [ ] Group claim: `groups`
- [ ] Default group: `users` (or the appropriate non-admin group)
- [ ] Autocreate: enabled (for first login)
- [ ] Group mapping table: OIDC group → pfSense local group (no `admins` entry)
- [ ] Save; verify the entry appears in `config.xml` under `<authserver><type>oauth2</type>`

### 3.4 OIDC login flow

- [ ] Open `https://<pfsense-fqdn>/login.php` in a clean browser (or incognito)
- [ ] The "Sign in with Authentik" button is visible alongside the local login form
- [ ] Click the button → browser redirects to `https://auth.conzex.com/application/o/pfsense/authorize/`
- [ ] Authenticate at the provider (with MFA if configured)
- [ ] Browser redirects back to `https://<pfsense-fqdn>/oauth2/callback?code=...&state=...`
- [ ] The webConfigurator home page loads (no error)
- [ ] The user is logged in with the expected groups
- [ ] Check `Status > System Logs` for `[OIDC] event=login_success` with a correlation ID

### 3.5 Break-glass verification

- [ ] Open a second browser (or incognito window)
- [ ] Navigate to `https://<pfsense-fqdn>/login.php`
- [ ] Log in as local `admin` (Local Database)
- [ ] This must work even if the Authentik provider is down
- [ ] Verify that the `admin` user's privileges are unchanged

### 3.6 Provider outage simulation

- [ ] Temporarily block outbound 443 to the Authentik IP (or stop the service)
- [ ] Click the "Sign in with Authentik" button
- [ ] Within 5 seconds, the page should show "Provider unavailable" (circuit breaker)
- [ ] Local login still works
- [ ] After 5 minutes, the OIDC flow should attempt to reconnect (half-open probe)
- [ ] Restore the provider; verify OIDC login works again

### 3.7 CSRF / state validation

- [ ] Navigate to the callback URL with a wrong `state` value
- [ ] Verify the response is a redirect to `login.php?err=state_mismatch`
- [ ] No session is established

### 3.8 Logout

- [ ] Log in via OIDC
- [ ] Click "Log out" in the webConfigurator
- [ ] Browser should redirect to the provider's `end_session_endpoint` (if configured)
- [ ] Or: local session is cleared and the user is sent to the login page
- [ ] The provider session should be ended (RP-initiated logout)

### 3.9 Autocreate user

- [ ] Log in as a user who does NOT exist locally (but is in Authentik)
- [ ] If autocreate is enabled, the user is created with the default group
- [ ] The user can log in and has the expected group permissions
- [ ] Verify the user does NOT have `admins` group membership

### 3.10 Rate limiting

- [ ] Rapidly click the "Sign in with Authentik" button 10+ times
- [ ] After 5 attempts in 60 seconds, the callback should return "rate_limited"
- [ ] No 500 errors or stack traces in the response

### 3.11 Package removal / rollback

- [ ] `pkg delete pfSense-pkg-oauth2`
- [ ] The "Sign in with Authentik" button is gone from the login page
- [ ] Local login still works
- [ ] No residual files in `/usr/local/www/oauth2_*`
- [ ] The config.xml authserver entry can be manually removed if desired

---

## 4. Security Testing

### 4.1 Static analysis

```bash
# If available in the build environment:
phpcs --standard=PSR12 lib/oidc.php usr/local/www/oauth2_*.php
```

### 4.2 Manual security checks

| Check | What to look for |
|-------|-----------------|
| No secrets in logs | Grep `/var/log/pfSense-oauth2.log` for the client secret; it must not appear |
| No eval() | `grep -rn 'eval(' lib/ usr/local/www/` — no matches |
| No shell interpolation of user data | `grep -rn 'system(\|exec(\|passthru(' lib/ usr/local/www/` — no matches |
| Constant-time comparison | State and PKCE uses `hash_equals()` |
| Session rotation | `session_regenerate_id(true)` is called on successful login |
| TLS-only outbound | All `file_get_contents` calls use `https://` URLs |
| No wildcard redirect URIs | The redirect URI is an exact string match in the config |

---

## 5. Performance / Reliability

| Metric | Target | How to measure |
|--------|--------|---------------|
| Discovery fetch latency | < 5s (bounded by timeout) | Time the OIDC authorize endpoint |
| Token exchange latency | < 5s | Time the callback endpoint |
| Circuit breaker open time | 5 minutes after 3 failures | Block the provider; time the recovery |
| JWKS cache hit rate | > 99% over 24h | Check cache file mtime |
| Login page render with OIDC button | No measurable latency | Load the login page; the button is static HTML |
