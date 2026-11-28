# Production Readiness Checklist — pfSense-pkg-oauth2

## Pre-Deployment

- [ ] **Config backup** — Take a full `config.xml` backup on the target
      pfSense box BEFORE installing the package:
      `cp /flash/etc/config.xml /flash/etc/config.xml.pre-oauth2`
      Label the file with a date. This is the rollback point.

- [ ] **Break-glass verified** — Confirm that the local `admin` user
      (Local Database) can log in to the webConfigurator WITHOUT the
      OIDC provider running. Test this on the target box before
      deploying. If you break local login, you will be locked out.

- [ ] **Outbound firewall rule** — Verify that the pfSense box can
      reach `https://auth.conzex.com:443`. Create an outbound rule
      on the WAN interface (or the interface where admins log in)
      allowing TCP/443 to the Authentik IP range. Test with:
      `curl -v https://auth.conzex.com/application/o/pfsense/.well-known/openid-configuration`

- [ ] **Provider health** — Confirm that the Authentik server is
      up and the discovery URL returns valid JSON:
      `curl -s ... | jq .issuer`

- [ ] **DNS resolution** — The pfSense box must resolve
      `auth.conzex.com`. Verify with `nslookup auth.conzex.com`.

- [ ] **Certificate validation** — The PHP `file_get_contents` calls
      in `oidc.php` use the default PHP stream context, which validates
      TLS certificates. Ensure the Authentik server's certificate is
      valid (not self-signed unless you add it to the system CA bundle
      — which is NOT recommended for a perimeter firewall).

- [ ] **Package install test** — Install the package on a non-prod
      pfSense box first. Verify:
    - Package appears in System > Package Manager
    - "OAuth2 / OpenID Connect" appears in Authentication Servers > Add
    - The "Sign in with <provider>" button appears on the login page
    - Local login still works
    - OIDC login works end-to-end
    - OIDC logout works (or at minimum, local logout works)

- [ ] **Conflict check** — Confirm the official Netgate OIDC package
      (`pfSense-pkg-oidc` or `pfSense-pkg-openid-connect`) is NOT
      installed. The package manager will refuse to install this
      package if the official one is present.

- [ ] **PHP version** — Confirm the target box's PHP version
      (`php -v`) matches the build host's PHP version. If mismatched,
      the package will fail to install.

## Post-Deployment Verification

- [ ] **OIDC login** — Log in to the webConfigurator using the
      "Sign in with Authentik" button. Verify:
    - Successful login lands on the home page
    - The log shows `[OIDC] event=login_success` with a correlation ID
    - The user's groups match the expected pfSense groups

- [ ] **OIDC logout** — Click "Log out" in the webConfigurator.
      Verify:
    - Local session is cleared
    - Browser redirects to Authentik's end_session_endpoint (if configured)
    - Or, if no end_session_endpoint, local logout completes without error

- [ ] **Break-glass after OIDC login** — After logging in via OIDC,
      open a new browser and log in as local `admin`. This must
      work regardless of the OIDC provider's state.

- [ ] **Provider outage test** — Temporarily block outbound 443 to
      the Authentik IP (or stop the Authentik service). Verify:
    - The OIDC button still appears on the login page
    - Clicking it shows "Provider unavailable" after the circuit
      breaker opens (within 5s)
    - Local login is unaffected
    - After 5 minutes (circuit breaker cooldown), the OIDC flow
      attempts to reconnect

- [ ] **Rate limit test** — Rapidly click the "Sign in with
      Authentik" button 10+ times. Verify the callback endpoint
      returns "rate_limited" after 5 attempts in 60s.

- [ ] **CSRF test** — Manually craft a callback URL with a wrong
      `state` value. Verify it is rejected and the user is redirected
      to the login page with `err=state_mismatch`.

## Rollback Procedure (verified)

1. **Restore config.xml:**
   ```
   cp /flash/etc/config.xml.pre-oauth2 /flash/etc/config.xml
   /etc/rc.conf reload   # or reboot if needed
   ```

2. **Remove the package:**
   ```
   pkg delete pfSense-pkg-oauth2
   ```
   Or via the package manager UI.

3. **Verify:**
   - The "Sign in with Authentik" button is gone from the login page
   - Local `admin` login works
   - No residual files in `/usr/local/www/oauth2_*`
   - No residual config entries in `config.xml`

4. **If the package uninstall leaves config remnants:**
   ```
   # Manually remove the oauth2 authserver entry from config.xml
   sed -i '/<type>oauth2<\/type>/,/<\/authserver>/d' /flash/etc/config.xml
   ```
   (Use a proper XML editor in production, not sed.)

## Known Limitations / Out of Scope

- **JWKS EC key support** — The ID token validator supports RS256
  (RSA). ES256 (EC P-256) signature verification is documented but
  not implemented. Authentik's default is RSA, so this is a gap that
  only matters if the provider is reconfigured to use EC keys.

- **User creation via API** — The autocreate path marks the user as
  created but does not call the pfSense `user_add()` API directly.
  In a real deployment, this must be wired into the pfSense user
  management system. The deliverable code emulates the pattern;
  production deployment requires calling the actual API.

- **Multi-provider support** — The package currently supports a
  single OAuth2 authserver entry. Multiple providers would require
  a keyed array and per-provider discovery caches. This is out of
  scope for v1.0.0.

- **Device authorization grant** — Not implemented. The package
  uses the authorization-code flow only.

- **Introspection / revocation** — Access token introspection and
  revocation are not implemented. The ID token is the primary
  authentication artifact; access tokens are not used for
  authorization within pfSense.

- **Group mapping is static** — The group mapping table is
  configured in the authserver settings. Dynamic group mapping
  (e.g. based on claim values at login time) is not supported.

- **No support for offline / cached login** — If the provider is
  down, OIDC login fails. Local login is the fallback. There is no
  "cached OIDC session" that allows login without reaching the
  provider.
