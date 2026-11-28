pfSense-pkg-oauth2 — OpenID Connect authentication server package
==================================================================

Version 1.0.0
Target base OS: FreeBSD 16.0-CURRENT amd64 (pfSense 2.9.x dev snapshot)
OIDC provider: Authentik (https://auth.conzex.com)

This document covers building, installing, configuring, and rolling back the
package. It assumes operator access to the pfSense box and a matching
build host.

------------------------------------------------------------------
Contents
  1.  Build host requirements
  2.  Obtaining the source snapshot
  3.  Build the package
  4.  Install on pfSense
  5.  Configure the authentication server
  6.  Configure Authentik
  7.  Firewall rules
  8.  Verify the flow
  9.  Rollback procedure
 10.  Uninstall
 11.  Compatibility notes

------------------------------------------------------------------

1. Build host requirements
--------------------------

The build must target the exact FreeBSD kernel and PHP version the target
pfSense box is running.

Identify the target's versions:
  - Run `uname -r` on the pfSense box to get the kernel version.
  - Run `php -v` to get the PHP version.
  - Run `pkg info | head -30` to list installed packages (the package
    manager will use these to resolve dependencies).

Provision a matching build host:
  - FreeBSD 16.0-CURRENT (or a snapshot that matches the kernel minor
    version) amd64.
  - Install `pkg` and `make` from the base.
  - Install matching PHP: on the build host, `pkg install php` should
    pull the same major version as the target. For pfSense 2.7.x this
    is PHP 8.2; for 2.9 dev this is likely PHP 8.4. Document which
    version you matched.

If you do not have a matching FreeBSD build host:
  - Option A: Install FreeBSD 16.0-CURRENT in a VM (e.g. VirtualBox,
    VMware) matching the kernel/PHP of the target.
  - Option B: Use `pkg create` directly on the target box if it is
    permitted by your change-management policy (not recommended for
    a perimeter firewall).
  - Option C: If the target is already a dev snapshot with the package
    build tools, build in place and install locally.

Document the exact build host version (FreeBSD release string, PHP
version) in the package's `pkg-descr` and in your release notes.

2. Obtaining the source snapshot
--------------------------------

This package is self-contained. All source files are in this
deliverable. The build host needs:

  - `make`
  - `pkg` (for `pkg create`)
  - PHP matching the target version

No external source dependencies are required. The package does not
link against a private Netgate source tree; it follows public pfSense
conventions.

3. Build the package
--------------------

From the top-level package source directory:

    make
    pkg create

This produces a `pfSense-pkg-oauth2-1.0.0.pkg` file in the current
directory. Transfer it to the pfSense box via `scp` or the package
manager.

4. Install on pfSense
--------------------

Transfer the `.pkg` to the pfSense box:

    scp pfSense-pkg-oauth2-1.0.0.pkg root@<pfsense-ip>:/usr/local/etc/pkg/

On the pfSense box, install:

    pkg add /usr/local/etc/pkg/pfSense-pkg-oauth2-1.0.0.pkg

Or via the package manager UI:
  - Go to System > Package Manager
  - Upload the .pkg file
  - Click "Add" / "Install"

The package registers itself in `/usr/local/pkg/pfSense-pkg-oauth2.xml`
and the package manager will pick it up on the next refresh.

5. Configure the authentication server
--------------------------------------

After installation:

  1. Go to System > User Manager > Authentication Servers.
  2. Click "Add".
  3. Type: select "OAuth2 / OpenID Connect".
  4. Fill in the fields:
       - Descriptive name: e.g. "Authentik"
       - Discovery URL: https://auth.conzex.com/application/o/pfsense/.well-known/openid-configuration
       - Client ID: (from your Authentik application)
       - Client Secret: (from your Authentik application — confidential
         client; NEVER exposed to the browser)
       - Scopes: openid profile email
       - Redirect URI: derived automatically from the pfSense FQDN;
         format: https://<pfsense-fqdn>/oauth2/callback
       - Username claim: preferred_username
       - Email claim: email
       - Full-name claim: name
       - Group claim: groups
       - Default group: users (or whatever non-admin group you use)
       - Autocreate: toggle on/off
       - MFA hint: informational text about provider-side MFA

  5. Click "Save".

The configuration is stored under `$config['system']['authserver']` with
type key `oauth2`. It survives config backup/restore.

6. Configure Authentik
----------------------

On the Authentik server (https://auth.conzex.com):

  1. Go to Applications > Add application.
  2. Type: OpenID Connect.
  3. Provider settings:
       - Client type: Confidential
       - Client ID: (auto-generated; record it)
       - Client secret: (auto-generated; record it; do not expose)
  4. Token exchange settings:
       - Redirect URIs: https://<pfsense-fqdn>/oauth2/callback
         (Exact match; no wildcard.)
       - Post-logout Redirect URIs: https://<pfsense-fqdn>/index.php
       - Access token model: Legacy
       - Scopes: openid profile email
  5. Policy: bind the application to the user groups you want to allow
     access with. Map OIDC groups to pfSense groups using the mapping
     table in the authserver config (see Section 5 above).

  6. Verify: from the build host, fetch the discovery URL:
       curl -s https://auth.conzex.com/application/o/pfsense/.well-known/openid-configuration | jq .

7. Firewall rules
-----------------

The pfSense box must be able to reach the Authentik provider:

  - Create a firewall alias for the Authentik IP range:
      https://auth.conzex.com  (or the IP range of your Authentik
      cluster)

  - Add an outbound rule on LAN (or the interface where admins log in
    from) allowing TCP/443 to the alias.

  - If the pfSense box itself needs outbound internet access for
    discovery/JWKS fetches, ensure the WAN rule permits it (or use an
    inline proxy).

8. Verify the flow
------------------

  1. Open a browser and navigate to https://<pfsense-fqdn>.
  2. The login page should show the "Sign in with Authentik" button
     alongside the existing local database login form.
  3. Click the button. The browser should redirect to
     https://auth.conzex.com/application/o/pfsense/authorize/...
  4. Log in with your Authentik credentials.
  5. The browser should redirect back to
     https://<pfsense-fqdn>/oauth2/callback?code=...&state=...
  6. You should be logged into the pfSense webConfigurator.
  7. Check the log (Status > System Logs) for [OIDC] lines with
     the correlation ID.

  8. Break-glass test:
     - Open a second browser (or incognito window).
     - Navigate to https://<pfsense-fqdn>.
     - Use the local `admin` user (Local Database) to log in.
     - This must work regardless of the Authentik state.

9. Rollback procedure
---------------------

If the OIDC integration is causing problems:

  Step 1 — Disable the authserver without uninstalling:
    - Go to System > User Manager > Authentication Servers.
    - Click on the "OAuth2 / OpenID Connect" entry.
    - Uncheck "Enabled" (or set `enable` to 0 in the XML).
    - Save.
    - The "Sign in with Authentik" button disappears from the login
      page. Local login is unaffected.

  Step 2 — Full package removal:
    - Go to System > Package Manager.
    - Find pfSense-pkg-oauth2.
    - Click "Uninstall".
    - The package manager will prompt: "Remove the OAuth2 authentication
      server entry from config.xml?" — confirm.
    - The package files are removed and the config.xml entry is stripped.

  Step 3 — Verify:
    - Log in via local database.
    - Confirm the OIDC button is gone.
    - Confirm no residual `[OIDC]` log lines appear.

10. Uninstall
--------------

See Step 2 of the rollback procedure. The package's uninstall script
removes all files listed in `pkg-plist` and, with operator confirmation,
strips the `$config['system']['authserver']['oauth2']` entry from
config.xml.

11. Compatibility notes
-----------------------

- This package is designed for pfSense 2.7.x and 2.9.x.
- It conflicts with the official Netgate OIDC package
  (`pfSense-pkg-oidc` or `pfSense-pkg-openid-connect`). The package
  manager will refuse to install if the official package is present.
- Divergences between 2.7 and 2.9:
  - 2.7.x uses PHP 8.2; 2.9 dev uses PHP 8.4.
  - The login page hook point may differ slightly between versions.
    The package detects the hook mechanism and uses the correct one.
  - Config schema: both versions use `$config['system']['authserver']`;
    this package adds a new type key and does not modify existing
    entries.
- The package is versioned; upgrades migrate config automatically via
  the schema migration in the package's post-upgrade script.
