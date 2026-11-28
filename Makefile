# Makefile for the pfSense-pkg-oauth2 FreeBSD port.
#
# This builds a self-contained .pkg (no external source tarball; all PHP
# source ships in this port). It is meant to be run inside a FreeBSD 16.0
# build host whose PHP matches the target pfSense box.
#
# Build:  make package
# Install (locally, for testing):  make install
# Uninstall:  make deinstall

PORTNAME=	pfSense-pkg-oauth2
DISTVERSION=	1.0.0
CATEGORIES=	security

MAINTAINER=	sumit.kumawat@example.com
COMMENT=	OIDC (OpenID Connect) authentication server for pfSense webConfigurator

# PHP version must match the target pfSense box.
# 2.7.x ships PHP 8.2; 2.9 dev ships 8.4. Set this to the target's version.
USE_PHP=	8.2
USE_PHP_EXT=	openssl json filter
PHP_EXTENSIONS=	${USE_PHP_EXT}

# No runtime dependencies beyond PHP + the pfSense base itself.
BUILD_DEPENDS=

# Conflict detection: refuse to build if the official OIDC package
# files are present on the target (handled by pkg at install time via
# the <conflicts> block in the package XML; also guarded here as a
# build-time sanity check for the local dev install).
CONFLICTS=	pfSense-pkg-oidc-[0-9]* pfSense-pkg-openid-connect-[0-9]*

# Files to install. Relative to STAGEDIR (${PREFIX}).
PLIST_FILES=
PLIST_FILES+=	lib/php/oidc.php
PLIST_FILES+=	www/oauth2_login_hook.php
PLIST_FILES+=	www/oauth2_authorize.php
PLIST_FILES+=	www/oauth2_callback.php
PLIST_FILES+=	www/oauth2_logout_hook.php
PLIST_FILES+=	pkg/pfSense-pkg-oauth2.xml
PLIST_FILES+=	share/${PORTNAME}/oauth2_authserver.png
PLIST_FILES+=	share/${PORTNAME}/oauth2_login_button.svg

do-build:
	# No compilation; the PHP source is shipped verbatim.
	${.TARGET_DIR} (true || ${ECHO} "Build: nothing to compile")

do-install:
	${MKDIR}	${STAGEDIR}${PREFIX}/lib/php
	${MKDIR}	${STAGEDIR}${PREFIX}/www
	${MKDIR}	${STAGEDIR}${PREFIX}/pkg
	${MKDIR}	${STAGEDIR}${PREFIX}/share/${PORTNAME}
	${INSTALL_SCRIPT}	${.CURDIR}/lib/oidc.php ${STAGEDIR}${PREFIX}/lib/php/oidc.php
	${INSTALL_SCRIPT}	${.CURDIR}/usr/local/www/oauth2_login_hook.php ${STAGEDIR}${PREFIX}/www/
	${INSTALL_SCRIPT}	${.CURDIR}/usr/local/www/oauth2_authorize.php ${STAGEDIR}${PREFIX}/www/
	${INSTALL_SCRIPT}	${.CURDIR}/usr/local/www/oauth2_callback.php ${STAGEDIR}${PREFIX}/www/
	${INSTALL_SCRIPT}	${.CURDIR}/usr/local/www/oauth2_logout_hook.php ${STAGEDIR}${PREFIX}/www/
	${INSTALL_DATA}	${.CURDIR}/pfSense-pkg-oauth2.xml ${STAGEDIR}${PREFIX}/pkg/

post-install:
	@${ECHO} "pfSense-pkg-oauth2 installed."
	@${ECHO} "Configure via System > User Manager > Authentication Servers > Add."
	@${ECHO} "Break-glass: local admin login is always available."

.include "${FILESDIRS}/../www/Makefile.inc" # pfSense www hook (best-effort)

.include <bsd.port.mk>
