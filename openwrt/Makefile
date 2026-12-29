# SPDX-License-Identifier: MIT
include $(TOPDIR)/rules.mk

PKG_NAME:=mbsmtp
PKG_VERSION:=0.3.0
PKG_RELEASE:=1
PKG_LICENSE:=MIT
PKG_LICENSE_FILES:=LICENSE

include $(INCLUDE_DIR)/package.mk

define Package/mbsmtp
  SECTION:=mail
  CATEGORY:=Mail
  TITLE:=Tiny SMTP-over-TLS client compatible with msmtp CLI
  URL:=https://github.com/jeffcaiz/mbsmtp
  DEPENDS:=+libmbedtls +ca-bundle
endef

define Package/mbsmtp/description
 mbsmtp is a minimal command-line SMTP client built on mbedTLS.
 It is compatible with mainstream msmtp command-line options and sendmail
 invocation from standard input. It supports implicit TLS, STARTTLS, and
 AUTH PLAIN and LOGIN.
endef

define Package/mbsmtp/conffiles
/etc/mbsmtprc
endef

define Package/mbsmtp-mta
  SECTION:=mail
  CATEGORY:=Mail
  TITLE:=Use mbsmtp as the sendmail MTA (alternatives links)
  URL:=https://github.com/jeffcaiz/mbsmtp
  DEPENDS:=+mbsmtp
  ALTERNATIVES:=\
    100:/usr/sbin/sendmail:/usr/bin/mbsmtp \
    100:/usr/lib/sendmail:/usr/bin/mbsmtp
endef

define Package/mbsmtp-mta/description
 Registers update-alternatives links (priority 100) so that
 /usr/sbin/sendmail and /usr/lib/sendmail point to /usr/bin/mbsmtp.
endef

define Build/Compile
	$(call Build/Compile/Default, \
		CFLAGS="$(TARGET_CFLAGS)" \
		CPPFLAGS="$(TARGET_CPPFLAGS)" \
		LDFLAGS="$(TARGET_LDFLAGS)")
endef

define Package/mbsmtp/install
	$(INSTALL_DIR) $(1)/usr/bin
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/mbsmtp $(1)/usr/bin/mbsmtp
	$(INSTALL_DIR) $(1)/etc
	$(INSTALL_CONF) $(CURDIR)/files/mbsmtprc $(1)/etc/mbsmtprc
endef

define Package/mbsmtp-mta/install
	$(INSTALL_DIR) $(1)/usr/sbin $(1)/usr/lib
endef

$(eval $(call BuildPackage,mbsmtp))
$(eval $(call BuildPackage,mbsmtp-mta))
