include $(TOPDIR)/rules.mk

PKG_NAME:=r3g-capd
PKG_VERSION:=5.1.2
PKG_RELEASE:=1

PKG_MAINTAINER:=R3G Diag Team
PKG_LICENSE:=MIT

include $(INCLUDE_DIR)/package.mk

define Package/r3g-capd
  SECTION:=net
  CATEGORY:=Network
  TITLE:=Xiaomi R3G Unified Zero-Copy Wireless Diagnostic Engine
  DEPENDS:=+libnl-tiny
endef

define Package/r3g-capd/description
  Single-engine dual-thread zero-copy 802.11 diagnostic daemon for Xiaomi R3G:
  TPACKET_V3 + Radiotap cBPF + 96MB RefCounted Slab Pool + Inline Auto-Latch
  + Zero-Copy HTTP Live Stream + Controlled Radiotap Injection.
endef

TARGET_CFLAGS += -I$(STAGING_DIR)/usr/include/libnl-tiny -O2 -Wall -Wextra -Werror -std=gnu11 -D_GNU_SOURCE
TARGET_LDFLAGS += -lnl-tiny -lpthread

define Build/Prepare
	mkdir -p $(PKG_BUILD_DIR)
	$(CP) ./src/* $(PKG_BUILD_DIR)/
endef

define Build/Compile
	$(MAKE) -C $(PKG_BUILD_DIR) \
		CC="$(TARGET_CC)" \
		CFLAGS="$(TARGET_CFLAGS)" \
		LDFLAGS="$(TARGET_LDFLAGS)"
endef

define Package/r3g-capd/install
	$(INSTALL_DIR) $(1)/usr/sbin
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/r3g-capd $(1)/usr/sbin/r3g-capd
endef

$(eval $(call BuildPackage,r3g-capd))
