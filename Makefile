# Cross-compile ARP IDS for Next Thing CHIP (ARMv7 hard-float / armhf)
#
# Host requirements (Ubuntu/Debian):
#   sudo apt install gcc-arm-linux-gnueabihf g++-arm-linux-gnueabihf
#   # For dynamic linking against target libs (optional):
#   sudo dpkg --add-architecture armhf
#   sudo apt update
#   sudo apt install libpcap-dev:armhf libsqlite3-dev:armhf
#
# Usage:
#   make                  # dynamic armhf binary
#   make static           # fully static binary (recommended for scp)
#   make scp HOST=chip@192.168.1.50
#   make clean

CROSS_COMPILE ?= arm-linux-gnueabihf-
CC            := $(CROSS_COMPILE)gcc
STRIP         := $(CROSS_COMPILE)strip

SRC           := arp_ids.c
TARGET        := arp_ids
TARGET_STATIC := arp_ids.static

CFLAGS        := -Wall -Wextra -O2 -std=gnu11 -D_GNU_SOURCE
LDFLAGS       := -lpcap -lsqlite3

# Static build needs the static libs. On Ubuntu these come from the :armhf packages
# or you can point STATIC_LIBS at a sysroot you built yourself.
STATIC_CFLAGS := $(CFLAGS)
STATIC_LDFLAGS := -static -lpcap -lsqlite3 -lpthread -ldl -lm

.PHONY: all static clean scp help

all: $(TARGET)

static: $(TARGET_STATIC)

$(TARGET): $(SRC)
	$(CC) $(CFLAGS) -o $@ $< $(LDFLAGS)
	$(STRIP) $@
	@echo "Built dynamic armhf binary: $@"
	@file $@

$(TARGET_STATIC): $(SRC)
	$(CC) $(STATIC_CFLAGS) -o $@ $< $(STATIC_LDFLAGS)
	$(STRIP) $@
	@echo "Built static armhf binary: $@"
	@file $@
	@ls -lh $@

# Convenience target: scp the (static preferred) binary
# Usage: make scp HOST=chip@192.168.1.50
scp: static
	@if [ -z "$(HOST)" ]; then \
		echo "Usage: make scp HOST=user@chip-ip"; \
		exit 1; \
	fi
	scp $(TARGET_STATIC) $(HOST):/tmp/arp_ids
	@echo "Binary copied to $(HOST):/tmp/arp_ids"
	@echo "On the CHIP run: sudo mv /tmp/arp_ids /usr/local/bin/arp_ids && sudo chmod 755 /usr/local/bin/arp_ids"

clean:
	rm -f $(TARGET) $(TARGET_STATIC)

help:
	@echo "Targets:"
	@echo "  make            - build dynamic armhf binary"
	@echo "  make static     - build fully static armhf binary (best for scp)"
	@echo "  make scp HOST=user@ip  - build static and scp it to the CHIP"
	@echo "  make clean"
	@echo ""
	@echo "Override toolchain with: make CROSS_COMPILE=/path/to/arm-linux-gnueabihf-"
