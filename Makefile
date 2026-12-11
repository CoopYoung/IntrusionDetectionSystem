# Cross-compile the IDS for a Next Thing CHIP (ARMv7 hard-float / armhf).
#
# Host requirements (Ubuntu/Debian):
#   sudo apt install gcc-arm-linux-gnueabihf g++-arm-linux-gnueabihf
#   sudo dpkg --add-architecture armhf
#   sudo apt update
#   sudo apt install libpcap-dev:armhf libsqlite3-dev:armhf
#
#   make                  # dynamic armhf binary
#   make static           # fully static binary (recommended for scp)
#   make native           # host binary, for a local smoke test
#   make test             # parser and detector tests on the host
#   make scp HOST=chip@192.168.1.50
#   make clean

CROSS_COMPILE ?= arm-linux-gnueabihf-
CC            := $(CROSS_COMPILE)gcc
STRIP         := $(CROSS_COMPILE)strip
HOST_CC       ?= gcc
HOST_MULTIARCH := $(shell $(HOST_CC) -print-multiarch 2>/dev/null)
# -dev packages ship an unversioned libpcap.so. A runtime-only install still
# has the SONAME, which gcc accepts as an input file.
host_lib = $(firstword $(wildcard /usr/lib/$(HOST_MULTIARCH)/$(1).so /usr/lib/$(HOST_MULTIARCH)/$(1).so.*))
HOST_LDLIBS := $(call host_lib,libpcap) $(call host_lib,libsqlite3) -lpthread -lm

SRC := \
	src/util.c \
	src/db.c \
	src/inventory.c \
	src/alerts.c \
	src/oui.c \
	src/dns.c \
	src/arp.c \
	src/dhcp.c \
	src/flow.c \
	src/traffic_analysis.c \
	src/presence.c \
	src/ssdp.c \
	src/notify.c \
	src/ra.c \
	src/names.c \
	src/decode.c \
	src/ring.c \
	src/http.c \
	src/cli.c \
	src/main.c

LIB_SRC := $(filter-out src/main.c,$(SRC))

CFLAGS  := -Wall -Wextra -O2 -std=gnu11 -D_GNU_SOURCE -Iinclude
LDFLAGS := -lpcap -lsqlite3 -lpthread -lm

TARGET        := idsd
TARGET_STATIC := idsd.static
TEST_BIN      := test_ids

# Debian's static libpcap is built with dbus and systemd.
STATIC_LDFLAGS := -static -lpcap -ldbus-1 -lsystemd -lsqlite3 -lpthread -ldl -lm

.PHONY: all static native test clean scp help

all: $(TARGET)

static: $(TARGET_STATIC)

$(TARGET): $(SRC) include/ids.h
	$(CC) $(CFLAGS) -o $@ $(SRC) $(LDFLAGS)
	$(STRIP) $@
	@echo "Built dynamic armhf binary: $@"
	@file $@ || true

$(TARGET_STATIC): $(SRC) include/ids.h
	$(CC) $(CFLAGS) -o $@ $(SRC) $(STATIC_LDFLAGS)
	$(STRIP) $@
	@echo "Built static armhf binary: $@"
	@file $@ || true
	@ls -lh $@

native: $(SRC) include/ids.h
	$(HOST_CC) $(CFLAGS) -o $(TARGET) $(SRC) $(HOST_LDLIBS)
	@echo "Built host binary: $(TARGET)"

$(TEST_BIN): $(LIB_SRC) tests/test_ids.c include/ids.h
	$(HOST_CC) $(CFLAGS) -o $@ $(LIB_SRC) tests/test_ids.c $(HOST_LDLIBS)

test: $(TEST_BIN)
	./$(TEST_BIN)

# Usage: make scp HOST=user@chip-ip
scp: static
	@if [ -z "$(HOST)" ]; then \
		echo "Usage: make scp HOST=user@chip-ip"; \
		exit 1; \
	fi
	scp $(TARGET_STATIC) $(HOST):/tmp/idsd
	scp debian/ids.service $(HOST):/tmp/ids.service
	scp -r dashboard $(HOST):/tmp/ids-dashboard
	@echo "Copied binary, unit, and dashboard to $(HOST)"
	@echo "On the CHIP:"
	@echo "  sudo mv /tmp/idsd /usr/local/bin/idsd && sudo chmod 755 /usr/local/bin/idsd"
	@echo "  sudo mkdir -p /var/lib/ids/rings /usr/local/share/ids"
	@echo "  sudo rm -rf /usr/local/share/ids/dashboard && sudo mv /tmp/ids-dashboard /usr/local/share/ids/dashboard"
	@echo "  sudo mv /tmp/ids.service /etc/systemd/system/ids.service"
	@echo "  sudo systemctl daemon-reload && sudo systemctl enable --now ids.service"
	@echo "Re-copying the dashboard: remove /tmp/ids-dashboard on the CHIP first."

clean:
	rm -f $(TARGET) $(TARGET_STATIC) $(TEST_BIN)

help:
	@echo "Targets:"
	@echo "  make                  - dynamic armhf binary ($(TARGET))"
	@echo "  make static           - static armhf binary ($(TARGET_STATIC))"
	@echo "  make native           - host binary"
	@echo "  make test             - host unit tests"
	@echo "  make scp HOST=user@ip - static binary, systemd unit, and dashboard"
	@echo "  make clean"
	@echo ""
	@echo "Override the toolchain with: make CROSS_COMPILE=/path/to/arm-linux-gnueabihf-"
