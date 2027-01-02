-include ../version.mk

export BUILD_DIR := $(CURDIR)/build

CC ?= gcc
BUILD_TYPE ?= debug
PROGRAM = ac
LIBCAPWAP = $(BUILD_DIR)/libcapwap.a
LIBCOMMON = $(BUILD_DIR)/libcommon.a

DEPS = $(wildcard src/*.h)
SRCS = $(wildcard src/*.c)
OBJS = $(SRCS:.c=.o)

#LDLIBS = -lconfig
CFLAGS = -I../libcapwap/src -I../libcapwap/include/capwap -Wall -fbounds-check -Wpedantic -Wextra

.PHONY: all clean libcapwap common re

all: $(BUILD_DIR)/$(PROGRAM)

$(BUILD_DIR):
	mkdir -p $(BUILD_DIR)

# Re-run the child make whenever any source in the submodule changes. Without
# file prerequisites on these archive targets, make stops re-invoking the
# sub-make once the .a exists, so edits to e.g. common/pcap.c would never be
# recompiled into libcommon.a.
COMMON_SRCS = $(wildcard common/*.c) $(wildcard common/*.h)
LIBCAPWAP_SRCS = $(wildcard capwap-lib/src/*.c) $(wildcard capwap-lib/include/capwap/*.h)

$(LIBCAPWAP): $(LIBCAPWAP_SRCS) | $(BUILD_DIR)
	$(MAKE) -C capwap-lib

$(LIBCOMMON): $(COMMON_SRCS) | $(BUILD_DIR)
	$(MAKE) -C common

%.o: %.c $(DEPS)
	$(CC) $(CFLAGS) -DVERSION=\"$(VERSION)\" -DPWDFILE=\"$(PWDFILE)\" -c -o $@ $<

$(BUILD_DIR)/$(PROGRAM): $(OBJS) $(LIBCAPWAP) $(LIBCOMMON) | $(BUILD_DIR)
	$(CC) $(LDFLAGS) -o $@ $(OBJS) $(LIBCAPWAP) $(LIBCOMMON) $(LDLIBS) -lpcap

clean:
	rm -rf $(OBJS) $(BUILD_DIR)
	$(MAKE) -C libcapwap clean
	$(MAKE) -C common clean

re: clean $(BUILD_DIR)/$(PROGRAM)
