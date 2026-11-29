# SPDX-License-Identifier: GPL-2.0-or-later
#
# ctforge_nlreg - CTFORGE netlink registrar pilot (kmod payload).
#
# Built against the kernel tree this repo lives in. The module
# vermagic must equal the target kernel's release string
# (uname -r on the payload host). The tree's own generated
# utsrelease.h still carries the hornet pilot's release, and an
# M= module build of a prepared tree never re-runs the version
# rules (LOCALVERSION on the sub-make command line is a no-op
# there), so the build rewrites the two GENERATED files for the
# module build and restores them right after: tracked sources are
# never touched and a later hornet build finds the tree unchanged.

MODULE_NAME := nlreg
KMOD := ctforge_nlreg
# Default assumes this repo is checked out INSIDE a kernel tree (pilot
# layout: ../../../.. from here reaches the tree root). In a standalone
# checkout that path is this repo's root — NOT a kernel tree.
KDIR ?= ../../../../
# Every kernel tree ships scripts/Makefile.build. It is the guard that
# KDIR really points at a kernel tree: without it, `make clean` here
# would run `make -C <repo root> clean` and recurse into this repo's
# own top Makefile forever (clean → payload-kmod → here → clean …).
KMK := $(KDIR)/scripts/Makefile.build
# release string the payload host's kernel reports (uname -r)
KREL ?= 6.6.0-0010.ctl4.x86_64
UTSREL_H := $(KDIR)/include/generated/utsrelease.h
KREL_F := $(KDIR)/include/config/kernel.release
SIGNER ?= ../../ctforge-signer/ctforge-signer

.PHONY: default all install uninstall clean insmod rmmod lsmod

default: all

all: $(KMOD).ko.xz

$(KMOD).ko: ctforge_nlreg.c Kbuild
	@if [ ! -f $(KMK) ]; then \
		echo "error: KDIR=$(KDIR) is not a kernel tree (no scripts/Makefile.build); set KDIR=<kernel tree> KREL=<target uname -r>" >&2; \
		exit 1; \
	fi
	@cp -p $(UTSREL_H) $(UTSREL_H).ctforge-bak
	@cp -p $(KREL_F) $(KREL_F).ctforge-bak
	@printf '#define UTS_RELEASE "%s"\n' '$(KREL)' > $(UTSREL_H)
	@printf '%s\n' '$(KREL)' > $(KREL_F)
	-$(MAKE) -C $(KDIR) M=$(CURDIR) modules
	@mv $(UTSREL_H).ctforge-bak $(UTSREL_H)
	@mv $(KREL_F).ctforge-bak $(KREL_F)
	@test -f $@

# sign first, then compress: the tail signature must sit inside
# the file the daemon verifies after decompressing the .xz. The
# kernel ignores bytes appended after the module image (its own
# module signatures use the same appended layout).
$(KMOD).ko.xz: $(KMOD).ko
	$(SIGNER) -s -t kmod -i $(KMOD).ko
	xz -f -c $(KMOD).ko > $(KMOD).ko.xz
	@echo "-> packed $(KMOD).ko.xz"

install: $(KMOD).ko.xz
	install -d $(DESTDIR)/usr/share/ctforge/payload
	install -m 0400 $(KMOD).ko.xz $(DESTDIR)/usr/share/ctforge/payload/$(KMOD).ko.xz
	@echo "-> install $(KMOD).ko.xz success"

uninstall:
	rm -f $(DESTDIR)/usr/share/ctforge/payload/$(KMOD).ko.xz
	@echo "-> uninstall $(KMOD).ko.xz success"

insmod:
	ctforgectl insmod $(MODULE_NAME)
	@echo "-> insmod done"

rmmod:
	ctforgectl rmmod $(MODULE_NAME)
	@echo "-> rmmod done"

lsmod:
	ctforgectl lsmod
	@echo "-> lsmod done"

clean:
	-@if [ -f $(UTSREL_H).ctforge-bak ]; then mv $(UTSREL_H).ctforge-bak $(UTSREL_H); fi
	-@if [ -f $(KREL_F).ctforge-bak ]; then mv $(KREL_F).ctforge-bak $(KREL_F); fi
	@if [ -f $(KMK) ]; then \
		{ $(MAKE) -C $(KDIR) M=$(CURDIR) clean || true; }; \
	else \
		echo "-> KDIR=$(KDIR) is not a kernel tree; skip kbuild clean"; \
	fi
	rm -f *.ko.xz
	@echo "-> clean done"
