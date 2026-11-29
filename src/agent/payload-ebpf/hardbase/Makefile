MODULE_NAME := $(notdir $(CURDIR))
PROG        := ctforge_$(MODULE_NAME)

# hardbase is a pure userspace payload module: no BPF program, no
# vmlinux.h, no skeleton. Only the .so is built and signed (the
# daemon tail-verifies plain ELF payloads and dlopen()s them like
# any other module).

USR_SRC     := $(MODULE_NAME)_user.c

ARCH        := $(shell uname -m)
LIBBPFA     := ../../libbpf/libbpf.a
SIGNER      := ../../ctforge-signer/ctforge-signer
# Serializes concurrent libbpf/ctforged rebuilds when parallel module
# sub-makes find the tools out of date.
BUILD_LOCK := /tmp/ctforge-payload.lock

USR_CFLAGS  := -fPIC -g -I../../libbpf -I.

.PHONY: all clean install uninstall

all: $(PROG).so

$(LIBBPFA):
	@flock $(BUILD_LOCK) -- $(MAKE) -C ../../libbpf libbpf.a
	@echo "-> generated libbpf.a"

$(SIGNER): $(LIBBPFA)
	@flock $(BUILD_LOCK) -- sh -c 'cd ../../ctforge-signer && $(MAKE)'
	@echo "-> generated signer"

$(PROG).so: $(USR_SRC) $(SIGNER)
	@mkdir -p build
	clang -shared $(USR_CFLAGS) -MMD -MP -MF build/$(PROG).d -o $@ $<
	$(SIGNER) -s -i $@
	$(SIGNER) -v -i $@
	@echo "-> generated $(PROG).so"

-include build/$(PROG).d

clean:
	rm -rf build
	rm -f *.so *.d
	@echo "-> clean done"

install:
	install -d $(DESTDIR)/usr/share/ctforge/payload
	xz -c $(PROG).so > $(DESTDIR)/usr/share/ctforge/payload/$(PROG).so.xz
	chmod 0400 $(DESTDIR)/usr/share/ctforge/payload/$(PROG).so.xz
	ls -alh $(DESTDIR)/usr/share/ctforge/payload/$(PROG).so.xz
	@echo "-> install $(PROG).so.xz success"

uninstall:
	rm -f $(DESTDIR)/usr/share/ctforge/payload/$(PROG).so.xz
	@echo "-> uninstall $(PROG).so.xz success"
