MODULE_NAME := $(notdir $(CURDIR))
PROG        := ctforge_$(MODULE_NAME)

KERN_SRC    := $(MODULE_NAME)_kern.c
USR_SRC     := $(MODULE_NAME)_user.c

ARCH        := $(shell uname -m)
LIBBPFA     := ../../libbpf/libbpf.a
SIGNER      := ../../ctforge-signer/ctforge-signer
# Hornet signing uses a separate SM2 key pair (not the CTFORGED
# daemon pair): the kernel-side hornet verification is keyring-based
# and only needs this certificate. SM2+CMS signing must run in the
# ctl:6.6 container or the VM, because the host OpenSSL 3.0.13
# silently writes empty CMS output for SM2 keys.
HORNET_PRIVATE_KEY := ../../../../certs/sign-ebpf-key/bpf-sm3.key
HORNET_PUBLIC_KEY  := ../../../../certs/sign-ebpf-key/bpf-sm3.crt
# Serializes concurrent libbpf/ctforged rebuilds when parallel module
# sub-makes find the tools out of date.
BUILD_LOCK := /tmp/ctforge-payload.lock

COMMON_CFLAGS := -O2 -Wall \
	-DPROV_FILTER_FILE_PERMISSION_OFF \
	-DPROV_FILTER_SOCKET_SENDMSG_OFF \
	-D__KERNEL__ \
	-D__ASM_SYSREG_H \
	-D__$(ARCH)__ \
	-Wno-unused-value \
	-Wno-pointer-sign \
	-Wno-compare-distinct-pointer-types \
	-Wno-gnu-variable-sized-type-not-at-end \
	-Wno-address-of-packed-member \
	-Wno-tautological-compare \
	-Wno-unknown-warning-option

BPF_CFLAGS    := $(COMMON_CFLAGS) -I../../libbpf/ -I.. -I. -target bpf -g
USR_CFLAGS    := -fPIC -g -I../../libbpf -I../../libbpf/include/uapi -I. -Ibuild -ljson-c -lpthread
LOADER_CFLAGS := $(COMMON_CFLAGS) -g

.PHONY: all clean install insmod rmmod lsmod test

all: $(PROG).so

$(LIBBPFA):
	@flock $(BUILD_LOCK) -- $(MAKE) -C ../../libbpf libbpf.a
	@echo "-> generated libbpf.a"

$(SIGNER): $(LIBBPFA)
	@flock $(BUILD_LOCK) -- sh -c 'cd ../../ctforge-signer && $(MAKE)'
	@echo "-> generated signer"


# Kernel BPF object
build/$(MODULE_NAME)_kern.o: $(KERN_SRC) ../vmlinux.h
	@mkdir -p $(@D)
	clang $(BPF_CFLAGS) -MMD -MP -c $< -o $@
	@echo "-> compiled kern object"

# Skeleton header (critical dependency!)
build/$(MODULE_NAME)_skel.h: build/$(MODULE_NAME)_kern.o
	@mkdir -p $(@D)
	bpftool -L gen skeleton $< > $@

build/$(MODULE_NAME)_lskel_sig.c: build/$(MODULE_NAME)_skel.h $(SIGNER)
	@mkdir -p $(@D)
	$(SIGNER) lskel -i $< -o $@
	@echo "-> generated $(MODULE_NAME)_lskel_sig.c"

# Hornet PKCS#7 signature: gen_sig -i skel (matches kernel selftest)
build/$(MODULE_NAME)_hornet_sig.c: build/$(MODULE_NAME)_skel.h $(SIGNER)
	@mkdir -p build
	$(SIGNER) hornet -hash_algo sm3 -i $< \
		-cert $(HORNET_PUBLIC_KEY) -key $(HORNET_PRIVATE_KEY) \
		-emit-c -out $@
	@test -s $@ || { \
		echo "empty hornet sig for $(MODULE_NAME)"; exit 1; }
	@echo "-> generated $(MODULE_NAME)_hornet_sig.c (gen_sig)"

# User-space shared object
$(PROG).so: $(USR_SRC) build/$(MODULE_NAME)_skel.h build/$(MODULE_NAME)_lskel_sig.c build/$(MODULE_NAME)_hornet_sig.c $(SIGNER)
	@mkdir -p build
	clang -shared $(USR_CFLAGS) -MMD -MP -MF build/$(PROG).d -o $@ $< \
		build/$(MODULE_NAME)_lskel_sig.c build/$(MODULE_NAME)_hornet_sig.c \
		$(LIBBPFA) -lelf -lz
	$(SIGNER) -s -i $@
	$(SIGNER) -v -i $@
	@echo "-> generated $(PROG).so"

-include build/$(MODULE_NAME)_kern.d build/$(PROG).d

clean:
	rm -rf build
	rm -f *.o *.so *_skel.h *.d vmlinux.h $(MODULE_NAME)_lskel_sig.c $(MODULE_NAME)_hornet_sig.c *.swp .*.c.swp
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

insmod:
	ctforgectl insmod $(MODULE_NAME)
	@echo "-> insmod done"

rmmod:
	ctforgectl rmmod $(MODULE_NAME)
	@echo "-> rmmod done"

lsmod:
	ctforgectl lsmod
	@echo "-> lsmod done"

