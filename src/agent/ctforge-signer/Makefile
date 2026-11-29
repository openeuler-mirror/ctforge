# ctforge-signer - the CTForge signing tool: ELF tail signatures
# (-s/-v/-r), the "lskel" light-skeleton loader signature, the
# "hornet" PKCS#7 skeleton signature, the "keygen" SM2 pair generator
# and the compiled-in default key pair (default_key.c).

BPF_SPIN_LOCK=$(shell grep '^struct bpf_spin_lock {' /usr/include/linux/bpf.h)
ifeq ($(BPF_SPIN_LOCK),)
EXTRA_FLAGS += -D__DEFINE_BPF_SPIN_LOCK__
endif

COMMON  := ../common/libctforge_common.a
CC      := clang
CFLAGS  := -g -O2 -Wno-deprecated-declarations -I../include $(EXTRA_FLAGS) -MMD -MP
LDFLAGS := -lelf -lz -lpthread -ldl -lssl -lcrypto -llzma -luv -ljson-c
OBJS    := ctforge-signer.o lsiggen.o gen_sig.o keygen.o default_key.o
PHONY   := default

default: build


PHONY += build
build: ctforge-signer


$(COMMON):
	@make -C ../common
	@echo "-> libctforge_common build success"


ctforge-signer: $(OBJS) $(COMMON)
	$(CC) -o $@ $(OBJS) $(COMMON) $(LDFLAGS)
	@echo "-> $@ build success"


%.o: %.c
	$(CC) $(CFLAGS) -c $< -o $@


-include $(OBJS:.o=.d)

PHONY += clean
clean:
	rm -f $(OBJS) *.d ctforge-signer


.PHONY: $(PHONY)
