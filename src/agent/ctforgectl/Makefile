# ctforgectl - the CTForge command line client (JSON-RPC over the
# daemon listen socket; reads the same config to find the address).

BPF_SPIN_LOCK=$(shell grep '^struct bpf_spin_lock {' /usr/include/linux/bpf.h)
ifeq ($(BPF_SPIN_LOCK),)
EXTRA_FLAGS += -D__DEFINE_BPF_SPIN_LOCK__
endif

COMMON  := ../common/libctforge_common.a
CC      := clang
CFLAGS  := -g -O2 -Wno-deprecated-declarations -I../include $(EXTRA_FLAGS) -MMD -MP
LDFLAGS := -lelf -lz -lpthread -ldl -lssl -lcrypto -llzma -luv -ljson-c
# EXTRA_LIBS: 平台补充库/链接开关（默认空，追加在库清单末尾）。
# 例：alpine 静态构建传 EXTRA_LIBS="-static -lzstd"（glibc 宿主机无需）。
EXTRA_LIBS ?=
OBJS    := ctforgectl.o
PHONY   := default

default: build


PHONY += build
build: ctforgectl


$(COMMON):
	@make -C ../common
	@echo "-> libctforge_common build success"


ctforgectl: $(OBJS) $(COMMON)
	$(CC) -o $@ $(OBJS) $(COMMON) $(LDFLAGS) $(EXTRA_LIBS)
	@echo "-> $@ build success"


%.o: %.c
	$(CC) $(CFLAGS) -c $< -o $@


-include $(OBJS:.o=.d)

PHONY += clean
clean:
	rm -f $(OBJS) *.d ctforgectl


.PHONY: $(PHONY)
