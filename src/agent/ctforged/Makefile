# ctforged - the CTForge daemon (event loop + JSON-RPC server +
# payload module manager + netlink channel).

BPF_SPIN_LOCK=$(shell grep '^struct bpf_spin_lock {' /usr/include/linux/bpf.h)
ifeq ($(BPF_SPIN_LOCK),)
EXTRA_FLAGS += -D__DEFINE_BPF_SPIN_LOCK__
endif

LIBBPFA := ../libbpf/libbpf.a
COMMON  := ../common/libctforge_common.a
CC      := clang
CFLAGS  := -g -O2 -Wno-deprecated-declarations -I../include $(EXTRA_FLAGS) -MMD -MP
LDFLAGS := -lelf -lz -lpthread -ldl -lssl -lcrypto -llzma -luv -ljson-c -lutil
OBJS    := ctforged.o server.o payload.o payload_ebpf.o payload_kmod.o \
	payload_elf.o netlink.o collector.o ttl.o pool.o
# 内嵌 agent 线程（合体形态）：agent/ 下客户端模块随 daemon 一起链接；
# 其 #include "ctforge.h" 为 quote 形式，命中同目录 agent/ctforge.h
AGENT_OBJS := agent/agent.o agent/net.o agent/util.o agent/metrics.o \
	agent/config.o agent/terminal.o agent/files.o agent/sysadmin.o \
	agent/libvirt.o \
	agent/sysops.o agent/binding.o agent/anomaly.o agent/hardware.o \
	agent/disksmart.o \
	agent/loginlog.o \
	agent/crash.o \
	agent/portforward.o agent/tls.o agent/discover.o agent/uninstall.o \
	agent/ctforge.o agent/ctfd.o
PHONY   := default

default: build


PHONY += build
build: ctforged


$(LIBBPFA):
	@make -C ../libbpf libbpf.a
	@echo "-> libbpf build success"


$(COMMON):
	@make -C ../common
	@echo "-> libctforge_common build success"


# libbpf.a is whole-archived: the daemon must carry the patched
# per-program signature verification even for symbols only reached
# through dlopen'ed module code. libctforge_common.a is linked by
# path and pulled per-symbol as usual.
# EXTRA_LIBS: 平台补充库（默认空）。例：alpine 的静态 libelf.a 带 zstd
# 压缩支持，容器构建传 EXTRA_LIBS="-lzstd"；glibc 宿主机无需。
EXTRA_LIBS ?=
ctforged: $(OBJS) $(AGENT_OBJS) $(COMMON) $(LIBBPFA)
	$(CC) -o $@ $(OBJS) $(AGENT_OBJS) $(COMMON) $(LDFLAGS) \
		-Wl,--whole-archive $(LIBBPFA) -Wl,--no-whole-archive \
		-lelf -lz -lpthread -ldl -lssl -lcrypto -llzma -luv -ljson-c \
		$(EXTRA_LIBS) \
		-Wl,--export-dynamic
	@echo "-> $@ build success"


%.o: %.c
	$(CC) $(CFLAGS) -c $< -o $@


-include $(OBJS:.o=.d)

PHONY += clean
clean:
	rm -f $(OBJS) $(AGENT_OBJS) *.d agent/*.d ctforged


.PHONY: $(PHONY)
