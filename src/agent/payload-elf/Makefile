# gosample: 参考 elf payload（Go 静态可执行）
#
# 产物：ctforge_gosample.elf.xz（0400）
#   go build → 尾签名（-t elf，builtin 根锚，与 ebpf .so 同信任域）
#   → xz → install 收集
#
# 构建机需 go（openEuler 24.03: dnf install golang = go1.21.4；
# gosample go.mod 声明 go 1.21，构建容器亦满足）

MODULE_NAME := gosample
PROG        := ctforge_$(MODULE_NAME)

# minimal environments (docker build, CI) may not define HOME;
# go build requires a cache
export GOCACHE ?= /tmp/.gocache

SIGNER      := ../ctforge-signer/ctforge-signer
# elf 可执行 payload 与 ebpf 用户态 .so 同为「在 daemon 进程域内
# 执行任意代码」，复用同一 builtin 密钥对（0x00/EBPF 与 'E'/ELF
# 的区分在尾签名 type byte，密钥域不分家）
HORNET_PRIVATE_KEY := ../../certs/sign-ebpf-key/bpf-sm3.key
HORNET_PUBLIC_KEY  := ../../certs/sign-ebpf-key/bpf-sm3.crt

# 并行子 make 同时补构建工具时的串行锁（与 ebpf 模块同约定）
BUILD_LOCK := /tmp/ctforge-payload.lock

.PHONY: default all clean install uninstall insmod rmmod lsmod

default: all

all: $(PROG).elf.xz

$(SIGNER):
	@flock $(BUILD_LOCK) -- sh -c 'cd ../ctforge-signer && $(MAKE)'
	@echo "-> generated signer"

# Go 静态构建：CGO_ENABLED=0 摆脱对目标机 glibc 的依赖
# （跨架构分发的前提；elf payload 的意义就是「拷过去就能跑」）
build/gosample: $(wildcard gosample/*.go) gosample/go.mod
	@mkdir -p build
	CGO_ENABLED=0 go build -C gosample -trimpath -o ../build/gosample .
	@echo "-> built gosample (static)"

# 尾签名：type byte 'E'；-v 闭环自检（签名+类型+可执行镜像门）
$(PROG).elf: build/gosample $(SIGNER)
	$(SIGNER) -s -t elf -i build/gosample
	$(SIGNER) -v -i build/gosample
	@echo "-> generated $(PROG).elf (tail-signed)"
	mv build/gosample $@

$(PROG).elf.xz: $(PROG).elf
	xz -c $< > $@
	@echo "-> packed $(PROG).elf.xz"

clean:
	rm -rf build
	rm -f $(PROG).elf $(PROG).elf.xz
	@echo "-> clean done"

install: all
	install -d $(DESTDIR)/usr/share/ctforge/payload
	install -m 0400 $(PROG).elf.xz $(DESTDIR)/usr/share/ctforge/payload/
	ls -alh $(DESTDIR)/usr/share/ctforge/payload/$(PROG).elf.xz
	@echo "-> install $(PROG).elf.xz success"

uninstall:
	rm -f $(DESTDIR)/usr/share/ctforge/payload/$(PROG).elf.xz
	@echo "-> uninstall $(PROG).elf.xz success"

insmod:
	ctforgectl insmod $(MODULE_NAME)
	@echo "-> insmod done"

rmmod:
	ctforgectl rmmod $(MODULE_NAME)
	@echo "-> rmmod done"

lsmod:
	ctforgectl lsmod
