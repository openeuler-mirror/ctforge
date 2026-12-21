# SPDX-License-Identifier: GPL-2.0-or-later
# kmod payloads: each subdirectory builds one ctforge_<name>.ko
# payload against the kernel tree and packs it as .ko.xz.

SUBDIRS_WITH_SLASH := $(sort $(dir $(wildcard */.)))
# basename 不剥目录分隔符，MODULES 曾带尾斜杠（make <module> 无规则可用）；
# patsubst 剥掉尾斜杠后 `make <module>` 与 `make all` 均可正常调用
MODULES := $(patsubst %/,%,$(SUBDIRS_WITH_SLASH))

.PHONY: default all install uninstall clean $(MODULES)

default: all

all: $(MODULES)

# 顶层 make payload-kmod 会带 KDIR=<内核树> 下传到各模块；KREL（目标机
# uname -r）同理。直接在本目录调用时两者为空，nlreg 沿用其自身默认
# （嵌入式内核树布局）。
KDIR_FWD := $(if $(KDIR),KDIR=$(KDIR),)
KREL_FWD := $(if $(KREL),KREL=$(KREL),)

$(MODULES):
	+@$(MAKE) -C $@ $(KDIR_FWD) $(KREL_FWD)

install:
	@for mod in $(MODULES); do \
		$(MAKE) -C $$mod install DESTDIR=$(DESTDIR) || exit $$?; \
	done
	@echo "-> All kmod payloads installed"

uninstall:
	@for mod in $(MODULES); do \
		$(MAKE) -C $$mod uninstall DESTDIR=$(DESTDIR) || exit $$?; \
	done
	@echo "-> All kmod payloads uninstalled"

clean:
	@for mod in $(MODULES); do \
		$(MAKE) -C $$mod clean $(KDIR_FWD); \
	done
	@echo "-> All kmod payloads clean"
