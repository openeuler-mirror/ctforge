SUBDIRS_WITH_SLASH := $(sort $(dir $(wildcard */.)))
# basename 不剥目录分隔符，MODULES 曾带尾斜杠（make auditfile 无规则可用）；
# patsubst 剥掉尾斜杠后 `make <module>` 与 `make payload` 均可正常调用
MODULES := $(patsubst %/,%,$(SUBDIRS_WITH_SLASH))

LIBBPF := ../libbpf/libbpf.a

# Shared vmlinux.h generated once for all modules: prefer the
# kernel-tree vmlinux BTF (target kernel), fall back to the running
# kernel BTF (CO-RE adapts at runtime).
ifneq ($(wildcard ../../../vmlinux),)
VMLINUX_SOURCE := ../../../vmlinux
else ifneq ($(wildcard /sys/kernel/btf/vmlinux),)
VMLINUX_SOURCE := /sys/kernel/btf/vmlinux
else
$(error Neither ../../../vmlinux nor /sys/kernel/btf/vmlinux found. Cannot generate vmlinux.h)
endif

.PHONY: default payload install uninstall clean $(MODULES)

default: payload

$(LIBBPF):
	@cd ../libbpf && $(MAKE)

vmlinux.h: $(VMLINUX_SOURCE)
	bpftool btf dump file $< format c > $@.tmp && mv $@.tmp $@
	@echo "-> generated shared vmlinux.h from $<"

payload: $(LIBBPF) vmlinux.h
	+@$(MAKE) -j$(shell nproc) -Oline --no-print-directory $(MODULES)
	@echo "-> All done! All ok!"

$(MODULES):
	+@$(MAKE) -C $@

clean:
	@for mod in $(MODULES); do \
		$(MAKE) -C $$mod clean; \
	done
	@rm -rf */build
	@rm -f vmlinux.h
	@echo "-> All clean done!"

install:
	@for mod in $(MODULES); do \
		$(MAKE) -C $$mod install || exit $$?; \
	done
	@echo "-> All install done!"

uninstall:
	@for mod in $(MODULES); do \
		$(MAKE) -C $$mod uninstall || exit $$?; \
	done
	@echo "-> All uninstall done!"
