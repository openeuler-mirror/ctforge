ARCH  = $(shell uname -m)
LIBBPF_TARGET := libbpf.a
PHONY := default

default: help

PHONY += help
help:
	@echo "all            build all target"
	@echo "install        install all target"
	@echo "uninstall      remove all target"
	@echo "clean          clean build output"

PHONY += all
all:
	make -C libbpf  $(LIBBPF_TARGET) V=1 -j$(shell nproc)
	make -C common
	make -C ctforged
	make -C ctforgectl
	make -C ctforge-signer
	make -C payload-ebpf
	make -C payload-elf
	make -C payload-kmod
	@echo "-> All ok! All success!"

PHONY += clean
clean:
	make -C libbpf clean
	@echo "-> clean libbpf success!"
	make -C common clean
	@echo "-> clean common success!"
	make -C ctforged clean
	@echo "-> clean ctforged success!"
	make -C ctforgectl clean
	@echo "-> clean ctforgectl success!"
	make -C ctforge-signer clean
	@echo "-> clean ctforge-signer success!"
	make -C payload-ebpf clean
	@echo "-> clean payload-ebpf success!"
	make -C payload-elf clean
	@echo "-> clean payload-elf success!"
	make -C payload-kmod clean
	@echo "-> clean payload-kmod success!"


	@echo "-> All ok! All success!"

# Product-level deployment of the userspace side lives here: the
# three binaries from their own directories, the daemon runtime
# assets (config + systemd unit) and the daemon key pair.
PHONY += install
install: all
	install -d $(DESTDIR)/etc/ctforge
	install -d $(DESTDIR)/usr/sbin
	install -d $(DESTDIR)/etc/systemd/system
	install -m 644 ctforged/ctforge.cfg $(DESTDIR)/etc/ctforge/ctforge.cfg
	install -m 755 ctforged/ctforged $(DESTDIR)/usr/sbin/ctforged
	install -m 755 ctforgectl/ctforgectl $(DESTDIR)/usr/sbin/ctforgectl
	# ctforge-signer embeds the private signing key: it stays a
	# build-host tool and is never installed to target hosts
	install -m 644 ctforged/ctforged.service $(DESTDIR)/etc/systemd/system/ctforged.service
	make -C payload-ebpf install DESTDIR=${DESTDIR}
	make -C payload-elf install DESTDIR=${DESTDIR}
	make -C payload-kmod install DESTDIR=${DESTDIR}
	@echo "-> Install CTForge success"

PHONY += uninstall
uninstall:
	make -C payload-ebpf uninstall DESTDIR=${DESTDIR}
	make -C payload-elf uninstall DESTDIR=${DESTDIR}
	make -C payload-kmod uninstall DESTDIR=${DESTDIR}
	[ -f $(DESTDIR)/etc/ctforge/ctforge.cfg ]             && rm -f $(DESTDIR)/etc/ctforge/ctforge.cfg             || :
	[ -f $(DESTDIR)/usr/sbin/ctforged ]                   && rm -f $(DESTDIR)/usr/sbin/ctforged                   || :
	[ -f $(DESTDIR)/usr/sbin/ctforgectl ]                 && rm -f $(DESTDIR)/usr/sbin/ctforgectl                 || :
	[ -f $(DESTDIR)/usr/sbin/ctforge-signer ]             && rm -f $(DESTDIR)/usr/sbin/ctforge-signer             || :
	[ -f $(DESTDIR)/etc/systemd/system/ctforged.service ] && rm -f $(DESTDIR)/etc/systemd/system/ctforged.service || :
	[ -f $(DESTDIR)/etc/ctforge/security.key ]            && rm -f $(DESTDIR)/etc/ctforge/security.key            || :
	[ -f $(DESTDIR)/etc/ctforge/private.pem ]             && rm -f $(DESTDIR)/etc/ctforge/private.pem             || :
	[ -f $(DESTDIR)/etc/ctforge/public.pem ]              && rm -f $(DESTDIR)/etc/ctforge/public.pem              || :
	systemctl disable --now ctforged.service  || :
	systemctl daemon-reload                   || :
	@echo "-> Uninstall CTForge success"

.PHONY: $(PHONY)
