# libctforge_common.a - objects shared by the userspace tools:
# config/log/tools are linked into every binary, signature is used by
# ctforged (verify) and ctforge-signer (sign).

BPF_SPIN_LOCK=$(shell grep '^struct bpf_spin_lock {' /usr/include/linux/bpf.h)
ifeq ($(BPF_SPIN_LOCK),)
EXTRA_FLAGS += -D__DEFINE_BPF_SPIN_LOCK__
endif

CC     := clang
AR     := ar
CFLAGS := -g -O2 -Wno-deprecated-declarations -I../include $(EXTRA_FLAGS) -MMD -MP
OBJS   := config.o log.o tools.o signature.o
PHONY  := default

default: libctforge_common.a


libctforge_common.a: $(OBJS)
	$(AR) rcs $@ $(^)
	@echo "-> $@ build success"


%.o: %.c
	$(CC) $(CFLAGS) -c $< -o $@


-include $(OBJS:.o=.d)

PHONY += clean
clean:
	rm -f $(OBJS) *.d libctforge_common.a


.PHONY: $(PHONY)
