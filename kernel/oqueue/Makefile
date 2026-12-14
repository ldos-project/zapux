# SPDX-License-Identifier: GPL-2.0

obj-y += core.o fs.o
obj-$(CONFIG_OQUEUE_FPROBE) += fn.o events.o replace.o epoch.o arg_rewrite.o \
			     guard.o fn_guards.o policy_observer.o thread.o
obj-$(CONFIG_OQUEUE_BPF) += bpf.o bpf_weak.o
obj-$(CONFIG_OQUEUE_FORCED_RESET) += reset.o

# Never trace the code that services function OQueues. events.o holds the
# trampolines of defined OQueues, which must be traceable.
CFLAGS_REMOVE_core.o = $(CC_FLAGS_FTRACE)
CFLAGS_REMOVE_fs.o = $(CC_FLAGS_FTRACE)
CFLAGS_REMOVE_fn.o = $(CC_FLAGS_FTRACE)
CFLAGS_REMOVE_replace.o = $(CC_FLAGS_FTRACE)
CFLAGS_REMOVE_arg_rewrite.o = $(CC_FLAGS_FTRACE)
CFLAGS_REMOVE_guard.o = $(CC_FLAGS_FTRACE)
CFLAGS_REMOVE_fn_guards.o = $(CC_FLAGS_FTRACE)
CFLAGS_REMOVE_policy_observer.o = $(CC_FLAGS_FTRACE)
CFLAGS_REMOVE_epoch.o = $(CC_FLAGS_FTRACE)
CFLAGS_REMOVE_bpf.o = $(CC_FLAGS_FTRACE)
CFLAGS_REMOVE_bpf_weak.o = $(CC_FLAGS_FTRACE)
CFLAGS_REMOVE_thread.o = $(CC_FLAGS_FTRACE)
CFLAGS_REMOVE_reset.o = $(CC_FLAGS_FTRACE)
