/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * The common head of every BPF struct_ops map value, apart from the rest of
 * <linux/bpf.h>, for code that defines struct_ops value types from headers
 * that cannot include <linux/bpf.h> (see <linux/oqueue_replace.h>).
 */
#ifndef _LINUX_BPF_STRUCT_OPS_VALUE_H
#define _LINUX_BPF_STRUCT_OPS_VALUE_H

#include <linux/refcount_types.h>

enum bpf_struct_ops_state {
	BPF_STRUCT_OPS_STATE_INIT,
	BPF_STRUCT_OPS_STATE_INUSE,
	BPF_STRUCT_OPS_STATE_TOBEFREE,
	BPF_STRUCT_OPS_STATE_READY,
};

struct bpf_struct_ops_common_value {
	refcount_t refcnt;
	enum bpf_struct_ops_state state;
};

#endif /* _LINUX_BPF_STRUCT_OPS_VALUE_H */
