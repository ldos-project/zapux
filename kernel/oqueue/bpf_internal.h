/* SPDX-License-Identifier: GPL-2.0 */
/* Shared by bpf.c and bpf_weak.c. */
#ifndef _KERNEL_OQUEUE_BPF_INTERNAL_H
#define _KERNEL_OQUEUE_BPF_INTERNAL_H

#include <linux/bpf.h>
#include <linux/oqueue_policy_observer.h>

struct oqueue_kfuncs;

extern const struct bpf_verifier_ops oq_bpf_verifier_ops;
extern struct bpf_struct_ops oq_bpf_guard_ops;

int oq_bpf_init(struct btf *btf);
int oq_bpf_init_name(void *kdata, const void *udata, u32 off);
struct oqueue_kfuncs *oq_bpf_kfuncs(const void *kdata);
int oq_bpf_kfuncs_allowed(void *kdata);
void oq_bpf_reset_after(const void *kdata, const char *why, const char *name);

struct oqueue_policy_observer *
oq_bpf_member_add(const char *policy, const void *kdata,
		  const struct oqueue_policy_member_ops *ops, void *data);
void oq_bpf_member_remove(const char *policy, struct oqueue_policy_observer *m);

#endif /* _KERNEL_OQUEUE_BPF_INTERNAL_H */
