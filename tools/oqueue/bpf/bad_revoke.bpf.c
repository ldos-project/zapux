// SPDX-License-Identifier: GPL-2.0
/*
 * Must fail to load: only the programs of a struct oqueue_bpf_guard map
 * may revoke a policy, not an observer's.
 */
#include "common.bpf.h"

extern int bpf_oqueue_revoke_policy(const char *reason__str,
				    struct bpf_prog_aux *aux) __ksym;

static const char reason[] = "not a guard";

SEC("struct_ops/bad")
void BPF_PROG(bad, const struct oqueue_fn_entry *e)
{
	bpf_oqueue_revoke_policy(reason, NULL);
}

SEC(".struct_ops.link")
struct oqueue_bpf_observer bad_obs = {
	.entry = (void *)bad,
	.path = "fn.oqueue_tp_sched_wakeup.entry",
};
