// SPDX-License-Identifier: GPL-2.0
/*
 * An OOM-killer policy, "oom_protect": a task named "crit*" is never the victim, and
 * a task named "batch*" is preferred (its score doubles); the default score
 * (oom_badness(): rss, page tables and swap, adjusted by oom_score_adj) is the
 * base for the rest. Linux has no extension point for victim selection other than
 * oom_score_adj; this is the framework, one macro line on oom_badness().
 */
#include "common.bpf.h"

extern long oqueue_replaceable_oom_badness(struct task_struct *p,
					  unsigned long totalpages) __ksym;

u64 scored, protected_n, preferred_n;

SEC("struct_ops/badness")
long BPF_PROG(badness, struct task_struct *p, unsigned long totalpages)
{
	long points = oqueue_replaceable_oom_badness(p, totalpages);
	char c0 = p->comm[0], c1 = p->comm[1], c2 = p->comm[2], c3 = p->comm[3];

	__sync_fetch_and_add(&scored, 1);
	if (c0 == 'c' && c1 == 'r' && c2 == 'i' && c3 == 't') {
		__sync_fetch_and_add(&protected_n, 1);
		return -9223372036854775807LL - 1;	/* LONG_MIN: not a candidate */
	}
	if (c0 == 'b' && c1 == 'a' && c2 == 't' && c3 == 'c') {
		__sync_fetch_and_add(&preferred_n, 1);
		return points * 2;
	}
	return points;
}

SEC(".struct_ops.link")
struct oqueue_replacement_oom_badness oom_protect_ops = {
	.replace = (void *)badness,
	.policy = "oom_protect",
};

SEC(".struct_ops.link")
struct oqueue_bpf_policy oom_protect_policy = {
	.name = "oom_protect",
};
