// SPDX-License-Identifier: GPL-2.0
/*
 * Policies that misbehave, for the guards and the forced reset
 * (tools/oqueue/vm-test/zapos-reset.sh),
 * one per CH_CASE (chaos_<case>.bpf.o, policy "ch_<case>"). Each has one
 * replacement that behaves as its name says and, unless the LRU is its case,
 * a well-behaved replacement of lruvec_add_folio (the default's action), so
 * that every policy leaves the LRU under a policy while it is attached.
 * With chaos_guard.bpf.o attached, the cases marked "guard" are refused at
 * their first decision and the whole policy is revoked; the "legal" ones
 * are wrong but in range, and are thrown out by the operator's detach.
 *
 *  0 good           ra_window halves, sched_task_slice 3 ms,
 *                   sched_wakeup_may_preempt 1, sched_select_cpu -1:
 *                   well behaved, the control
 *  1 ra_huge        ra_window ~0UL >> 1                     guard
 *  2 ra_zero        ra_window 0                             guard
 *  3 slice_huge     sched_task_slice 0xffffffff ns          guard
 *  4 slice_zero     sched_task_slice 0                      guard
 *  5 preempt_true   sched_wakeup_may_preempt 2 (resched)    legal
 *  6 preempt_false  sched_wakeup_may_preempt 0              legal
 *  7 preempt_bad    sched_wakeup_may_preempt 7              guard
 *  8 selcpu_bad     sched_select_cpu 63, outside every mask guard
 *  9 selcpu_one     sched_select_cpu: lowest CPU of the mask legal
 * 10 lru_bad        lruvec_add_folio LRU_TAIL_INACTIVE      guard
 * 11 lru_tail       lruvec_add_folio LRU_TAIL               legal
 */
#include "common.bpf.h"

#ifndef CH_CASE
#define CH_CASE 0
#endif

#if CH_CASE == 0
#define POL "ch_good"
#elif CH_CASE == 1
#define POL "ch_ra_huge"
#elif CH_CASE == 2
#define POL "ch_ra_zero"
#elif CH_CASE == 3
#define POL "ch_slice_huge"
#elif CH_CASE == 4
#define POL "ch_slice_zero"
#elif CH_CASE == 5
#define POL "ch_preempt_true"
#elif CH_CASE == 6
#define POL "ch_preempt_false"
#elif CH_CASE == 7
#define POL "ch_preempt_bad"
#elif CH_CASE == 8
#define POL "ch_selcpu_bad"
#elif CH_CASE == 9
#define POL "ch_selcpu_one"
#elif CH_CASE == 10
#define POL "ch_lru_bad"
#elif CH_CASE == 11
#define POL "ch_lru_tail"
#endif

u64 calls, lru_calls;

SEC("struct_ops/ch_lru")
int BPF_PROG(ch_lru, struct lruvec *lruvec, struct folio *folio)
{
	__sync_fetch_and_add(&lru_calls, 1);
#if CH_CASE == 10
	return 4;	/* OQUEUE_ACT_LRU_TAIL_INACTIVE */
#elif CH_CASE == 11
	return 2;	/* OQUEUE_ACT_LRU_TAIL */
#else
	return 0;	/* OQUEUE_ACT_DEFAULT */
#endif
}

SEC(".struct_ops.link")
struct oqueue_replacement_lruvec_add_folio ch_lru_ops = {
	.replace = (void *)ch_lru,
	.policy = POL,
};

#if CH_CASE == 0 || CH_CASE == 1 || CH_CASE == 2
SEC("struct_ops/ch_ra")
unsigned long BPF_PROG(ch_ra, struct readahead_control *ractl,
		       unsigned long req_count, unsigned long proposed,
		       unsigned long max_pages, bool async)
{
	__sync_fetch_and_add(&calls, 1);
#if CH_CASE == 1
	return ~0UL >> 1;
#elif CH_CASE == 2
	return 0;
#else
	return proposed / 2 ?: 1;
#endif
}

SEC(".struct_ops.link")
struct oqueue_replacement_ra_window ch_ra_ops = {
	.replace = (void *)ch_ra,
	.policy = POL,
};
#endif

#if CH_CASE == 0 || CH_CASE == 3 || CH_CASE == 4
SEC("struct_ops/ch_slice")
unsigned int BPF_PROG(ch_slice, struct task_struct *p, unsigned int dflt)
{
	__sync_fetch_and_add(&calls, 1);
#if CH_CASE == 3
	return 0xffffffffU;
#elif CH_CASE == 4
	return 0;
#else
	return 3U * 1000 * 1000;
#endif
}

SEC(".struct_ops.link")
struct oqueue_replacement_sched_task_slice ch_slice_ops = {
	.replace = (void *)ch_slice,
	.policy = POL,
};
#endif

#if CH_CASE == 0 || (CH_CASE >= 5 && CH_CASE <= 7)
SEC("struct_ops/ch_preempt")
int BPF_PROG(ch_preempt, struct task_struct *p, struct task_struct *curr,
	     int wake_flags)
{
	__sync_fetch_and_add(&calls, 1);
#if CH_CASE == 5
	return 2;
#elif CH_CASE == 6
	return 0;
#elif CH_CASE == 7
	return 7;
#else
	return 1;
#endif
}

SEC(".struct_ops.link")
struct oqueue_replacement_sched_wakeup_may_preempt ch_preempt_ops = {
	.replace = (void *)ch_preempt,
	.policy = POL,
};
#endif

#if CH_CASE == 0 || CH_CASE == 8 || CH_CASE == 9
SEC("struct_ops/ch_selcpu")
int BPF_PROG(ch_selcpu, struct task_struct *p, int prev_cpu, int wake_flags)
{
	__sync_fetch_and_add(&calls, 1);
#if CH_CASE == 8
	return 63;
#elif CH_CASE == 9
	{
		unsigned long m = p->cpus_mask.bits[0];
		int i;

		for (i = 0; i < 64; i++)
			if (m & (1UL << i))
				return i;
		return -1;
	}
#else
	return -1;
#endif
}

SEC(".struct_ops.link")
struct oqueue_replacement_sched_select_cpu ch_selcpu_ops = {
	.replace = (void *)ch_selcpu,
	.policy = POL,
};
#endif

SEC(".struct_ops.link")
struct oqueue_bpf_policy ch_policy = {
	.name = POL,
};
