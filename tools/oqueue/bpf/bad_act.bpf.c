// SPDX-License-Identifier: GPL-2.0
/*
 * Must fail to load, each built with its own BAD_CASE (bad_act<N>.bpf.o):
 *  1. a replacement of lruvec_add_folio, a replaceable of actions, returns a
 *     value that is not one of its actions;
 *  2. it returns OQUEUE_ACT_DONE, which only module replacements may;
 *  3. it calls its default, which would make the change itself;
 *  4. it calls a side action that only folio_mark_accessed's replacements
 *     may call.
 * BAD_CASE=0 is the control, which loads: a replacement that returns an action.
 */
#include "common.bpf.h"

extern int oqueue_replaceable_lruvec_add_folio(struct lruvec *lruvec,
					      struct folio *folio) __ksym;
extern void bpf_oqueue_folio_set_referenced(struct folio *folio) __ksym;

u64 calls;

SEC("struct_ops/bad_add")
int BPF_PROG(bad_add, struct lruvec *lruvec, struct folio *folio)
{
	__sync_fetch_and_add(&calls, 1);
#if BAD_CASE == 1
	/* One past OQUEUE_ACT_LRU_TAIL_INACTIVE, the last action. */
	return 5;
#elif BAD_CASE == 2
	return 0x7fffffff;
#elif BAD_CASE == 3
	return oqueue_replaceable_lruvec_add_folio(lruvec, folio);
#elif BAD_CASE == 4
	bpf_oqueue_folio_set_referenced(folio);
	return 0;
#else
	return 1;	/* OQUEUE_ACT_LRU_HEAD */
#endif
}

SEC(".struct_ops.link")
struct oqueue_replacement_lruvec_add_folio bad_add_ops = {
	.replace = (void *)bad_add,
};
