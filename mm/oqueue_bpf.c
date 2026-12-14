// SPDX-License-Identifier: GPL-2.0
/*
 * Side actions on folios, for the BPF replacements of reclaim's replaceables.
 *
 * A BPF replacement only reads kernel objects. A replaceable of actions (see
 * <linux/oqueue_replace.h>) lets it choose how the kernel changes the LRU;
 * side actions are the other half: kfuncs that make one small change to a
 * folio the replacement was passed, and that only the replacements of the
 * replaceables listed below may call, which the verifier checks when it
 * loads them. Each is a single flag operation whose order with the
 * caller's own work does not matter, since a guard cannot undo it.
 *
 * The accessors, bpf_oqueue_folio_pfn(), bpf_oqueue_folio_nr_pages() and
 * bpf_oqueue_lruvec_size(), only read, so any struct_ops program may call
 * them: to index per-pfn state in a map, and to size the LRU's lists.
 *
 * bpf_oqueue_lru_isolate() is the candidate replaceable's: a policy that
 * orders the LRU's folios in its own maps proposes them by pfn, and the
 * kernel checks each before isolating it (see lru_candidate_isolate()).
 *
 * This is the interim, enumerated form of "kernel changes on BPF's
 * behalf"; each new policy that needs another change adds one here.
 *
 * ZAPOS: each side action writes what is tagged after
 * it, the reset after its caller is thrown out recovers that
 * (kernel/oqueue/bpf.c records the kfuncs a program calls). The folio
 * flag operations write mm_folio_flags, which is protected: nothing to
 * recover, and the side actions are KF_ZAPOS_TRUSTED, without which
 * kernel/oqueue/bpf.c would refuse their callers (a policy may not write
 * protected state through a kfunc); bpf_oqueue_lru_isolate() writes the LRU
 * (mm_lru) through lru_candidate_isolate(), which is tagged, and the reset
 * rebuilds it. The accessors only read.
 */

#include <linux/bpf.h>
#include <linux/btf.h>
#include <linux/btf_ids.h>
#include <linux/init.h>
#include <linux/mm.h>
#include <linux/mm_inline.h>
#include <linux/oqueue_replace.h>
#include <linux/page_idle.h>
#include <linux/zapos.h>

#include "internal.h"

extern struct oqueue_replaceable oqueue_replaceable_desc_folio_mark_accessed;
extern struct oqueue_replaceable oqueue_replaceable_desc_lru_add;
extern struct oqueue_replaceable oqueue_replaceable_desc_lru_candidates;

__bpf_kfunc_start_defs();

/**
 * bpf_oqueue_folio_pfn() - The pfn of a folio's first page
 * @folio: a folio the program was passed
 */
__bpf_kfunc u64 bpf_oqueue_folio_pfn(struct folio *folio)
{
	return folio_pfn(folio);
}

/**
 * bpf_oqueue_folio_nr_pages() - The number of pages in a folio
 * @folio: a folio the program was passed
 */
__bpf_kfunc u64 bpf_oqueue_folio_nr_pages(struct folio *folio)
{
	return folio_nr_pages(folio);
}

/**
 * bpf_oqueue_lruvec_size() - Pages on one of a node's LRU lists
 * @lruvec: a lruvec the program was passed
 * @lru: the list, an enum lru_list
 *
 * The node's counter, without the per-CPU deltas not yet folded into it,
 * as inactive_is_low() reads it.
 *
 * Return: the pages, or 0 if @lru is not a list.
 */
__bpf_kfunc u64 bpf_oqueue_lruvec_size(struct lruvec *lruvec, u32 lru)
{
	struct pglist_data *pgdat = lruvec_pgdat(lruvec);
	long n;

	if (lru >= NR_LRU_LISTS)
		return 0;
	n = atomic_long_read(&pgdat->vm_stat[NR_LRU_BASE + lru]);
	return n > 0 ? n : 0;
}

/**
 * bpf_oqueue_folio_set_referenced() - Set a folio's PG_referenced
 * @folio: the folio folio_mark_accessed() was called on
 */
__bpf_kfunc void bpf_oqueue_folio_set_referenced(struct folio *folio)
{
	if (!folio_test_referenced(folio))
		folio_set_referenced(folio);
}
ZAPOS_WRITES(mm_folio_flags, bpf_oqueue_folio_set_referenced);

/**
 * bpf_oqueue_folio_clear_idle() - Clear a folio's idle flag
 * @folio: the folio folio_mark_accessed() was called on
 */
__bpf_kfunc void bpf_oqueue_folio_clear_idle(struct folio *folio)
{
	if (folio_test_idle(folio))
		folio_clear_idle(folio);
}
ZAPOS_WRITES(mm_folio_flags, bpf_oqueue_folio_clear_idle);

/**
 * bpf_oqueue_folio_test_clear_referenced() - Test and clear PG_referenced
 * @folio: the folio lru_add() is adding
 *
 * Return: whether it was set.
 */
__bpf_kfunc bool bpf_oqueue_folio_test_clear_referenced(struct folio *folio)
{
	return folio_test_clear_referenced(folio);
}
ZAPOS_WRITES(mm_folio_flags, bpf_oqueue_folio_test_clear_referenced);

/**
 * bpf_oqueue_lru_isolate() - Propose a folio for reclaim to isolate
 * @c: the request the lru_candidates replacement was passed
 * @pfn: the pfn of the folio's first page, from the policy's own index
 *
 * Return: the pages isolated, or a negative error saying why not; see
 * lru_candidate_isolate(). -ENOENT and -ESRCH mean the policy's entry is
 * stale, -ENOSPC that the request's budget is spent.
 */
__bpf_kfunc s64 bpf_oqueue_lru_isolate(struct lru_candidates *c, u64 pfn)
{
	return lru_candidate_isolate(c, pfn);
}

__bpf_kfunc_end_defs();

BTF_KFUNCS_START(oq_mm_read_ids)
BTF_ID_FLAGS(func, bpf_oqueue_folio_pfn)
BTF_ID_FLAGS(func, bpf_oqueue_folio_nr_pages)
BTF_ID_FLAGS(func, bpf_oqueue_lruvec_size)
BTF_KFUNCS_END(oq_mm_read_ids)

BTF_KFUNCS_START(oq_mm_side_ids)
BTF_ID_FLAGS(func, bpf_oqueue_folio_set_referenced, KF_ZAPOS_TRUSTED)
BTF_ID_FLAGS(func, bpf_oqueue_folio_clear_idle, KF_ZAPOS_TRUSTED)
BTF_ID_FLAGS(func, bpf_oqueue_folio_test_clear_referenced, KF_ZAPOS_TRUSTED)
BTF_ID_FLAGS(func, bpf_oqueue_lru_isolate, KF_ZAPOS_TRUSTED)
BTF_KFUNCS_END(oq_mm_side_ids)

/* The side actions, in the order of oq_mm_side_ids. */
enum {
	OQ_SIDE_SET_REFERENCED,
	OQ_SIDE_CLEAR_IDLE,
	OQ_SIDE_TEST_CLEAR_REFERENCED,
	OQ_SIDE_LRU_ISOLATE,
	OQ_NR_SIDE,
};

BTF_ID_LIST(oq_mm_side_list)
BTF_ID(func, bpf_oqueue_folio_set_referenced)
BTF_ID(func, bpf_oqueue_folio_clear_idle)
BTF_ID(func, bpf_oqueue_folio_test_clear_referenced)
BTF_ID(func, bpf_oqueue_lru_isolate)

/* Which replaceables' replace() programs may call which side actions. */
static const struct {
	struct oqueue_replaceable	*c;
	unsigned long			acts;
} oq_mm_side_allowed[] = {
	{ &oqueue_replaceable_desc_folio_mark_accessed,
	  BIT(OQ_SIDE_SET_REFERENCED) | BIT(OQ_SIDE_CLEAR_IDLE) },
	{ &oqueue_replaceable_desc_lru_add,
	  BIT(OQ_SIDE_TEST_CLEAR_REFERENCED) },
	{ &oqueue_replaceable_desc_lru_candidates,
	  BIT(OQ_SIDE_LRU_ISOLATE) },
};

static int oq_mm_side_filter(const struct bpf_prog *prog, u32 kfunc_id)
{
	struct oqueue_replaceable *c;
	int i, act = -1;

	if (!btf_id_set8_contains(&oq_mm_side_ids, kfunc_id))
		return 0;
	for (i = 0; i < OQ_NR_SIDE; i++)
		if (oq_mm_side_list[i] == kfunc_id)
			act = i;
	c = oqueue_bpf_prog_replaceable(prog);
	if (!c || act < 0)
		return -EACCES;
	for (i = 0; i < ARRAY_SIZE(oq_mm_side_allowed); i++)
		if (oq_mm_side_allowed[i].c == c)
			return oq_mm_side_allowed[i].acts & BIT(act) ?
			       0 : -EACCES;
	return -EACCES;
}

static const struct btf_kfunc_id_set oq_mm_read_set = {
	.owner	= THIS_MODULE,
	.set	= &oq_mm_read_ids,
};

static const struct btf_kfunc_id_set oq_mm_side_set = {
	.owner	= THIS_MODULE,
	.set	= &oq_mm_side_ids,
	.filter	= oq_mm_side_filter,
};

static int __init oq_mm_bpf_init(void)
{
	int err;

	err = register_btf_kfunc_id_set(BPF_PROG_TYPE_STRUCT_OPS,
					&oq_mm_read_set);
	if (!err)
		err = register_btf_kfunc_id_set(BPF_PROG_TYPE_STRUCT_OPS,
						&oq_mm_side_set);
	if (err)
		pr_warn("oqueue: cannot register reclaim's kfuncs: %d\n", err);
	return 0;
}
late_initcall(oq_mm_bpf_init);
