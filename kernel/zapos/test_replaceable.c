// SPDX-License-Identifier: GPL-2.0
/*
 * Test-only (CONFIG_ZAPOS_TEST): replaceables for
 * tools/oqueue/vm-test/zapos-reach.sh, which attaches eBPF replacements to
 * them, and arg-rewriters; the reachability check (kernel/zapos/reach.c)
 * must refuse what is marked so below, and let the others attach.
 *
 *   zapos_test_direct	writes the protected set zapos_test_prot itself
 *   zapos_test_indirect	calls zapos_test_middle(), which calls its writer
 *			zapos_test_store() (test_tag.c)
 *   zapos_test_free	writes no set
 *   zapos_test_act	a replaceable of actions whose default writes the set,
 *			but whose action the kernel applies: an eBPF
 *			replacement only chooses it
 *   zapos_test_unresolved	calls through a function pointer, a site
 *			scripts/zapos/indirect.txt does not review: fails closed
 *   zapos_test_reviewed	the same, through a site indirect.txt reviews ("-")
 *   zapos_test_fifo_add	writes zapos_test_fifo, a SEMANTICORDER cache: a
 *			replacement and an arg-rewriter are refused
 *   zapos_test_act_fifo	a replaceable of actions whose applier writes
 *			zapos_test_fifo: a replacement is refused, as its
 *			action would choose where the element goes
 *   zapos_test_sort	writes zapos_test_sorted, a DERIVED set: an
 *			arg-rewriter attaches, and the reset after it rebuilds
 *			and re-sorts the set
 *
 * and two kfuncs that write the set through zapos_test_store(), for its
 * programs that call a kfunc: kernel/oqueue/bpf.c must refuse those that
 * call bpf_zapos_test_store() and let those that call
 * bpf_zapos_test_store_trusted(), a trusted side action (KF_ZAPOS_TRUSTED),
 * attach. An arg-rewriter of zapos_test_direct, whose set is protected but
 * FREE, attaches; one of zapos_test_unresolved is refused: it fails closed.
 */
#include <linux/bpf.h>
#include <linux/btf.h>
#include <linux/btf_ids.h>
#include <linux/compiler.h>
#include <linux/init.h>
#include <linux/oqueue_replace.h>
#include <linux/zapos.h>

extern int zapos_test_elems[16];
void zapos_test_store(int x);
void zapos_test_middle(int x);
void zapos_test_push(int x);
void zapos_test_insert(int x);

int zapos_test_direct(int x);
int zapos_test_indirect(int x);
int zapos_test_free(int x);
void zapos_test_act(int x);
int zapos_test_unresolved(int x);
int zapos_test_reviewed(int x);
int zapos_test_fifo_add(int x);
void zapos_test_act_fifo(int x);
int zapos_test_sort(int x);

/* The hooks are not static: the compiler cannot see what they point to. */
static void zapos_test_nop(int x)
{
}
void (*zapos_test_hook)(int) = zapos_test_nop;
void (*zapos_test_reviewed_hook)(int) = zapos_test_nop;

ZAPOS_REPLACEABLE_FN(, zapos_test_direct, int, int, x)
{
	WRITE_ONCE(zapos_test_elems[x & 15], x);
	return x;
}
ZAPOS_WRITES(zapos_test_prot, zapos_test_direct);

ZAPOS_REPLACEABLE_FN(, zapos_test_indirect, int, int, x)
{
	zapos_test_middle(x);
	return x;
}

ZAPOS_REPLACEABLE_FN(, zapos_test_free, int, int, x)
{
	return x * 2;
}

ZAPOS_REPLACEABLE_FN(, zapos_test_unresolved, int, int, x)
{
	READ_ONCE(zapos_test_hook)(x);
	return x;
}

ZAPOS_REPLACEABLE_FN(, zapos_test_reviewed, int, int, x)
{
	READ_ONCE(zapos_test_reviewed_hook)(x);
	return x;
}

enum {
	OQUEUE_ACT_ZAPOS_TEST_NEGATE = 1,	/* store -x */
	OQUEUE_NR_ACTS_zapos_test_act,
};

ZAPOS_REPLACEABLE_FN_ACT(, zapos_test_act, int, x)
{
	zapos_test_store(x);
	return OQUEUE_ACT_DONE;
}

static __always_inline void oqueue_apply_zapos_test_act(int act, int x)
{
	zapos_test_store(act == OQUEUE_ACT_ZAPOS_TEST_NEGATE ? -x : x);
}

ZAPOS_REPLACEABLE_FN(, zapos_test_fifo_add, int, int, x)
{
	zapos_test_push(x);
	return x;
}

ZAPOS_REPLACEABLE_FN(, zapos_test_sort, int, int, x)
{
	zapos_test_insert(x);
	return x;
}

enum {
	OQUEUE_ACT_ZAPOS_TEST_FIFO_NEGATE = 1,	/* push -x */
	OQUEUE_NR_ACTS_zapos_test_act_fifo,
};

/* The default leaves the push to the applier. */
ZAPOS_REPLACEABLE_FN_ACT(, zapos_test_act_fifo, int, x)
{
	return OQUEUE_ACT_DEFAULT;
}

static __always_inline void oqueue_apply_zapos_test_act_fifo(int act, int x)
{
	zapos_test_push(act == OQUEUE_ACT_ZAPOS_TEST_FIFO_NEGATE ? -x : x);
}

#ifdef CONFIG_OQUEUE_BPF
__bpf_kfunc_start_defs();

__bpf_kfunc void bpf_zapos_test_store(int x)
{
	zapos_test_store(x);
}

__bpf_kfunc void bpf_zapos_test_store_trusted(int x)
{
	zapos_test_store(x);
}

__bpf_kfunc_end_defs();

BTF_KFUNCS_START(zapos_test_kfunc_ids)
BTF_ID_FLAGS(func, bpf_zapos_test_store)
BTF_ID_FLAGS(func, bpf_zapos_test_store_trusted, KF_ZAPOS_TRUSTED)
BTF_KFUNCS_END(zapos_test_kfunc_ids)

static const struct btf_kfunc_id_set zapos_test_kfunc_set = {
	.owner	= THIS_MODULE,
	.set	= &zapos_test_kfunc_ids,
};

static int __init zapos_test_kfunc_init(void)
{
	return register_btf_kfunc_id_set(BPF_PROG_TYPE_STRUCT_OPS,
					 &zapos_test_kfunc_set);
}
late_initcall(zapos_test_kfunc_init);
#endif
