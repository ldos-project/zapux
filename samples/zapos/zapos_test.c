// SPDX-License-Identifier: GPL-2.0
/*
 * Replacements for tools/oqueue/vm-test/zapos.sh, one per load, chosen by
 * @mode:
 *
 *   observer	a replacement of lru_add, a writer of mm_lru whose insertion
 *		is default code (a replaceable of actions): it attaches and
 *		counts its calls (@calls)
 *   slice	a replacement of sched_task_slice returning @slice_ns for every
 *		task (@calls counts its decisions)
 *   forge	a replacement of ext4_mb_measure_extent that, up to @forge_max
 *		times, falls through to the default with an extent of its
 *		own, as long as the goal, starting at a cluster that is in use
 *		(@forged counts them): without mb_mark_used()'s check
 *		(mb_extent_is_free()) such an extent is allocated a second
 *		time
 *
 * A module is trusted code: the attach-time refusal of replacements whose
 * function reaches a protected set applies to eBPF policies only.
 */
#include <linux/bitops.h>
#include <linux/module.h>
#include <linux/oqueue_replaceables.h>
#include <linux/oqueue_replace.h>
#include "ext4.h"
#include "mballoc.h"

static char *mode = "observer";
module_param(mode, charp, 0444);
static unsigned int slice_ns = 50000000;
module_param(slice_ns, uint, 0444);
static int forge_max = 64;
module_param(forge_max, int, 0444);
static atomic_t calls = ATOMIC_INIT(0);
module_param_named(calls, calls.counter, int, 0444);
static atomic_t forged = ATOMIC_INIT(0);
module_param_named(forged, forged.counter, int, 0444);

ZAPOS_REPLACEABLE_DECLARE_VOID(ext4_mb_measure_extent,
			       struct ext4_allocation_context *, ac,
			       struct ext4_free_extent *, ex,
			       struct ext4_buddy *, e4b);

static struct oqueue_replaceable *target;
static void *replacement;

struct lookup {
	const char *name;
	struct oqueue_replaceable *c;
};

static int find(struct oqueue_replaceable *c, void *data)
{
	struct lookup *l = data;

	if (strcmp(c->name, l->name))
		return 0;
	l->c = c;
	return 1;
}

static int observe_lru_add(struct lruvec *lruvec, struct folio *folio)
{
	atomic_inc(&calls);
	return OQUEUE_ACT_DEFAULT;
}

static unsigned int policy_slice(struct task_struct *p, unsigned int dflt)
{
	atomic_inc(&calls);
	return slice_ns;
}

static void forge_measure(struct ext4_allocation_context *ac,
			  struct ext4_free_extent *ex, struct ext4_buddy *e4b)
{
	struct ext4_free_extent f = *ex;
	int max = EXT4_CLUSTERS_PER_GROUP(ac->ac_sb);
	int len = ac->ac_g_ex.fe_len, used;

	atomic_inc(&calls);
	if (atomic_read(&forged) < forge_max && len > 0 && len <= max) {
		used = find_next_bit_le(e4b->bd_bitmap, max - len + 1, 0);
		if (used <= max - len) {
			f.fe_start = used;
			f.fe_len = len;
			atomic_inc(&forged);
		}
	}
	oqueue_replaceable_ext4_mb_measure_extent(ac, &f, e4b);
}

static int __init zapos_test_init(void)
{
	static const struct {
		const char *mode, *replaceable;
		void *fn;
	} modes[] = {
		{ "observer", "lru_add", observe_lru_add },
		{ "slice", "sched_task_slice", policy_slice },
		{ "forge", "ext4_mb_measure_extent", forge_measure },
	};
	struct lookup l = { };
	int i, err;

	for (i = 0; i < ARRAY_SIZE(modes); i++)
		if (!strcmp(mode, modes[i].mode))
			break;
	if (i == ARRAY_SIZE(modes))
		return -EINVAL;
	l.name = modes[i].replaceable;
	oqueue_for_each_replaceable(find, &l);
	if (!l.c) {
		pr_err("zapos_test: no replaceable %s\n", l.name);
		return -ENOENT;
	}
	err = __oqueue_attach_replacement(l.c, modes[i].fn, THIS_MODULE);
	pr_info("zapos_test: mode %s: attaching to %s: %d\n", mode, l.name,
		err);
	if (err)
		return err;
	target = l.c;
	replacement = modes[i].fn;
	return 0;
}

static void __exit zapos_test_exit(void)
{
	__oqueue_detach_replacement(target, replacement);
	pr_info("zapos_test: mode %s: %d calls, %d forged\n", mode,
		atomic_read(&calls), atomic_read(&forged));
}

module_init(zapos_test_init);
module_exit(zapos_test_exit);
MODULE_DESCRIPTION("ZAPOS tag tests: refused, observer-shaped and forging replacements");
MODULE_LICENSE("GPL");
