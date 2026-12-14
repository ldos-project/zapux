// SPDX-License-Identifier: GPL-2.0
/*
 * A livepatch with the lifecycle of a ZAPOS_DERIVED entry: the patched
 * /proc/cmdline shows a value the kernel computes (the number of online
 * CPUs), cached in a klp shadow variable, the patch's policy-private
 * state, which needs no registry entry because klp_shadow_free_all() drops
 * it when the patch goes; and the patch registers a ZAPOS_DERIVED entry
 * whose recompute function the forced reset after a policy is thrown out
 * calls (zapos_recompute_all()), which computes the cache again.
 *
 *   pre_patch		the shadow variable, and zapos_derived_register()
 *   post_unpatch	zapos_derived_unregister(), and klp_shadow_free_all()
 *
 * Registering in pre_patch means the entry exists before any patched
 * code runs; unregistering in post_unpatch, before the module's code can
 * go. @recomputed counts the recompute calls.
 */
#include <linux/cpumask.h>
#include <linux/kernel.h>
#include <linux/livepatch.h>
#include <linux/module.h>
#include <linux/zapos.h>
#include <linux/seq_file.h>

#define SHADOW_ID	0x50480001	/* "PH" */

static unsigned long recomputed;
module_param(recomputed, ulong, 0444);

/* The shadowed object: one per patch, so the module itself. */
#define SHADOW_OBJ	((void *)THIS_MODULE)

static void zapos_lp_recompute(void)
{
	unsigned int *cpus = klp_shadow_get(SHADOW_OBJ, SHADOW_ID);

	if (cpus)
		*cpus = num_online_cpus();
	recomputed++;
}

static struct zapos_derived zapos_lp_derived = {
	.name		= "zapos_livepatch.online_cpus",
	.recompute	= zapos_lp_recompute,
	.owner		= THIS_MODULE,
};

static int zapos_lp_cmdline_show(struct seq_file *m, void *v)
{
	unsigned int *cpus = klp_shadow_get(SHADOW_OBJ, SHADOW_ID);

	seq_printf(m, "zapos_livepatch: %u online CPUs\n", cpus ? *cpus : 0);
	return 0;
}

static int zapos_lp_pre_patch(struct klp_object *obj)
{
	unsigned int *cpus = klp_shadow_alloc(SHADOW_OBJ, SHADOW_ID,
					      sizeof(*cpus), GFP_KERNEL, NULL,
					      NULL);
	int err;

	if (!cpus)
		return -ENOMEM;
	*cpus = num_online_cpus();
	err = zapos_derived_register(&zapos_lp_derived);
	if (err)
		klp_shadow_free(SHADOW_OBJ, SHADOW_ID, NULL);
	return err;
}

static void zapos_lp_post_unpatch(struct klp_object *obj)
{
	zapos_derived_unregister(&zapos_lp_derived);
	klp_shadow_free_all(SHADOW_ID, NULL);
}

static struct klp_func funcs[] = {
	{
		.old_name = "cmdline_proc_show",
		.new_func = zapos_lp_cmdline_show,
	}, { }
};

static struct klp_object objs[] = {
	{
		/* name being NULL means vmlinux */
		.funcs = funcs,
		.callbacks = {
			.pre_patch = zapos_lp_pre_patch,
			.post_unpatch = zapos_lp_post_unpatch,
		},
	}, { }
};

static struct klp_patch patch = {
	.mod = THIS_MODULE,
	.objs = objs,
};

static int zapos_livepatch_init(void)
{
	return klp_enable_patch(&patch);
}

static void zapos_livepatch_exit(void)
{
}

module_init(zapos_livepatch_init);
module_exit(zapos_livepatch_exit);
MODULE_DESCRIPTION("A livepatch registering a ZAPOS_DERIVED entry");
MODULE_LICENSE("GPL");
MODULE_INFO(livepatch, "Y");
