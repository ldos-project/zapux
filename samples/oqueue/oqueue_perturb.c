// SPDX-License-Identifier: GPL-2.0
/*
 * Perturb one replaceable function's decisions, to measure how much a
 * policy matters: run a workload with and without it, and compare.
 *
 * name= is the replaceable (see "replaceables" in oqueuefs). The replacement
 * calls the default and changes its result on a share of calls, prob=
 * percent of them:
 *
 *   mode=scale	result * pct / 100
 *   mode=offset	result + delta
 *   mode=const	value
 *   mode=flip	!result, for bool
 *
 * type= is the return type: bool, s32, u32, s64 or u64 (the default);
 * results are clamped to it. Void replaceables cannot be perturbed.
 *
 * One replacement works for every replaceable because their arguments are at
 * most OQUEUE_FN_NR_ARGS integers or pointers, which the kernel's calling
 * conventions pass the same way whatever the function's prototype: taking
 * six and passing all six on to the default passes it the ones it has.
 *
 * Only perturb replaceables whose replacements may return any value of their
 * type: the documentation of each replaceable says what its replacements must
 * return, and a perturbed result that breaks it (a mirror that is not a
 * candidate, a node that is not online) is a bug in the experiment.
 */

#include <linux/limits.h>
#include <linux/module.h>
#include <linux/oqueue_replace.h>
#include <linux/random.h>
#include <linux/string.h>

static char *name;
module_param(name, charp, 0444);
MODULE_PARM_DESC(name, "The replaceable to perturb");

static char *mode = "scale";
module_param(mode, charp, 0444);
MODULE_PARM_DESC(mode, "scale, offset, const or flip");

static char *type = "u64";
module_param(type, charp, 0444);
MODULE_PARM_DESC(type, "Return type: bool, s32, u32, s64 or u64");

static int pct = 100;
module_param(pct, int, 0644);
MODULE_PARM_DESC(pct, "mode=scale: percent of the default's result");

static long delta;
module_param(delta, long, 0644);
MODULE_PARM_DESC(delta, "mode=offset: added to the default's result");

static long value;
module_param(value, long, 0644);
MODULE_PARM_DESC(value, "mode=const: the result");

static unsigned int prob = 100;
module_param(prob, uint, 0644);
MODULE_PARM_DESC(prob, "Percent of calls to perturb");

static unsigned long nr_calls, nr_perturbed;
module_param(nr_calls, ulong, 0444);
module_param(nr_perturbed, ulong, 0444);

enum perturb_mode { P_SCALE, P_OFFSET, P_CONST, P_FLIP };
enum perturb_type { T_BOOL, T_S32, T_U32, T_S64, T_U64 };

static enum perturb_mode pmode;
static enum perturb_type ptype;
static struct oqueue_replaceable *target;

typedef unsigned long (*any_fn_t)(unsigned long, unsigned long, unsigned long,
				  unsigned long, unsigned long, unsigned long);

/* @r, of type @ptype, as a signed value, and back with clamping. */
static s64 to_s64(unsigned long r)
{
	switch (ptype) {
	case T_BOOL:
		return (u8)r != 0;
	case T_S32:
		return (s32)r;
	case T_U32:
		return (u32)r;
	default:
		return (s64)r;
	}
}

static unsigned long from_s64(s64 v)
{
	switch (ptype) {
	case T_BOOL:
		return v != 0;
	case T_S32:
		return (u32)(s32)clamp_t(s64, v, S32_MIN, S32_MAX);
	case T_U32:
		return (u32)clamp_t(s64, v, 0, U32_MAX);
	case T_U64:
		return v < 0 ? 0 : v;
	default:
		return v;
	}
}

static unsigned long perturb(unsigned long r)
{
	s64 v = to_s64(r);

	switch (pmode) {
	case P_SCALE:
		if (ptype == T_U64)
			return mul_u64_u32_div(r, max(pct, 0), 100);
		return from_s64(div_s64(v * pct, 100));
	case P_OFFSET:
		if (ptype == T_U64)
			return delta < 0 && r < -delta ? 0 : r + delta;
		return from_s64(v + delta);
	case P_CONST:
		return from_s64(value);
	case P_FLIP:
		return !v;
	}
	return r;
}

static unsigned long perturb_replacement(unsigned long a0, unsigned long a1,
				      unsigned long a2, unsigned long a3,
				      unsigned long a4, unsigned long a5)
{
	unsigned long r = ((any_fn_t)target->dflt)(a0, a1, a2, a3, a4, a5);

	nr_calls++;
	if (prob < 100 && get_random_u32_below(100) >= prob)
		return r;
	nr_perturbed++;
	return perturb(r);
}

static int find_target(struct oqueue_replaceable *c, void *data)
{
	if (strcmp(c->name, name))
		return 0;
	target = c;
	return 1;
}

static int parse(const char *s, const char *const *names, int n)
{
	int i;

	for (i = 0; i < n; i++)
		if (!strcmp(s, names[i]))
			return i;
	return -EINVAL;
}

static int __init oqueue_perturb_init(void)
{
	static const char *const modes[] = { "scale", "offset", "const", "flip" };
	static const char *const types[] = { "bool", "s32", "u32", "s64", "u64" };
	int m = parse(mode, modes, ARRAY_SIZE(modes));
	int t = parse(type, types, ARRAY_SIZE(types));

	if (!name || m < 0 || t < 0 || prob > 100)
		return -EINVAL;
	pmode = m;
	ptype = t;
	if (pmode == P_FLIP && ptype != T_BOOL)
		return -EINVAL;
	oqueue_for_each_replaceable(find_target, NULL);
	if (!target)
		return -ENOENT;
	return __oqueue_attach_replacement(target, perturb_replacement, THIS_MODULE);
}

static void __exit oqueue_perturb_exit(void)
{
	__oqueue_detach_replacement(target, perturb_replacement);
	pr_info("oqueue_perturb: %s: perturbed %lu of %lu calls\n", target->name,
		nr_perturbed, nr_calls);
}

module_init(oqueue_perturb_init);
module_exit(oqueue_perturb_exit);
MODULE_DESCRIPTION("Perturb a replaceable function's decisions");
MODULE_LICENSE("GPL");
