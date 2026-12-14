// SPDX-License-Identifier: GPL-2.0
/*
 * An arg-rewriter on a function made arg-rewritable in place, and the guard that bounds
 * it (see <linux/oqueue_arg_rewrite.h>). demo_window() takes a window and the
 * most the caller allows, and returns the window it would use. One arg-rewriter
 * attaches at a time. The first zeroes the window, which the guard refuses
 * (a window below 1, or above what the caller passed, starves or overruns
 * the caller): the call is undone and the arg-rewriter revoked. While it is
 * attached a second one is refused, as a second replacement would be; once it
 * is revoked an arg-rewriter that halves the window attaches and applies. The
 * module logs what each call returned.
 */
#include <linux/delay.h>
#include <linux/module.h>
#include <linux/oqueue_arg_rewrite.h>

ZAPOS_ARG_REWRITABLE_FN(static noinline, demo_window, unsigned long, unsigned long, window,
		    unsigned long, max)
{
	return min(window, max);
}

static void halve(struct oqueue_rw_demo_window *args)
{
	args->window /= 2;
}

static void zero(struct oqueue_rw_demo_window *args)
{
	args->window = 0;
}

/* Bounds on every arg-rewriter, whoever it is: at least 1, never above @max. */
static bool window_ok(const struct oqueue_rw_demo_window *orig,
		     const struct oqueue_rw_demo_window *proposed)
{
	return proposed->window >= 1 && proposed->window <= orig->max &&
	       proposed->max == orig->max;
}

static int __init arg_rewriter_init(void)
{
	int err, i;

	err = oqueue_attach_arg_rewriter_guard(demo_window, window_ok);
	if (err)
		return err;
	err = oqueue_attach_arg_rewriter(demo_window, zero);
	if (err)
		goto guard;
	/* One arg-rewriter per function: refused while zero() is attached. */
	err = oqueue_attach_arg_rewriter(demo_window, halve);
	pr_info("oqueue_arg_rewriter: a second arg-rewriter is refused (%d)\n", err);
	if (err != -EBUSY) {
		if (!err)
			oqueue_detach_arg_rewriter(demo_window, halve);
		err = -EINVAL;
		goto zero;
	}
	/* The call is rejected for zero() and undone: 16, not 0. */
	pr_info("oqueue_arg_rewriter: demo_window(16, 64) = %lu\n",
		demo_window(16, 64));
	/* Once the guard's revocation has detached zero(), halve() attaches. */
	for (i = 0; i < 500; i++) {
		err = oqueue_attach_arg_rewriter(demo_window, halve);
		if (err != -EBUSY)
			break;
		msleep(10);
	}
	if (err)
		goto zero;
	pr_info("oqueue_arg_rewriter: halve attached after zero was revoked: demo_window(16, 64) = %lu\n",
		demo_window(16, 64));
	return 0;
zero:
	oqueue_detach_arg_rewriter(demo_window, zero);
guard:
	oqueue_detach_arg_rewriter_guard(demo_window, window_ok);
	return err;
}

static void __exit arg_rewriter_exit(void)
{
	oqueue_detach_arg_rewriter(demo_window, halve);
	oqueue_detach_arg_rewriter(demo_window, zero);
	oqueue_detach_arg_rewriter_guard(demo_window, window_ok);
}

module_init(arg_rewriter_init);
module_exit(arg_rewriter_exit);
MODULE_DESCRIPTION("OQueue arg-rewriters and a guard on an arg-rewritable function");
MODULE_LICENSE("GPL");
