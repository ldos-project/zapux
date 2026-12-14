// SPDX-License-Identifier: GPL-2.0
/*
 * Attach each replaceable function's own default body as its replacement.
 *
 * Calls then take the replaced path, through the static call, but behave
 * as without a replacement. This exercises every replaceable's call site, for
 * tests, and measures the cost of the replaced path. names= limits it to
 * a comma-separated list of replaceables.
 *
 * ra_sleep_us= instead attaches a replacement of ra_window that sleeps that
 * long before falling through to the default, to test sleeping replacements:
 * detaching must wait for the calls still inside it, so as the module
 * unloads it reports how many there were after detaching, which must be
 * none.
 */

#include <linux/delay.h>
#include <linux/module.h>
#include <linux/oqueue_replace.h>
#include <linux/oqueue_replaceables.h>
#include <linux/slab.h>
#include <linux/string.h>

static char *names;
module_param(names, charp, 0444);
MODULE_PARM_DESC(names, "Comma-separated replaceables to attach to (default: all)");

static unsigned int ra_sleep_us;
module_param(ra_sleep_us, uint, 0444);
MODULE_PARM_DESC(ra_sleep_us, "Replace ra_window, sleeping this long in each call");

static atomic_t ra_inside = ATOMIC_INIT(0);
static unsigned long ra_calls;
module_param(ra_calls, ulong, 0444);
MODULE_PARM_DESC(ra_calls, "Calls to the sleeping ra_window replacement");

static unsigned long sleepy_ra_window(struct readahead_control *ractl,
				      unsigned long req_count,
				      unsigned long proposed,
				      unsigned long max_pages, bool async)
{
	unsigned long r;

	atomic_inc(&ra_inside);
	ra_calls++;
	fsleep(ra_sleep_us);
	r = oqueue_replaceable_ra_window(ractl, req_count, proposed,
					max_pages, async);
	atomic_dec(&ra_inside);
	return r;
}

struct attached {
	struct list_head		node;
	struct oqueue_replaceable	*c;
};
static LIST_HEAD(attached);

static bool wanted(const char *name)
{
	const char *p = names;
	size_t len = strlen(name);

	if (!p || !*p)
		return true;
	while ((p = strstr(p, name))) {
		if ((p == names || p[-1] == ',') &&
		    (p[len] == ',' || p[len] == '\0'))
			return true;
		p += len;
	}
	return false;
}

static int attach_one(struct oqueue_replaceable *c, void *data)
{
	struct attached *a;
	int err;

	if (!wanted(c->name))
		return 0;
	a = kzalloc(sizeof(*a), GFP_KERNEL);
	if (!a)
		return -ENOMEM;
	err = __oqueue_attach_replacement(c, c->dflt, THIS_MODULE);
	if (err) {
		pr_warn("oqueue_passthrough: %s: %d\n", c->name, err);
		kfree(a);
		return 0;
	}
	a->c = c;
	list_add(&a->node, &attached);
	return 0;
}

static void detach_all(void)
{
	struct attached *a, *tmp;

	list_for_each_entry_safe(a, tmp, &attached, node) {
		__oqueue_detach_replacement(a->c, a->c->dflt);
		list_del(&a->node);
		kfree(a);
	}
}

static int __init oqueue_passthrough_init(void)
{
	int err;

	if (ra_sleep_us)
		return oqueue_attach_replacement(ra_window, sleepy_ra_window);
	err = oqueue_for_each_replaceable(attach_one, NULL);
	if (err)
		detach_all();
	return err;
}

static void __exit oqueue_passthrough_exit(void)
{
	if (ra_sleep_us) {
		oqueue_detach_replacement(ra_window, sleepy_ra_window);
		pr_info("oqueue_passthrough: %d calls in ra_window replacement after detaching, of %lu\n",
			atomic_read(&ra_inside), ra_calls);
		return;
	}
	detach_all();
}

module_init(oqueue_passthrough_init);
module_exit(oqueue_passthrough_exit);
MODULE_DESCRIPTION("Attach replaceable functions' defaults as their replacements");
MODULE_LICENSE("GPL");
