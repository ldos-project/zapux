// SPDX-License-Identifier: GPL-2.0
/*
 * Two policies of ra_window, to test the one budget of a transition
 * (OQUEUE_POLICY_TIMEOUT_MS, <linux/oqueue_replace.h>).
 *
 * "tr_old" is active from the start. Its replacement sleeps while hold is
 * set (for at most 5 s a call), counting itself in inside, so a test can
 * keep an old-side call in flight across a commit. old_detach sets its
 * detach protocol: 0 none (an aborted commit leaves it deciding), 1 it
 * acknowledges a request at once, 2 it never does.
 *
 * "tr_new" passes through to the default. Writing "warmup" to action
 * makes it warm up to take over from tr_old; writing "commit" then
 * proposes from process context, which decides at once. result is what
 * the last action returned: 0 for a warmup, an enum oqueue_commit
 * (0 committed, 2 aborted) or a negative errno.
 */

#include <linux/delay.h>
#include <linux/module.h>
#include <linux/moduleparam.h>
#include <linux/oqueue_replace.h>
#include <linux/oqueue_replaceables.h>
#include <linux/string.h>

static bool hold;
module_param(hold, bool, 0644);
MODULE_PARM_DESC(hold, "tr_old's replacement sleeps while set");

static int old_detach;
module_param(old_detach, int, 0444);
MODULE_PARM_DESC(old_detach, "tr_old's detach protocol: 0 none, 1 acknowledges, 2 never does");

static atomic_t inside = ATOMIC_INIT(0);
module_param_named(inside, inside.counter, int, 0444);
MODULE_PARM_DESC(inside, "Calls sleeping in tr_old's replacement");

static atomic_t requests = ATOMIC_INIT(0), forced = ATOMIC_INIT(0);
module_param_named(requests, requests.counter, int, 0444);
module_param_named(forced, forced.counter, int, 0444);

static int result = -1;
module_param(result, int, 0444);
MODULE_PARM_DESC(result, "What the last action returned");

static struct oqueue_policy *old_policy, *new_policy;

static unsigned long old_ra_window(struct readahead_control *ractl,
				   unsigned long req_count,
				   unsigned long proposed,
				   unsigned long max_pages, bool async)
{
	if (READ_ONCE(hold)) {
		atomic_inc(&inside);
		for (int i = 0; i < 5000 && READ_ONCE(hold); i++)
			fsleep(1000);
		atomic_dec(&inside);
	}
	return oqueue_replaceable_ra_window(ractl, req_count, proposed,
					    max_pages, async);
}

static unsigned long new_ra_window(struct readahead_control *ractl,
				   unsigned long req_count,
				   unsigned long proposed,
				   unsigned long max_pages, bool async)
{
	return oqueue_replaceable_ra_window(ractl, req_count, proposed,
					    max_pages, async);
}

static int old_detach_fn(struct oqueue_policy *p,
			 enum oqueue_detach_reason why, void *data)
{
	if (why == OQUEUE_DETACH_FORCED) {
		atomic_inc(&forced);
		return 0;
	}
	atomic_inc(&requests);
	return old_detach == 1 ? 0 : OQUEUE_DETACH_PENDING;
}

static int action_set(const char *val, const struct kernel_param *kp)
{
	if (sysfs_streq(val, "warmup"))
		result = oqueue_policy_warmup(old_policy, new_policy);
	else if (sysfs_streq(val, "commit"))
		result = oqueue_policy_propose_ready(new_policy);
	else
		return -EINVAL;
	return 0;
}

static const struct kernel_param_ops action_ops = {
	.set	= action_set,
};
module_param_cb(action, &action_ops, NULL, 0200);
MODULE_PARM_DESC(action, "warmup: tr_new warms up over tr_old; commit: it proposes");

static int __init oqueue_transition_init(void)
{
	int err;

	old_policy = oqueue_policy_create("tr_old", THIS_MODULE);
	if (IS_ERR(old_policy))
		return PTR_ERR(old_policy);
	new_policy = oqueue_policy_create("tr_new", THIS_MODULE);
	if (IS_ERR(new_policy)) {
		err = PTR_ERR(new_policy);
		goto err_old;
	}
	err = oqueue_policy_add(old_policy, ra_window, old_ra_window);
	if (!err)
		err = oqueue_policy_add(new_policy, ra_window, new_ra_window);
	if (err)
		goto err_new;
	if (old_detach)
		oqueue_policy_set_detach(old_policy, old_detach_fn, NULL);
	err = oqueue_policy_activate(old_policy);
	if (err)
		goto err_new;
	return 0;

err_new:
	oqueue_policy_destroy(new_policy);
err_old:
	oqueue_policy_destroy(old_policy);
	return err;
}

static void __exit oqueue_transition_exit(void)
{
	WRITE_ONCE(hold, false);
	oqueue_policy_destroy(new_policy);
	oqueue_policy_destroy(old_policy);
}

module_init(oqueue_transition_init);
module_exit(oqueue_transition_exit);
MODULE_DESCRIPTION("Two policies of ra_window, to test a transition's budget");
MODULE_LICENSE("GPL");
