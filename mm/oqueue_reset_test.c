// SPDX-License-Identifier: GPL-2.0
/*
 * Test-only (CONFIG_OQUEUE_RESET_TEST): a policy to throw out, so that tests
 * of the forced reset (CONFIG_OQUEUE_FORCED_RESET, kernel/oqueue/reset.c)
 * need no module or BPF program of their own.
 *
 * Writing to debugfs oq_reset_test/attach activates oq_trivial, a policy
 * whose replacements of lruvec_add_folio, lruvec_add_folio_tail, ra_window
 * and sched_task_slice return the defaults' decisions; oqueuefs
 * "detach oq_trivial" throws it out. Like every attach, the write waits for
 * a forced reset that is queued or runs.
 */

#include <linux/debugfs.h>
#include <linux/fs.h>
#include <linux/mm.h>
#include <linux/mm_inline.h>
#include <linux/oqueue_replaceables.h>
#include <linux/oqueue_replace.h>
#include <linux/sched.h>

static DEFINE_MUTEX(trivial_lock);

static int trivial_add(struct lruvec *lruvec, struct folio *folio)
{
	return OQUEUE_ACT_LRU_HEAD;
}

static int trivial_add_tail(struct lruvec *lruvec, struct folio *folio)
{
	return OQUEUE_ACT_LRU_TAIL;
}

static unsigned long trivial_ra(struct readahead_control *ractl,
				unsigned long req_count, unsigned long proposed,
				unsigned long max_pages, bool async)
{
	return proposed;
}

static unsigned int trivial_slice(struct task_struct *p, unsigned int dflt)
{
	return dflt;
}

static struct oqueue_policy *trivial;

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

static int trivial_attach(void)
{
	static const struct {
		const char *name;
		void *fn;
	} members[] = {
		{ "lruvec_add_folio", trivial_add },
		{ "lruvec_add_folio_tail", trivial_add_tail },
		{ "ra_window", trivial_ra },
		{ "sched_task_slice", trivial_slice },
	};
	int i, err;

	if (!trivial) {
		trivial = oqueue_policy_create("oq_trivial", NULL);
		if (IS_ERR(trivial)) {
			err = PTR_ERR(trivial);
			trivial = NULL;
			return err;
		}
		for (i = 0; i < ARRAY_SIZE(members); i++) {
			struct lookup l = { .name = members[i].name };

			oqueue_for_each_replaceable(find, &l);
			if (!l.c)
				return -ENOENT;
			err = __oqueue_policy_add(trivial, l.c, members[i].fn);
			if (err)
				return err;
		}
	}
	return oqueue_policy_activate(trivial);
}

static ssize_t attach_write(struct file *file, const char __user *ubuf,
			    size_t len, loff_t *ppos)
{
	int err;

	mutex_lock(&trivial_lock);
	err = trivial_attach();
	mutex_unlock(&trivial_lock);
	return err ?: len;
}

static const struct file_operations attach_fops = {
	.write = attach_write,
	.llseek = noop_llseek,
};

static int __init oqueue_reset_test_init(void)
{
	struct dentry *d = debugfs_create_dir("oq_reset_test", NULL);

	debugfs_create_file("attach", 0200, d, NULL, &attach_fops);
	return 0;
}
late_initcall(oqueue_reset_test_init);
