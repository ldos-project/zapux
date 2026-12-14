// SPDX-License-Identifier: GPL-2.0
/*
 * The two-list LRU, moved onto lists this module owns: a reclaim
 * implementation loaded at runtime that changes nothing but where the
 * evictable folios live.
 *
 * It tests the state handoff, not a policy. With the same algorithm on
 * both sides, any difference in behaviour after the switch is a bug in the
 * handoff.
 *
 * It replaces the LRU's data structure: lruvec_add_folio,
 * lruvec_add_folio_tail and lruvec_scan_list (include/linux/mm_inline.h,
 * mm/vmscan.c). lruvec_del_folio's default works on any list, so it is not
 * replaced.
 *
 * It is a policy, "lru_identity", and a mechanism: its state is where the
 * folios are, so it hands them over through the policy's state functions
 * (see oqueue_policy_set_state()). Each lruvec, one per node and memcg
 * (or per node without memcg), gets lists of its own here. Writing "own"
 * to the phase parameter activates the policy: its replacements attach,
 * passing every call through, then its import() takes every lruvec that
 * exists then. Under the lruvec's lru_lock, which every list operation
 * holds, it splices the four evictable lists onto this module's lists and
 * marks them owned, so the switch is atomic with respect to the lists and
 * costs O(1) per list. A lruvec of a memcg made later is not owned: its
 * folios stay on its own lists. Writing "release" detaches it: its
 * replacements detach, then its export() hands the folios back the same way;
 * unloading does the same. The kernel does not check the handoff: after a
 * revocation, the forced reset rebuilds the LRU lists.
 */

#include <linux/hashtable.h>
#include <linux/mm.h>
#include <linux/mm_inline.h>
#include <linux/mmzone.h>
#include <linux/module.h>
#include <linux/oqueue_replace.h>
#include <linux/oqueue_lru.h>
#include <linux/rculist.h>
#include <linux/slab.h>
#include <linux/string.h>

#define NR_EVICTABLE	LRU_UNEVICTABLE

/* Replaceables of actions: each returns the one it took, OQUEUE_ACT_DONE. */
typedef int (*add_fn_t)(struct lruvec *lruvec, struct folio *folio);
typedef struct list_head *(*scan_fn_t)(struct lruvec *lruvec,
				       enum lru_list lru);

static struct oqueue_replaceable *c_add, *c_add_tail, *c_scan;
static struct oqueue_policy *policy;

/*
 * A lruvec's lists here. Entries are added by import() and removed after
 * export(), with the policies' mutex held; the replacements look them up
 * with the lruvec's lru_lock held and interrupts off, an RCU
 * read-side section. @owned is under the lru_lock.
 */
struct own {
	struct hlist_node	node;
	struct lruvec		*lruvec;
	bool			owned;
	struct list_head	lists[NR_EVICTABLE];
	struct list_head	dead;
};

#define OWN_BITS	8
static DEFINE_HASHTABLE(owns, OWN_BITS);

static unsigned long nr_add, nr_scan, nr_cutovers;
module_param(nr_add, ulong, 0444);
module_param(nr_scan, ulong, 0444);
module_param(nr_cutovers, ulong, 0444);

static struct own *own_of(struct lruvec *lruvec)
{
	struct own *o;

	hash_for_each_possible_rcu(owns, o, node, (unsigned long)lruvec)
		if (o->lruvec == lruvec)
			return o;
	return NULL;
}

/* @lruvec's lists here, if it is owned; under its lru_lock. */
static struct own *owned_of(struct lruvec *lruvec)
{
	struct own *o = own_of(lruvec);

	return o && o->owned ? o : NULL;
}

static int add(struct lruvec *lruvec, struct folio *folio, bool tail)
{
	struct own *o;
	enum lru_list lru;

	/* The default keeps the counters and puts the folio on lruvec's list. */
	((add_fn_t)(tail ? c_add_tail : c_add)->dflt)(lruvec, folio);
	o = owned_of(lruvec);
	if (!o)
		return OQUEUE_ACT_DONE;
	lru = folio_lru_list(folio);
	if (lru == LRU_UNEVICTABLE)
		return OQUEUE_ACT_DONE;
	nr_add++;
	if (tail)
		list_move_tail(&folio->lru, &o->lists[lru]);
	else
		list_move(&folio->lru, &o->lists[lru]);
	return OQUEUE_ACT_DONE;
}

static int identity_add(struct lruvec *lruvec, struct folio *folio)
{
	return add(lruvec, folio, false);
}

static int identity_add_tail(struct lruvec *lruvec, struct folio *folio)
{
	return add(lruvec, folio, true);
}

static struct list_head *identity_scan(struct lruvec *lruvec,
				       enum lru_list lru)
{
	struct own *o = lru < NR_EVICTABLE ? owned_of(lruvec) : NULL;

	if (!o)
		return ((scan_fn_t)c_scan->dflt)(lruvec, lru);
	nr_scan++;
	return &o->lists[lru];
}

/* Move @o's lruvec's evictable folios to (own) or from (!own) @o's lists. */
static void cutover(struct own *o, bool own)
{
	struct lruvec *lruvec = o->lruvec;
	enum lru_list lru;

	spin_lock_irq(&lruvec->lru_lock);
	if (o->owned != own) {
		for (lru = 0; lru < NR_EVICTABLE; lru++) {
			if (own)
				list_splice_init(&lruvec->lists[lru],
						 &o->lists[lru]);
			else
				list_splice_init(&o->lists[lru],
						 &lruvec->lists[lru]);
		}
		o->owned = own;
		nr_cutovers++;
	}
	spin_unlock_irq(&lruvec->lru_lock);
}

static int import_one(struct lruvec *lruvec, void *data)
{
	struct own *o = own_of(lruvec);
	enum lru_list lru;

	if (!o) {
		o = kzalloc(sizeof(*o), GFP_KERNEL);
		if (!o)
			return -ENOMEM;
		o->lruvec = lruvec;
		for (lru = 0; lru < NR_EVICTABLE; lru++)
			INIT_LIST_HEAD(&o->lists[lru]);
		hash_add_rcu(owns, &o->node, (unsigned long)lruvec);
	}
	cutover(o, true);
	return 0;
}

static int export_one(struct lruvec *lruvec, void *data)
{
	struct own *o = own_of(lruvec);

	if (o)
		cutover(o, false);
	return 0;
}

/* The policy's state handoff: take the lists, and give them back. */
static int identity_import(struct oqueue_policy *p, void *data)
{
	return oqueue_lru_for_each_lruvec(import_one, NULL);
}

/*
 * Hand back every lruvec that still exists, then forget them all, once the
 * replacements are detached. A lruvec that is gone was of a memcg freed once
 * none of its folios was left, so its lists here are empty.
 */
static int identity_export(struct oqueue_policy *p, void *data)
{
	struct hlist_node *tmp;
	struct own *o, *n;
	LIST_HEAD(dead);
	int bkt, lru;

	oqueue_lru_for_each_lruvec(export_one, NULL);
	hash_for_each_safe(owns, bkt, tmp, o, node) {
		for (lru = 0; lru < NR_EVICTABLE; lru++)
			WARN_ON(!list_empty(&o->lists[lru]));
		hash_del_rcu(&o->node);
		list_add(&o->dead, &dead);
	}
	/* Lookups run with interrupts off, under a lru_lock. */
	synchronize_rcu();
	list_for_each_entry_safe(o, n, &dead, dead)
		kfree(o);
	return 0;
}

static const struct oqueue_policy_state identity_state = {
	.import	= identity_import,
	.export	= identity_export,
};

static bool is_owned(void)
{
	struct own *o;
	bool any = false;
	int bkt;

	rcu_read_lock();
	hash_for_each_rcu(owns, bkt, o, node)
		any |= READ_ONCE(o->owned);
	rcu_read_unlock();
	return any;
}

static int phase_set(const char *val, const struct kernel_param *kp)
{
	int err;

	if (!policy)
		return -ENODEV;
	if (sysfs_streq(val, "own")) {
		err = oqueue_policy_activate(policy);
		return err == -EALREADY ? 0 : err;
	}
	if (sysfs_streq(val, "release"))
		return oqueue_policy_detach(policy);
	return -EINVAL;
}

static int phase_get(char *buf, const struct kernel_param *kp)
{
	return sysfs_emit(buf, "%s\n", is_owned() ? "own" : "release");
}

static const struct kernel_param_ops phase_ops = {
	.set = phase_set,
	.get = phase_get,
};
module_param_cb(phase, &phase_ops, NULL, 0644);
MODULE_PARM_DESC(phase, "\"own\" to take over the evictable LRU lists, \"release\" to hand them back");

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

static struct oqueue_replaceable *lookup(const char *name)
{
	struct lookup l = { .name = name };

	oqueue_for_each_replaceable(find, &l);
	if (!l.c)
		pr_err("oqueue_lru_identity: no %s replaceable\n",
		       name);
	return l.c;
}

static int __init oqueue_lru_identity_init(void)
{
	int err;

	c_add = lookup("lruvec_add_folio");
	c_add_tail = lookup("lruvec_add_folio_tail");
	c_scan = lookup("lruvec_scan_list");
	if (!c_add || !c_add_tail || !c_scan)
		return -ENOENT;

	policy = oqueue_policy_create("lru_identity", THIS_MODULE);
	if (IS_ERR(policy)) {
		err = PTR_ERR(policy);
		policy = NULL;
		return err;
	}
	/* Its replacements pass calls through until import() owns a lruvec. */
	err = __oqueue_policy_add(policy, c_add, identity_add);
	if (!err)
		err = __oqueue_policy_add(policy, c_add_tail, identity_add_tail);
	if (!err)
		err = __oqueue_policy_add(policy, c_scan, identity_scan);
	if (err) {
		oqueue_policy_destroy(policy);
		policy = NULL;
		return err;
	}
	oqueue_policy_set_state(policy, &identity_state, NULL);
	return 0;
}

static void __exit oqueue_lru_identity_exit(void)
{
	/* Detaches its replacements, then export() hands the folios back. */
	oqueue_policy_destroy(policy);
	pr_info("oqueue_lru_identity: %lu adds and %lu scans while owned, %lu cutovers\n",
		nr_add, nr_scan, nr_cutovers);
}

module_init(oqueue_lru_identity_init);
module_exit(oqueue_lru_identity_exit);
MODULE_DESCRIPTION("The two-list LRU on lists of its own, loaded at runtime");
MODULE_LICENSE("GPL");
