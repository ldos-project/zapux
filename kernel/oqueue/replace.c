// SPDX-License-Identifier: GPL-2.0
/*
 * Replacements of replaceable functions, their guards, and policies; see
 * <linux/oqueue_replace.h>.
 *
 * Attaching retargets the replaceable's static call at the replacement, then
 * enables the branch that routes calls through it; detaching disables the
 * branch, so calls go back to the default body, and points the static
 * call back at the default for callers that already took the branch. Only
 * one replacement is attached at a time.
 *
 * Each replacement is a replacement_entry: on the replacements list while attached,
 * and on its policy's members while it belongs to one. A policy's members
 * are attached together, while the policy is active. A guard's rejection
 * revokes the replacement it rejected, from a workqueue: the replacement's
 * policy is deactivated, or a replacement of no policy is detached and kept
 * on the revoked list until its owner detaches it.
 *
 * A policy takes over from another through a transition, which routes
 * every replaceable either replaces through its switch: warmup, then
 * active. The new policy only proposes to take over; the kernel asks the
 * old policy to detach, waits for every CPU to leave the old policy's
 * calls (a per-CPU epoch, kernel/oqueue/epoch.c), and then commits it in
 * process context with one store to the transition's state: it attaches
 * the new policy's replacements directly, detaches the old one's, removes the
 * switches, and runs the policies' export() and import().
 */

#include <linux/irq_work.h>
#include <linux/list.h>
#include <linux/module.h>
#include <linux/mutex.h>
#include <linux/oqueue_replace.h>
#include <linux/oqueue_rebuild.h>
#include <linux/zapos_reach.h>
#include <linux/seq_file.h>
#include <linux/slab.h>
#include <linux/srcu.h>
#include <linux/workqueue.h>
#include <linux/zapos.h>

#include "internal.h"

/*
 * Serialises attaching and detaching replacements and guards, and protects
 * the replaceables' replacement, owner and guard fields, the lists below, and
 * policies.
 */
static DEFINE_MUTEX(replace_lock);
/*
 * Woken when a replacement acknowledges a request to detach, and when a guard
 * rejects a decision, for whoever waits for a policy to detach.
 */
static DECLARE_WAIT_QUEUE_HEAD(detach_wq);

struct replacement_entry {
	/* On replacements while attached, on revoked once revoked. */
	struct list_head		node;
	struct oqueue_replaceable	*c;
	void				*fn;
	struct module			*owner;
	/* The module that defines c, if another's replacement pins it. */
	struct module			*pinned;
	/* The policy this replacement belongs to, and its entry in members. */
	struct oqueue_policy		*policy;
	struct list_head		member;
	bool				attached;
	/* Detached by a commit or a deactivation, to wait for and unpin. */
	bool				stale;
	/* What an eBPF replacement's kfuncs could write; NULL: none, or not eBPF. */
	struct oqueue_kfuncs		*kfuncs;
	/* An eBPF program: oqueue.guards_required applies to it. */
	bool				bpf;
};

struct oqueue_policy {
	struct list_head		node;
	char				name[OQUEUE_POLICY_NAME_LEN];
	struct module			*owner;
	struct list_head		members;
	/* Its arg-rewriters, attached while it is active. */
	struct list_head		rw_members;
	bool				active;
	/* The transition it is the old or new policy of, if any. */
	struct oqueue_transition	*trans;
	/* Why a guard revoked it, until it is activated again. */
	char				revoked[96];
	/* Its detach protocol (oqueue_policy_set_detach()), if any. */
	oqueue_detach_fn		detach_fn;
	void				*detach_data;
	/* Acknowledged a detach request: no OQUEUE_DETACH_FORCED call after. */
	bool				detach_completed;
	/* Its state handoff (oqueue_policy_set_state()). */
	const struct oqueue_policy_state *st;
	void				*st_data;
	/* Its last proposal was aborted, why in revoked. */
	bool				aborted;
	unsigned long			commits;
	unsigned long			aborts;
	/*
	 * Why and since when it is being thrown out (ktime_get_mono_fast_ns()),
	 * for the forced reset; set by whoever deactivates it.
	 */
	const char			*throw_why;
	u64				throw_ns;
	/*
	 * What the kfuncs of its eBPF programs that are not replacements or
	 * arg-rewriters (detach, import, export, observers) could write.
	 */
	struct oqueue_kfuncs		*kfuncs;
};

/*
 * From @old, or the defaults if it is NULL, to @p, through the switches of
 * @cs. It ends aborted or committed, under replace_lock; then it is freed
 * by whoever ended it, unless a proposal queued it, in which case the
 * proposal work frees it.
 */
struct oqueue_transition {
	struct oqueue_swap		sw;
	struct oqueue_policy		*old;
	struct oqueue_policy		*p;
	struct oqueue_replaceable	**cs;
	unsigned int			nr;
	/* The arg-rewritables of its arg-rewriters, switched like the replaceables. */
	struct oqueue_arg_rewritable		**ms;
	unsigned int			nms;
	/* Committed, or aborted: off its policies. */
	bool				ended;
	/*
	 * The commit's one budget (jiffies): it began at @start_ns
	 * (ktime_get_mono_fast_ns()) and decides by @deadline, which also
	 * bounds the wait for the cutover after it commits.
	 */
	unsigned long			deadline;
	u64				start_ns;
	/*
	 * The old policy was revoked during the commit for not acknowledging
	 * the request to detach: its members are off, and the calls still in
	 * them are waited for once the commit has decided.
	 */
	bool				drain_old;
	/* Bit 0: on propose_list. */
	unsigned long			proposed;
	struct llist_node		propose_node;
};

/*
 * Transitions and their one budget (OQUEUE_POLICY_TIMEOUT_MS), shown in
 * oqueuefs's "reset" (oqueue_policy_show_transitions()); under replace_lock.
 */
static struct {
	unsigned long	commits;
	/* Aborted: the CPUs were not ready by the deadline. */
	unsigned long	commit_timeouts;
	/* Detach requests not acknowledged in time: revoked. */
	unsigned long	detach_timeouts;
	/* Committed, but some CPU had not passed by the deadline. */
	unsigned long	cutover_timeouts;
	/* From the start of the last commit to its decision, ... */
	u64		last_commit_us;
	/* ... and of the last detach request to its outcome. */
	u64		last_detach_us;
} tstats;

static LIST_HEAD(replacements);
static LIST_HEAD(revoked);
static LIST_HEAD(policies);
/*
 * ZAPOS: trusted zapux infrastructure, protected: the record of what is
 * attached, observed or pending; no policy may replace its writers.
 */
ZAPOS_PROTECTED_VAR(oqueue_replacements, replacements, ZAPOS_ORDER_FREE);
ZAPOS_PROTECTED_VAR(oqueue_revoked, revoked, ZAPOS_ORDER_FREE);
ZAPOS_PROTECTED_VAR(oqueue_policies, policies, ZAPOS_ORDER_FREE);
ZAPOS_PROTECTED(oqueue_policy_members, struct oqueue_policy, members,
	       ZAPOS_ORDER_FREE);
ZAPOS_PROTECTED(oqueue_policy_rw_members, struct oqueue_policy, rw_members,
	       ZAPOS_ORDER_FREE);

/*
 * An arg-rewriter: of no policy, or a member of one, like a replacement_entry. It
 * is attached the way a replacement is (see struct oqueue_arg_rewritable), and
 * switched in a transition by the arg-rewritable's runner.
 */
struct arg_rewriter_entry {
	/* On arg-rewriters while attached, on revoked_arg_rewriters once revoked. */
	struct list_head		node;
	struct oqueue_arg_rewritable		*m;
	void				*fn;
	struct module			*owner;
	/* The module that defines m, if another's arg-rewriter pins it. */
	struct module			*pinned;
	/* The policy this arg-rewriter belongs to, and its entry in rw_members. */
	struct oqueue_policy		*policy;
	struct list_head		member;
	bool				attached;
	/* Detached by a transition, to wait for and unpin. */
	bool				stale;
	/* As a replacement_entry's. */
	struct oqueue_kfuncs		*kfuncs;
};

static LIST_HEAD(arg_rewriters);
static LIST_HEAD(revoked_arg_rewriters);
ZAPOS_PROTECTED_VAR(oqueue_arg_rewriters, arg_rewriters, ZAPOS_ORDER_FREE);
ZAPOS_PROTECTED_VAR(oqueue_revoked_arg_rewriters, revoked_arg_rewriters,
		   ZAPOS_ORDER_FREE);

int oqueue_kfuncs_add(struct oqueue_kfuncs **kfp, const char *name)
{
	struct oqueue_kfuncs *old = *kfp, *kf;
	unsigned int i, nr = old ? old->nr : 0;
	size_t strs = strlen(name) + 1;
	char *s;

	for (i = 0; i < nr; i++) {
		if (!strcmp(old->name[i], name))
			return 0;
		strs += strlen(old->name[i]) + 1;
	}
	kf = kmalloc(struct_size(kf, name, nr + 1) + strs, GFP_KERNEL);
	if (!kf)
		return -ENOMEM;
	s = (char *)&kf->name[nr + 1];
	for (i = 0; i <= nr; i++) {
		const char *src = i < nr ? old->name[i] : name;
		size_t len = strlen(src) + 1;

		memcpy(s, src, len);
		kf->name[i] = s;
		s += len;
	}
	kf->nr = nr + 1;
	kfree(old);
	*kfp = kf;
	return 0;
}

int oqueue_kfuncs_merge(struct oqueue_kfuncs **kfp,
			const struct oqueue_kfuncs *from)
{
	unsigned int i;
	int err = 0;

	for (i = 0; from && i < from->nr && !err; i++)
		err = oqueue_kfuncs_add(kfp, from->name[i]);
	return err;
}

void oqueue_kfuncs_note(const struct oqueue_kfuncs *kf)
{
	unsigned int i;

	for (i = 0; kf && i < kf->nr; i++)
		oqueue_reset_note_kfunc(kf->name[i]);
}

static void free_replacement(struct replacement_entry *ce)
{
	kfree(ce->kfuncs);
	kfree(ce);
}

static void free_arg_rewriter(struct arg_rewriter_entry *me)
{
	kfree(me->kfuncs);
	kfree(me);
}

/*
 * Before a reset after @ce is thrown out: the sets it could have written,
 * by replacing its replaceable and through the kfuncs it calls.
 */
static void note_replacement(const struct replacement_entry *ce)
{
	oqueue_reset_note(ce->c->name);
	oqueue_kfuncs_note(ce->kfuncs);
}

static void note_arg_rewriter(const struct arg_rewriter_entry *me)
{
	oqueue_reset_note(me->m->name);
	oqueue_kfuncs_note(me->kfuncs);
}

static struct arg_rewriter_entry *find_arg_rewriter(struct oqueue_arg_rewritable *m)
{
	struct arg_rewriter_entry *me;

	list_for_each_entry(me, &arg_rewriters, node)
		if (me->m == m)
			return me;
	return NULL;
}

/* Has an arg-rewriter, or is in a transition. */
static bool mbusy(struct oqueue_arg_rewritable *m)
{
	return m->arg_rewriter || m->swap;
}

static int mpin(struct arg_rewriter_entry *me)
{
	struct module *mod = me->m->mod;

	if (!mod || mod == me->owner)
		return 0;
	if (!try_module_get(mod))
		return -ENODEV;
	me->pinned = mod;
	return 0;
}

static void munpin(struct arg_rewriter_entry *me)
{
	module_put(me->pinned);
	me->pinned = NULL;
}

static void log_arg_rewriter(struct arg_rewriter_entry *me, const char *what)
{
	const char *pol = me->policy ? me->policy->name : NULL;

	if (me->owner)
		pr_info("oqueue: %s %s %s%s%s\n", me->owner->name, what,
			me->m->name, pol ? " for policy " : "", pol ?: "");
	else
		pr_info("oqueue: %ps %s %s%s%s\n", me->fn, what, me->m->name,
			pol ? " for policy " : "", pol ?: "");
}

/* Attach @me, pinned, whose arg-rewritable has no arg-rewriter. */
static void mattach_locked(struct arg_rewriter_entry *me)
{
	struct oqueue_arg_rewritable *m = me->m;

	lockdep_assert_held(&replace_lock);
	m->arg_rewriter = me->fn;
	m->owner = me->owner;
	list_add(&me->node, &arg_rewriters);
	me->attached = true;
	static_branch_enable(&m->rewritten);
	log_arg_rewriter(me, "rewrites the arguments of");
}
ZAPOS_WRITES(oqueue_arg_rewriters, mattach_locked);

/*
 * Detach @me; then mwait_detached() before it is unpinned or freed. In a
 * transition, the runner calls no arg-rewriter on the old side until it is
 * removed.
 */
static void mdetach_locked(struct arg_rewriter_entry *me)
{
	struct oqueue_arg_rewritable *m = me->m;

	lockdep_assert_held(&replace_lock);
	if (m->swap) {
		WRITE_ONCE(m->swap_old, NULL);
	} else {
		WRITE_ONCE(m->arg_rewriter, NULL);
		static_branch_disable(&m->rewritten);
	}
	log_arg_rewriter(me, "no longer rewrites the arguments of");
	m->arg_rewriter = NULL;
	m->owner = NULL;
	list_del(&me->node);
	me->attached = false;
}
ZAPOS_WRITES(oqueue_arg_rewriters, mdetach_locked);

/*
 * Calls into the arg-rewriter run in its arg-rewritable's SRCU read-side critical
 * section: wait for them, so none still runs its code when it is freed.
 */
static void mwait_detached(struct arg_rewriter_entry *me)
{
	synchronize_srcu(me->m->srcu);
	munpin(me);
}

static struct replacement_entry *find_attached(struct oqueue_replaceable *c)
{
	struct replacement_entry *ce;

	list_for_each_entry(ce, &replacements, node)
		if (ce->c == c)
			return ce;
	return NULL;
}

/* Has a replacement, or is in a transition. */
static bool busy(struct oqueue_replaceable *c)
{
	return c->replacement || c->swap;
}

/*
 * Keep a module's replaceable from going while another module or the
 * kernel replaces it; a module that replaces its own replaceable is
 * detached as it unloads, below.
 */
static int pin(struct replacement_entry *ce)
{
	struct module *mod = ce->c->mod;

	if (!mod || mod == ce->owner)
		return 0;
	if (!try_module_get(mod))
		return -ENODEV;
	ce->pinned = mod;
	return 0;
}

static void unpin(struct replacement_entry *ce)
{
	module_put(ce->pinned);
	ce->pinned = NULL;
}

static void log_replacement(struct replacement_entry *ce, const char *what)
{
	const char *pol = ce->policy ? ce->policy->name : NULL;

	if (ce->owner)
		pr_info("oqueue: %s %s %s%s%s\n", ce->owner->name, what,
			ce->c->name, pol ? " for policy " : "", pol ?: "");
	else
		pr_info("oqueue: %ps %s %s%s%s\n", ce->fn, what, ce->c->name,
			pol ? " for policy " : "", pol ?: "");
}

/* Attach @ce, pinned, whose replaceable has no replacement. */
static void attach_locked(struct replacement_entry *ce)
{
	struct oqueue_replaceable *c = ce->c;

	lockdep_assert_held(&replace_lock);
	c->replacement = ce->fn;
	c->owner = ce->owner;
	list_add(&ce->node, &replacements);
	ce->attached = true;
	__static_call_update(c->key, c->tramp, ce->fn);
	static_branch_enable(&c->replaced);
	log_replacement(ce, "replaces");
}
ZAPOS_WRITES(oqueue_replacements, attach_locked);

/*
 * Detach @ce; then wait_detached() before it is unpinned or freed. In a
 * transition, the switch calls the default instead, until it is removed.
 */
static void detach_locked(struct replacement_entry *ce)
{
	struct oqueue_replaceable *c = ce->c;

	lockdep_assert_held(&replace_lock);
	if (c->swap) {
		WRITE_ONCE(c->swap_old, c->dflt);
	} else {
		static_branch_disable(&c->replaced);
		__static_call_update(c->key, c->tramp, c->dflt);
	}
	log_replacement(ce, "no longer replaces");
	c->replacement = NULL;
	c->owner = NULL;
	list_del(&ce->node);
	ce->attached = false;
}
ZAPOS_WRITES(oqueue_replacements, detach_locked);

/*
 * Calls into the replacement run in its replaceable's SRCU read-side critical
 * section, and may sleep there; wait for them, so none still runs its code
 * when it is freed. Calls that start from now on go to the default, or to
 * another replacement. The built-in default is never freed.
 */
static void wait_detached(struct replacement_entry *ce)
{
	struct oqueue_replaceable *c = ce->c;

	if (ce->fn != c->dflt || c->mod)
		synchronize_srcu(c->srcu);
	unpin(ce);
}

/* ---- Refusals, and oqueue.guards_required (<linux/oqueue_guard.h>) ---- */

/* Note why @c was refused a replacement, for its metadata.yaml, and log it. */
static __printf(2, 3) void refuse_locked(struct oqueue_replaceable *c,
					 const char *fmt, ...)
{
	va_list ap;

	lockdep_assert_held(&replace_lock);
	va_start(ap, fmt);
	vsnprintf(c->last_refusal, sizeof(c->last_refusal), fmt, ap);
	va_end(ap);
	pr_warn("oqueue: refused a replacement of %s: %s\n", c->name,
		c->last_refusal);
}

/* The same, from outside replace_lock. */
static void refuse(struct oqueue_replaceable *c, const char *why)
{
	mutex_lock(&replace_lock);
	refuse_locked(c, "%s", why);
	mutex_unlock(&replace_lock);
}

/* -EBUSY if @c has a replacement or is in a transition, noting why. */
static int busy_refused(struct oqueue_replaceable *c)
{
	if (!busy(c))
		return 0;
	if (c->swap)
		refuse_locked(c, "a policy transition is installed");
	else
		refuse_locked(c, "%ps replaces it", c->replacement);
	return -EBUSY;
}

/*
 * Under oqueue.guards_required, @ce, if an eBPF replacement, is refused
 * unless its replaceable has a guard.
 */
static int guard_required_locked(struct replacement_entry *ce)
{
	if (!READ_ONCE(oqueue_guards_required) || !ce->bpf ||
	    READ_ONCE(ce->c->guards))
		return 0;
	refuse_locked(ce->c, "it has no guard (guards_required)");
	return -EPERM;
}

/*
 * Under oqueue.guards_required, @p does not warm up or activate unless a
 * guard of its name or of every policy is installed, and each of its
 * eBPF replacements' replaceables has a guard. The reason is shown in
 * "policies".
 */
static int policy_guards_required_locked(struct oqueue_policy *p)
{
	struct replacement_entry *ce;

	lockdep_assert_held(&replace_lock);
	if (!READ_ONCE(oqueue_guards_required))
		return 0;
	if (!oqueue_policy_guard_count(p->name)) {
		snprintf(p->revoked, sizeof(p->revoked),
			 "refused: no guard of its name or of \"%s\" (guards_required)",
			 OQUEUE_GUARD_ANY_POLICY);
		pr_warn("oqueue: policy %s %s\n", p->name, p->revoked);
		return -EPERM;
	}
	list_for_each_entry(ce, &p->members, member) {
		if (guard_required_locked(ce)) {
			snprintf(p->revoked, sizeof(p->revoked),
				 "refused: %s has no guard (guards_required)",
				 ce->c->name);
			pr_warn("oqueue: policy %s %s\n", p->name, p->revoked);
			return -EPERM;
		}
	}
	return 0;
}

/* ---- Replacements of no policy ---- */

static int attach_replacement(struct oqueue_replaceable *c, void *fn,
			      struct module *owner, struct oqueue_kfuncs *kf,
			      bool bpf)
{
	struct replacement_entry *ce;
	int err;

	err = zapos_replaceable_allowed(c, fn);
	if (err) {
		refuse(c, "it reaches state a policy may not write (see dmesg)");
		goto out_kf;
	}
	err = -ENOMEM;
	ce = kzalloc(sizeof(*ce), GFP_KERNEL);
	if (!ce)
		goto out_kf;
	ce->c = c;
	ce->fn = fn;
	ce->owner = owner;
	ce->kfuncs = kf;
	ce->bpf = bpf;
	INIT_LIST_HEAD(&ce->member);
	oqueue_reset_gate_enter();
	mutex_lock(&replace_lock);
	err = busy_refused(c) ?: guard_required_locked(ce) ?: pin(ce);
	if (!err)
		attach_locked(ce);
	mutex_unlock(&replace_lock);
	oqueue_reset_gate_exit();
	if (err)
		free_replacement(ce);
	return err;
out_kf:
	kfree(kf);
	return err;
}

/* An eBPF program's. */
int __oqueue_attach_replacement_kf(struct oqueue_replaceable *c, void *fn,
				struct module *owner, struct oqueue_kfuncs *kf)
{
	return attach_replacement(c, fn, owner, kf, true);
}

int __oqueue_attach_replacement(struct oqueue_replaceable *c, void *fn,
			     struct module *owner)
{
	return attach_replacement(c, fn, owner, NULL, false);
}
EXPORT_SYMBOL_GPL(__oqueue_attach_replacement);

void __oqueue_detach_replacement(struct oqueue_replaceable *c, void *fn)
{
	struct replacement_entry *ce;
	u64 t0 = ktime_get_mono_fast_ns();

	mutex_lock(&replace_lock);
	ce = find_attached(c);
	if (ce && ce->fn == fn && !ce->policy) {
		detach_locked(ce);
		mutex_unlock(&replace_lock);
		wait_detached(ce);
		note_replacement(ce);
		free_replacement(ce);
		oqueue_reset_request("replacement-detached", c->name, t0,
				     ktime_get_mono_fast_ns());
		return;
	}
	/* Revoked by a guard: already detached and unpinned. */
	list_for_each_entry(ce, &revoked, node) {
		if (ce->c == c && ce->fn == fn) {
			list_del(&ce->node);
			mutex_unlock(&replace_lock);
			free_replacement(ce);
			return;
		}
	}
	mutex_unlock(&replace_lock);
	WARN(1, "oqueue: %ps does not replace %s\n", fn, c->name);
}
EXPORT_SYMBOL_GPL(__oqueue_detach_replacement);
ZAPOS_WRITES(oqueue_revoked, __oqueue_detach_replacement);

int __oqueue_replace_replacement_kf(struct oqueue_replaceable *c, void *old,
				 void *fn, struct oqueue_kfuncs *kf)
{
	struct replacement_entry *ce;
	int err = 0;

	mutex_lock(&replace_lock);
	ce = find_attached(c);
	if (!ce || ce->fn != old || ce->policy) {
		err = -EBUSY;
		goto out;
	}
	/*
	 * No reset comes between them, so the reset after @fn is thrown out
	 * recovers what the kfuncs of either could have written.
	 */
	err = oqueue_kfuncs_merge(&ce->kfuncs, kf);
	if (err)
		goto out;
	/*
	 * The branch stays enabled: each call goes to @old or to @fn,
	 * never to the default. Then wait for the calls still in @old.
	 */
	ce->fn = fn;
	c->replacement = fn;
	__static_call_update(c->key, c->tramp, fn);
	pr_info("oqueue: %ps replaces %ps as replacement of %s\n", fn, old,
		c->name);
	synchronize_srcu(c->srcu);
out:
	mutex_unlock(&replace_lock);
	kfree(kf);
	return err;
}

int __oqueue_replace_replacement(struct oqueue_replaceable *c, void *old,
			      void *fn)
{
	return __oqueue_replace_replacement_kf(c, old, fn, NULL);
}
EXPORT_SYMBOL_GPL(__oqueue_replace_replacement);

/* ---- Arg-rewriters of no policy ---- */

int __oqueue_attach_arg_rewriter_kf(struct oqueue_arg_rewritable *m, void *fn,
				    struct module *owner,
				    struct oqueue_kfuncs *kf)
{
	struct arg_rewriter_entry *me;
	int err;

	err = zapos_arg_rewriter_allowed(m, fn);
	if (err) {
		kfree(kf);
		return err;
	}
	me = kzalloc(sizeof(*me), GFP_KERNEL);
	if (!me) {
		kfree(kf);
		return -ENOMEM;
	}
	me->m = m;
	me->fn = fn;
	me->owner = owner;
	me->kfuncs = kf;
	INIT_LIST_HEAD(&me->member);
	oqueue_reset_gate_enter();
	mutex_lock(&replace_lock);
	err = mbusy(m) ? -EBUSY : mpin(me);
	if (!err)
		mattach_locked(me);
	mutex_unlock(&replace_lock);
	oqueue_reset_gate_exit();
	if (err)
		free_arg_rewriter(me);
	return err;
}

int __oqueue_attach_arg_rewriter(struct oqueue_arg_rewritable *m, void *fn,
			    struct module *owner)
{
	return __oqueue_attach_arg_rewriter_kf(m, fn, owner, NULL);
}
EXPORT_SYMBOL_GPL(__oqueue_attach_arg_rewriter);

void __oqueue_detach_arg_rewriter(struct oqueue_arg_rewritable *m, void *fn)
{
	struct arg_rewriter_entry *me;
	u64 t0 = ktime_get_mono_fast_ns();

	mutex_lock(&replace_lock);
	me = find_arg_rewriter(m);
	if (me && me->fn == fn && !me->policy) {
		mdetach_locked(me);
		mutex_unlock(&replace_lock);
		mwait_detached(me);
		note_arg_rewriter(me);
		free_arg_rewriter(me);
		oqueue_reset_request("arg-rewriter-detached", m->name, t0,
				     ktime_get_mono_fast_ns());
		return;
	}
	/* Revoked by the guard: already detached and unpinned. */
	list_for_each_entry(me, &revoked_arg_rewriters, node) {
		if (me->m == m && me->fn == fn) {
			list_del(&me->node);
			mutex_unlock(&replace_lock);
			free_arg_rewriter(me);
			return;
		}
	}
	mutex_unlock(&replace_lock);
	WARN(1, "oqueue: %ps does not rewrite %s\n", fn, m->name);
}
EXPORT_SYMBOL_GPL(__oqueue_detach_arg_rewriter);
ZAPOS_WRITES(oqueue_revoked_arg_rewriters, __oqueue_detach_arg_rewriter);

/* ---- Policies ---- */

struct oqueue_policy *oqueue_policy_create(const char *name,
					   struct module *owner)
{
	struct oqueue_policy *p;

	p = kzalloc(sizeof(*p), GFP_KERNEL);
	if (!p)
		return ERR_PTR(-ENOMEM);
	if (strscpy(p->name, name) < 0) {
		kfree(p);
		return ERR_PTR(-ENAMETOOLONG);
	}
	/* The name of the guards of every policy. */
	if (!strcmp(name, OQUEUE_GUARD_ANY_POLICY)) {
		kfree(p);
		return ERR_PTR(-EINVAL);
	}
	p->owner = owner;
	INIT_LIST_HEAD(&p->members);
	INIT_LIST_HEAD(&p->rw_members);
	mutex_lock(&replace_lock);
	list_add_tail(&p->node, &policies);
	mutex_unlock(&replace_lock);
	return p;
}
EXPORT_SYMBOL_GPL(oqueue_policy_create);
ZAPOS_WRITES(oqueue_policies, oqueue_policy_create);

static void end_locked(struct oqueue_transition *t);
static void deactivate_locked(struct oqueue_policy *p);
static void throw_out_locked(struct oqueue_policy *p, const char *why, u64 t);

/*
 * @p was active and is not any more, and its replacements are detached: give
 * back what it holds. A failure is logged; the policy is gone anyway.
 */
static void released_locked(struct oqueue_policy *p)
{
	int err;

	lockdep_assert_held(&replace_lock);
	if (!p->st || !p->st->export)
		return;
	err = p->st->export(p, p->st_data);
	if (err)
		pr_err("oqueue: policy %s: export failed: %d\n", p->name, err);
}

/* @p has just become active: let it take what it keeps, or revoke it. */
static void activated_locked(struct oqueue_policy *p)
{
	int err;

	lockdep_assert_held(&replace_lock);
	if (!p->st || !p->st->import)
		return;
	err = p->st->import(p, p->st_data);
	if (!err)
		return;
	snprintf(p->revoked, sizeof(p->revoked), "import failed: %d", err);
	pr_warn("oqueue: policy %s revoked: %s\n", p->name, p->revoked);
	throw_out_locked(p, "import-failed", 0);
}

/*
 * @p was active and is not any more, and its replacements are detached: give
 * back its state. Unless it acknowledged a request to detach, it is told
 * it was forced.
 */
static void detached_locked(struct oqueue_policy *p)
{
	bool completed = p->detach_completed;

	lockdep_assert_held(&replace_lock);
	released_locked(p);
	p->detach_completed = false;
	if (p->detach_fn && !completed)
		p->detach_fn(p, OQUEUE_DETACH_FORCED, p->detach_data);
}

/*
 * Take active @p's members off: every function it replaced goes back to
 * its default, its arg-rewriters are removed, and it is inactive. Calls
 * already in its code may still run: deactivate_drain_locked() waits for
 * them.
 */
static void deactivate_off_locked(struct oqueue_policy *p)
{
	struct replacement_entry *ce;
	struct arg_rewriter_entry *me;

	lockdep_assert_held(&replace_lock);
	if (!p->active)
		return;
	list_for_each_entry(ce, &p->members, member) {
		ce->stale = ce->attached;
		if (ce->attached)
			detach_locked(ce);
	}
	list_for_each_entry(me, &p->rw_members, member) {
		me->stale = me->attached;
		if (me->attached)
			mdetach_locked(me);
	}
	p->active = false;
	oqueue_policy_observers_detach(p);
}

/*
 * After deactivate_off_locked(@p), which began at @t0: wait for the calls
 * still in its code (as long as they take: a replacement may sleep), and
 * give back its state; then the defaults' state is reset, from a workqueue
 * (oqueue_reset_request()).
 */
static void deactivate_drain_locked(struct oqueue_policy *p, u64 t0)
{
	struct replacement_entry *ce;
	struct arg_rewriter_entry *me;
	u64 quiesced;

	lockdep_assert_held(&replace_lock);
	list_for_each_entry(ce, &p->members, member) {
		if (ce->stale) {
			ce->stale = false;
			wait_detached(ce);
		}
	}
	list_for_each_entry(me, &p->rw_members, member) {
		if (me->stale) {
			me->stale = false;
			mwait_detached(me);
		}
	}
	quiesced = ktime_get_mono_fast_ns();
	detached_locked(p);
	/* What its programs could have written is what the reset recovers. */
	list_for_each_entry(ce, &p->members, member)
		note_replacement(ce);
	list_for_each_entry(me, &p->rw_members, member)
		note_arg_rewriter(me);
	oqueue_kfuncs_note(p->kfuncs);
	oqueue_reset_request(p->throw_why ?: "deactivated", p->name,
			     p->throw_ns ?: t0, quiesced);
	p->throw_why = NULL;
	p->throw_ns = 0;
}

/* Both: detach every member of active @p, then drain and release it. */
static void deactivate_members_locked(struct oqueue_policy *p)
{
	u64 t0 = ktime_get_mono_fast_ns();

	if (!p->active)
		return;
	deactivate_off_locked(p);
	deactivate_drain_locked(p, t0);
}

/*
 * Throw out @p for @why, which began at @t (0: now), unless an operator's
 * detach of it began earlier.
 */
static void throw_out_locked(struct oqueue_policy *p, const char *why, u64 t)
{
	lockdep_assert_held(&replace_lock);
	if (p->active) {
		p->throw_why = why;
		if (!p->throw_ns)
			p->throw_ns = t;
	}
	deactivate_locked(p);
}

static void deactivate_locked(struct oqueue_policy *p)
{
	lockdep_assert_held(&replace_lock);
	/* Aborts it, if it has not committed. */
	if (p->trans)
		end_locked(p->trans);
	deactivate_members_locked(p);
}

void oqueue_policy_destroy(struct oqueue_policy *p)
{
	struct replacement_entry *ce, *tmp;
	struct arg_rewriter_entry *me, *mtmp;

	mutex_lock(&replace_lock);
	throw_out_locked(p, "destroyed", 0);
	list_for_each_entry_safe(ce, tmp, &p->members, member) {
		list_del(&ce->member);
		free_replacement(ce);
	}
	list_for_each_entry_safe(me, mtmp, &p->rw_members, member) {
		list_del(&me->member);
		free_arg_rewriter(me);
	}
	list_del(&p->node);
	mutex_unlock(&replace_lock);
	oqueue_policy_observers_release(p);
	kfree(p->kfuncs);
	kfree(p);
}
EXPORT_SYMBOL_GPL(oqueue_policy_destroy);
ZAPOS_WRITES(oqueue_policies, oqueue_policy_destroy);
ZAPOS_WRITES(oqueue_policy_members, oqueue_policy_destroy);
ZAPOS_WRITES(oqueue_policy_rw_members, oqueue_policy_destroy);

int oqueue_policy_add_kfuncs(struct oqueue_policy *p, struct oqueue_kfuncs *kf)
{
	int err;

	mutex_lock(&replace_lock);
	err = oqueue_kfuncs_merge(&p->kfuncs, kf);
	mutex_unlock(&replace_lock);
	kfree(kf);
	return err;
}

/* @p is the new policy of a transition that has not settled. */
static bool warming_locked(struct oqueue_policy *p)
{
	return p->trans && p->trans->p == p;
}

static int policy_add(struct oqueue_policy *p, struct oqueue_replaceable *c,
		      void *fn, struct oqueue_kfuncs *kf, bool bpf)
{
	struct replacement_entry *ce, *m;
	int err = 0;

	err = zapos_replaceable_allowed(c, fn);
	if (err) {
		refuse(c, "it reaches state a policy may not write (see dmesg)");
		goto out_kf;
	}
	err = -ENOMEM;
	ce = kzalloc(sizeof(*ce), GFP_KERNEL);
	if (!ce)
		goto out_kf;
	err = 0;
	ce->c = c;
	ce->fn = fn;
	ce->owner = p->owner;
	ce->policy = p;
	ce->kfuncs = kf;
	ce->bpf = bpf;
	oqueue_reset_gate_enter();
	mutex_lock(&replace_lock);
	list_for_each_entry(m, &p->members, member) {
		if (m->c == c) {
			err = -EEXIST;
			goto out;
		}
	}
	/* Its replaceables are fixed while it warms up. */
	if (warming_locked(p)) {
		err = -EBUSY;
		goto out;
	}
	if (p->active) {
		err = busy_refused(c) ?: guard_required_locked(ce) ?: pin(ce);
		if (err)
			goto out;
		attach_locked(ce);
	}
	list_add_tail(&ce->member, &p->members);
out:
	mutex_unlock(&replace_lock);
	oqueue_reset_gate_exit();
	if (err)
		free_replacement(ce);
	return err;
out_kf:
	kfree(kf);
	return err;
}
ZAPOS_WRITES(oqueue_policy_members, policy_add);

/* An eBPF program's. */
int __oqueue_policy_add_kf(struct oqueue_policy *p, struct oqueue_replaceable *c,
			   void *fn, struct oqueue_kfuncs *kf)
{
	return policy_add(p, c, fn, kf, true);
}

int __oqueue_policy_add(struct oqueue_policy *p, struct oqueue_replaceable *c,
			void *fn)
{
	return policy_add(p, c, fn, NULL, false);
}
EXPORT_SYMBOL_GPL(__oqueue_policy_add);

void __oqueue_policy_remove(struct oqueue_policy *p,
			    struct oqueue_replaceable *c, void *fn)
{
	struct replacement_entry *ce;
	u64 t0 = ktime_get_mono_fast_ns();

	mutex_lock(&replace_lock);
	list_for_each_entry(ce, &p->members, member) {
		if (ce->c != c || ce->fn != fn)
			continue;
		list_del(&ce->member);
		if (ce->attached) {
			detach_locked(ce);
			wait_detached(ce);
			/* Part of an active policy goes: its state, too. */
			note_replacement(ce);
			oqueue_reset_request("member-removed", c->name, t0,
					     ktime_get_mono_fast_ns());
		} else if (warming_locked(p)) {
			/* Its switch calls the default once it commits. */
			WRITE_ONCE(c->swap_new, c->dflt);
			synchronize_srcu(c->srcu);
			unpin(ce);
		}
		mutex_unlock(&replace_lock);
		free_replacement(ce);
		return;
	}
	/* Gone with its replaceable's module. */
	mutex_unlock(&replace_lock);
}
EXPORT_SYMBOL_GPL(__oqueue_policy_remove);
ZAPOS_WRITES(oqueue_policy_members, __oqueue_policy_remove);

int __oqueue_policy_add_arg_rewriter_kf(struct oqueue_policy *p,
					struct oqueue_arg_rewritable *m,
					void *fn, struct oqueue_kfuncs *kf)
{
	struct arg_rewriter_entry *me, *x;
	int err;

	err = zapos_arg_rewriter_allowed(m, fn);
	if (err) {
		kfree(kf);
		return err;
	}
	me = kzalloc(sizeof(*me), GFP_KERNEL);
	if (!me) {
		kfree(kf);
		return -ENOMEM;
	}
	me->m = m;
	me->fn = fn;
	me->owner = p->owner;
	me->policy = p;
	me->kfuncs = kf;
	oqueue_reset_gate_enter();
	mutex_lock(&replace_lock);
	list_for_each_entry(x, &p->rw_members, member) {
		if (x->m == m) {
			err = -EEXIST;
			goto out;
		}
	}
	/* Its members are fixed while it warms up. */
	if (warming_locked(p)) {
		err = -EBUSY;
		goto out;
	}
	if (p->active) {
		err = mbusy(m) ? -EBUSY : mpin(me);
		if (err)
			goto out;
		mattach_locked(me);
	}
	list_add_tail(&me->member, &p->rw_members);
out:
	mutex_unlock(&replace_lock);
	oqueue_reset_gate_exit();
	if (err)
		free_arg_rewriter(me);
	return err;
}
ZAPOS_WRITES(oqueue_policy_rw_members, __oqueue_policy_add_arg_rewriter_kf);

int __oqueue_policy_add_arg_rewriter(struct oqueue_policy *p,
				struct oqueue_arg_rewritable *m, void *fn)
{
	return __oqueue_policy_add_arg_rewriter_kf(p, m, fn, NULL);
}
EXPORT_SYMBOL_GPL(__oqueue_policy_add_arg_rewriter);

void __oqueue_policy_remove_arg_rewriter(struct oqueue_policy *p,
				    struct oqueue_arg_rewritable *m, void *fn)
{
	struct arg_rewriter_entry *me;
	u64 t0 = ktime_get_mono_fast_ns();

	mutex_lock(&replace_lock);
	list_for_each_entry(me, &p->rw_members, member) {
		if (me->m != m || me->fn != fn)
			continue;
		list_del(&me->member);
		if (me->attached) {
			mdetach_locked(me);
			mwait_detached(me);
			/* Part of an active policy goes: its state, too. */
			note_arg_rewriter(me);
			oqueue_reset_request("member-removed", m->name, t0,
					     ktime_get_mono_fast_ns());
		} else if (warming_locked(p)) {
			/* Its switch calls no arg-rewriter once it commits. */
			WRITE_ONCE(m->swap_new, NULL);
			synchronize_srcu(m->srcu);
			munpin(me);
		}
		mutex_unlock(&replace_lock);
		free_arg_rewriter(me);
		return;
	}
	/* Gone with its arg-rewritable's module. */
	mutex_unlock(&replace_lock);
}
EXPORT_SYMBOL_GPL(__oqueue_policy_remove_arg_rewriter);
ZAPOS_WRITES(oqueue_policy_rw_members, __oqueue_policy_remove_arg_rewriter);

/* ---- Revoking arg-rewriters ---- */

static LLIST_HEAD(mrevoke_list);
ZAPOS_PROTECTED_VAR(oqueue_mrevoke_list, mrevoke_list, ZAPOS_ORDER_FREE);

/*
 * The guard rejected what @me did: its policy goes, if it has one, with
 * its other members; else it is detached.
 */
static void mrevoke_locked(struct arg_rewriter_entry *me)
{
	struct oqueue_arg_rewritable *m = me->m;
	struct oqueue_policy *p = me->policy;

	lockdep_assert_held(&replace_lock);
	if (p) {
		snprintf(p->revoked, sizeof(p->revoked),
			 "guard of the arg-rewriters of %s rejected %ps", m->name,
			 me->fn);
		pr_warn("oqueue: policy %s revoked: %s\n", p->name,
			p->revoked);
		/* The policy warming up to take over from it stops, too. */
		if (p->trans && p->trans->p != p)
			snprintf(p->trans->p->revoked,
				 sizeof(p->trans->p->revoked),
				 "warmed up to take over from %s, which was revoked",
				 p->name);
		throw_out_locked(p, "arg_rewriter_guard", READ_ONCE(m->revoke_start_ns));
		return;
	}
	pr_warn("oqueue: %ps revoked: the guard of %s rejected its rewrite\n",
		me->fn, m->name);
	mdetach_locked(me);
	mwait_detached(me);
	list_add(&me->node, &revoked_arg_rewriters);
	note_arg_rewriter(me);
	oqueue_reset_request("arg-rewriter-guard", m->name,
			     READ_ONCE(m->revoke_start_ns),
			     ktime_get_mono_fast_ns());
}
ZAPOS_WRITES(oqueue_revoked_arg_rewriters, mrevoke_locked);

static void mrevoke_workfn(struct work_struct *work)
{
	struct oqueue_arg_rewritable *m, *tmp;
	struct llist_node *list = llist_del_all(&mrevoke_list);

	llist_for_each_entry_safe(m, tmp, list, revoke_node) {
		struct arg_rewriter_entry *me;

		mutex_lock(&replace_lock);
		/*
		 * Rejections from now on queue it again; the arg-rewriter they
		 * reject will not be the one revoked here.
		 */
		clear_bit(0, &m->revoke_pending);
		me = find_arg_rewriter(m);
		if (me && me->fn == READ_ONCE(m->rejected)) {
			mrevoke_locked(me);
			m->revocations++;
		}
		mutex_unlock(&replace_lock);
	}
}
ZAPOS_WRITES(oqueue_mrevoke_list, mrevoke_workfn);
static DECLARE_WORK(mrevoke_work, mrevoke_workfn);

static void mrevoke_irq_work(struct irq_work *iw)
{
	schedule_work(&mrevoke_work);
	/* A policy asked to detach is revoked, not waited for. */
	wake_up_all(&detach_wq);
}
static struct irq_work mrevoke_iw = IRQ_WORK_INIT(mrevoke_irq_work);

/*
 * A guard rejected what the arg-rewriter @fn did to @m's arguments. Any context,
 * including NMI: the revoking is done by a work item. @fn is still running
 * in the arg-rewritable's read-side critical section, so it is not freed.
 */
void notrace __oqueue_arg_rewrite_rejected(struct oqueue_arg_rewritable *m, void *fn)
{
	atomic_long_inc(&m->rejections);
	WRITE_ONCE(m->rejected, fn);
	if (test_and_set_bit(0, &m->revoke_pending))
		return;
	WRITE_ONCE(m->revoke_start_ns, ktime_get_mono_fast_ns());
	llist_add(&m->revoke_node, &mrevoke_list);
	irq_work_queue(&mrevoke_iw);
}
EXPORT_SYMBOL_GPL(__oqueue_arg_rewrite_rejected);
ZAPOS_WRITES(oqueue_mrevoke_list, __oqueue_arg_rewrite_rejected);

/* Pin every member of @p, or none. */
static int pin_members(struct oqueue_policy *p)
{
	struct replacement_entry *ce, *cf;
	struct arg_rewriter_entry *me, *mf;
	int err;

	list_for_each_entry(ce, &p->members, member) {
		err = pin(ce);
		if (err) {
			list_for_each_entry(cf, &p->members, member) {
				if (cf == ce)
					break;
				unpin(cf);
			}
			return err;
		}
	}
	list_for_each_entry(me, &p->rw_members, member) {
		err = mpin(me);
		if (err) {
			list_for_each_entry(cf, &p->members, member)
				unpin(cf);
			list_for_each_entry(mf, &p->rw_members, member) {
				if (mf == me)
					break;
				munpin(mf);
			}
			return err;
		}
	}
	return 0;
}

static void unpin_members(struct oqueue_policy *p)
{
	struct replacement_entry *ce;
	struct arg_rewriter_entry *me;

	list_for_each_entry(ce, &p->members, member)
		unpin(ce);
	list_for_each_entry(me, &p->rw_members, member)
		munpin(me);
}

int oqueue_policy_activate(struct oqueue_policy *p)
{
	struct replacement_entry *ce;
	struct arg_rewriter_entry *me;
	int err = 0;

	oqueue_reset_gate_enter();
	mutex_lock(&replace_lock);
	if (p->active || p->trans) {
		err = p->active ? -EALREADY : -EBUSY;
		goto out;
	}
	list_for_each_entry(ce, &p->members, member) {
		if (busy_refused(ce->c)) {
			snprintf(p->revoked, sizeof(p->revoked),
				 "refused: %s", ce->c->last_refusal);
			err = -EBUSY;
			goto out;
		}
	}
	list_for_each_entry(me, &p->rw_members, member) {
		if (mbusy(me->m)) {
			snprintf(p->revoked, sizeof(p->revoked),
				 "refused: arg-rewritable %s is busy",
				 me->m->name);
			err = -EBUSY;
			goto out;
		}
	}
	err = policy_guards_required_locked(p);
	if (err)
		goto out;
	err = pin_members(p);
	if (err)
		goto out;
	err = oqueue_policy_observers_attach(p);
	if (err) {
		unpin_members(p);
		goto out;
	}
	list_for_each_entry(ce, &p->members, member)
		attach_locked(ce);
	list_for_each_entry(me, &p->rw_members, member)
		mattach_locked(me);
	p->active = true;
	p->revoked[0] = '\0';
	p->aborted = false;
	pr_info("oqueue: policy %s active\n", p->name);
	/* Revoked, if its import() fails. */
	activated_locked(p);
	if (!p->active)
		err = -EPROTO;
out:
	mutex_unlock(&replace_lock);
	oqueue_reset_gate_exit();
	return err;
}
EXPORT_SYMBOL_GPL(oqueue_policy_activate);

bool oqueue_policy_active(struct oqueue_policy *p)
{
	bool active;

	mutex_lock(&replace_lock);
	active = p->active;
	mutex_unlock(&replace_lock);
	return active;
}
EXPORT_SYMBOL_GPL(oqueue_policy_active);

/* @c has a replacement, or a transition's switch. */
bool oqueue_is_replaced(struct oqueue_replaceable *c)
{
	bool ret;

	mutex_lock(&replace_lock);
	ret = busy(c);
	mutex_unlock(&replace_lock);
	return ret;
}

void oqueue_policy_deactivate(struct oqueue_policy *p)
{
	mutex_lock(&replace_lock);
	if (p->active)
		pr_info("oqueue: policy %s inactive\n", p->name);
	throw_out_locked(p, "unregistered", 0);
	mutex_unlock(&replace_lock);
}
EXPORT_SYMBOL_GPL(oqueue_policy_deactivate);

static struct replacement_entry *member_of(struct oqueue_policy *p,
					struct oqueue_replaceable *c)
{
	struct replacement_entry *ce;

	if (!p)
		return NULL;
	list_for_each_entry(ce, &p->members, member)
		if (ce->c == c)
			return ce;
	return NULL;
}

/* ---- Transitions ---- */

/*
 * Route @c through its switch, which calls @a's replacement, or the default,
 * until @t commits, and @m's, or the default, after. Until then, @c
 * behaves as it did.
 */
static void swap_install(struct oqueue_transition *t,
			 struct oqueue_replaceable *c, struct replacement_entry *a,
			 struct replacement_entry *m)
{
	WRITE_ONCE(c->swap_old, a ? a->fn : c->dflt);
	WRITE_ONCE(c->swap_new, m ? m->fn : c->dflt);
	WRITE_ONCE(c->swap, &t->sw);
	/* Patching the static call orders the stores above before it. */
	__static_call_update(c->key, c->tramp, c->switch_fn);
	static_branch_enable(&c->replaced);
	t->cs[t->nr++] = c;
}

/* Wait for calls still in @c's switch, and remove it. */
static void swap_remove(struct oqueue_replaceable *c)
{
	synchronize_srcu(c->srcu);
	WRITE_ONCE(c->swap, NULL);
	c->swap_old = c->swap_new = NULL;
}

static bool switched(struct oqueue_transition *t, struct oqueue_replaceable *c)
{
	for (unsigned int i = 0; i < t->nr; i++)
		if (t->cs[i] == c)
			return true;
	return false;
}

static struct arg_rewriter_entry *mmember_of(struct oqueue_policy *p,
					struct oqueue_arg_rewritable *m)
{
	struct arg_rewriter_entry *me;

	if (!p)
		return NULL;
	list_for_each_entry(me, &p->rw_members, member)
		if (me->m == m)
			return me;
	return NULL;
}

/*
 * Route @m's runner through @t, which calls @a's arg-rewriter, or none, until
 * @t commits, and @e's, or none, after. Until then, @m behaves as it did.
 */
static void mswap_install(struct oqueue_transition *t,
			  struct oqueue_arg_rewritable *m, struct arg_rewriter_entry *a,
			  struct arg_rewriter_entry *e)
{
	WRITE_ONCE(m->swap_old, a ? a->fn : NULL);
	WRITE_ONCE(m->swap_new, e ? e->fn : NULL);
	/* The runner reads the above after this, with an acquire. */
	smp_store_release(&m->swap, &t->sw);
	static_branch_enable(&m->rewritten);
	t->ms[t->nms++] = m;
}

/*
 * Remove @m's switch, with the arg-rewriter it should call now in @m->arg-rewriter.
 * The runner may still be in the switch: take it out, then wait for those
 * that read it, so none is left when the transition is freed.
 */
static void mswap_remove(struct oqueue_arg_rewritable *m)
{
	smp_store_release(&m->swap, NULL);
	synchronize_srcu(m->srcu);
	m->swap_old = m->swap_new = NULL;
	if (!m->arg_rewriter)
		static_branch_disable(&m->rewritten);
}

static void free_transition(struct oqueue_transition *t)
{
	oqueue_epoch_destroy(&t->sw);
	kfree(t->cs);
	kfree(t->ms);
	kfree(t);
}

/*
 * Free @t, which has ended and whose switches are removed, unless a queued
 * proposal holds it: the proposal work frees it then. Proposals read the
 * switches under RCU: once they are done, the bit is settled and none
 * still looks at @t.
 */
static void put_transition(struct oqueue_transition *t)
{
	synchronize_rcu();
	if (!test_bit(0, &t->proposed))
		free_transition(t);
}

static int warmup_locked(struct oqueue_policy *old, struct oqueue_policy *p)
{
	struct oqueue_transition *t;
	struct replacement_entry *ce, *a;
	struct arg_rewriter_entry *me, *ma;
	unsigned int n = 0, nm = 0;
	int err;

	lockdep_assert_held(&replace_lock);
	if (old == p || p->active || p->trans ||
	    (old && (!old->active || old->trans)))
		return -EINVAL;
	/* Every replaceable of @p is free, or @old's. */
	list_for_each_entry(ce, &p->members, member) {
		struct oqueue_replaceable *c = ce->c;

		a = c->replacement ? find_attached(c) : NULL;
		if (c->swap || (c->replacement && (!old || !a || a->policy != old))) {
			busy_refused(c);
			snprintf(p->revoked, sizeof(p->revoked), "refused: %s",
				 c->last_refusal);
			return -EBUSY;
		}
		n++;
	}
	if (old)
		list_for_each_entry(a, &old->members, member)
			if (a->attached && !member_of(p, a->c))
				n++;
	/* And so is every arg-rewritable of its arg-rewriters. */
	list_for_each_entry(me, &p->rw_members, member) {
		struct oqueue_arg_rewritable *m = me->m;

		ma = m->arg_rewriter ? find_arg_rewriter(m) : NULL;
		if (m->swap || (m->arg_rewriter && (!old || !ma || ma->policy != old))) {
			snprintf(p->revoked, sizeof(p->revoked),
				 "refused: arg-rewritable %s is busy", m->name);
			return -EBUSY;
		}
		nm++;
	}
	err = policy_guards_required_locked(p);
	if (err)
		return err;
	if (old)
		list_for_each_entry(ma, &old->rw_members, member)
			if (ma->attached && !mmember_of(p, ma->m))
				nm++;
	t = kzalloc(sizeof(*t), GFP_KERNEL);
	if (!t)
		return -ENOMEM;
	t->cs = kcalloc(max(n, 1U), sizeof(*t->cs), GFP_KERNEL);
	t->ms = kcalloc(max(nm, 1U), sizeof(*t->ms), GFP_KERNEL);
	if (!t->cs || !t->ms) {
		kfree(t->cs);
		kfree(t->ms);
		kfree(t);
		return -ENOMEM;
	}
	err = oqueue_epoch_init(&t->sw);
	if (err) {
		free_transition(t);
		return err;
	}
	err = pin_members(p);
	if (err) {
		free_transition(t);
		return err;
	}
	t->sw.state = OQUEUE_SWAP_WARMUP;
	t->old = old;
	t->p = p;
	/* Passed until a commit sets it: a wait on it checks once. */
	t->deadline = jiffies;

	list_for_each_entry(ce, &p->members, member)
		swap_install(t, ce->c, find_attached(ce->c), ce);
	if (old)
		list_for_each_entry(a, &old->members, member)
			if (a->attached && !member_of(p, a->c))
				swap_install(t, a->c, a, NULL);
	list_for_each_entry(me, &p->rw_members, member)
		mswap_install(t, me->m, find_arg_rewriter(me->m), me);
	if (old)
		list_for_each_entry(ma, &old->rw_members, member)
			if (ma->attached && !mmember_of(p, ma->m))
				mswap_install(t, ma->m, ma, NULL);
	/*
	 * Calls that reached the old replacements straight through the static
	 * call, or the old arg-rewriters straight from their runner, are not
	 * counted by the epoch: wait for them now, before anything can
	 * propose. Expedited: the same full grace period, but without the
	 * delays a busy SRCU would otherwise add.
	 */
	for (unsigned int i = 0; i < t->nr; i++)
		synchronize_srcu_expedited(t->cs[i]->srcu);
	for (unsigned int i = 0; i < t->nms; i++)
		synchronize_srcu_expedited(t->ms[i]->srcu);
	/*
	 * Only now can it propose: every replaceable and arg-rewritable either
	 * policy has a member of already goes through its switch.
	 */
	p->trans = t;
	if (old)
		old->trans = t;
	p->revoked[0] = '\0';
	p->aborted = false;
	pr_info("oqueue: policy %s warms up to take over from %s\n", p->name,
		old ? old->name : "the defaults");
	/* WARMUP: it observes before it decides. */
	err = oqueue_policy_observers_attach(p);
	if (err) {
		end_locked(t);
		return err;
	}
	return 0;
}

/* Back to the old policy, or the defaults; free @t after. */
static void abort_locked(struct oqueue_transition *t)
{
	struct replacement_entry *a;

	lockdep_assert_held(&replace_lock);
	for (unsigned int i = 0; i < t->nr; i++) {
		struct oqueue_replaceable *c = t->cs[i];

		a = find_attached(c);
		if (a) {
			__static_call_update(c->key, c->tramp, a->fn);
		} else {
			__static_call_update(c->key, c->tramp, c->dflt);
			static_branch_disable(&c->replaced);
		}
	}
	for (unsigned int i = 0; i < t->nr; i++)
		swap_remove(t->cs[i]);
	for (unsigned int i = 0; i < t->nms; i++)
		mswap_remove(t->ms[i]);
	unpin_members(t->p);
	t->p->trans = NULL;
	if (t->old)
		t->old->trans = NULL;
	t->ended = true;
	pr_info("oqueue: policy %s stops warming up\n", t->p->name);
	oqueue_policy_observers_detach(t->p);
}

/*
 * After @t committed: point each replaceable at the new policy's replacement,
 * or detach it, deactivate the old policy, wait for calls still in
 * switches or in its replacements, and hand the state over: the old policy's
 * export(), then the new one's import().
 */
static void settle_locked(struct oqueue_transition *t)
{
	struct oqueue_policy *old = t->old, *p = t->p;
	struct replacement_entry *a, *m;
	struct arg_rewriter_entry *ma, *mm;

	lockdep_assert_held(&replace_lock);
	/*
	 * Every CPU on the new side, and no call left in the old policy's
	 * replacements, before they are detached: for what is left of the
	 * commit's budget. Old-side calls still running then are waited for
	 * by the SRCU waits below, however long they take; the commit has
	 * decided already.
	 */
	if (oqueue_epoch_wait(&t->sw, t->deadline)) {
		tstats.cutover_timeouts++;
		pr_warn("oqueue: policy %s: CPUs still on the old side %u ms after the commit began\n",
			p->name, OQUEUE_POLICY_TIMEOUT_MS);
	}
	/* Revoked by the commit: its members are detached already. */
	if (old && !old->active) {
		old->trans = NULL;
		old = NULL;
	}
	if (old)
		list_for_each_entry(a, &old->members, member)
			a->stale = false;
	if (old)
		list_for_each_entry(ma, &old->rw_members, member)
			ma->stale = false;
	for (unsigned int i = 0; i < t->nr; i++) {
		struct oqueue_replaceable *c = t->cs[i];

		a = find_attached(c);
		if (a) {
			log_replacement(a, "no longer replaces");
			list_del(&a->node);
			a->attached = false;
			a->stale = true;
		}
		m = member_of(p, c);
		if (m) {
			list_add(&m->node, &replacements);
			m->attached = true;
			c->replacement = m->fn;
			c->owner = m->owner;
			__static_call_update(c->key, c->tramp, m->fn);
			static_branch_enable(&c->replaced);
			log_replacement(m, "replaces");
		} else {
			c->replacement = NULL;
			c->owner = NULL;
			__static_call_update(c->key, c->tramp, c->dflt);
			static_branch_disable(&c->replaced);
		}
	}
	for (unsigned int i = 0; i < t->nms; i++) {
		struct oqueue_arg_rewritable *mu = t->ms[i];

		ma = find_arg_rewriter(mu);
		if (ma) {
			log_arg_rewriter(ma, "no longer rewrites the arguments of");
			list_del(&ma->node);
			ma->attached = false;
			ma->stale = true;
		}
		mm = mmember_of(p, mu);
		if (mm) {
			list_add(&mm->node, &arg_rewriters);
			mm->attached = true;
			mu->arg_rewriter = mm->fn;
			mu->owner = mm->owner;
			log_arg_rewriter(mm, "rewrites the arguments of");
		} else {
			mu->arg_rewriter = NULL;
			mu->owner = NULL;
		}
	}
	if (old) {
		/* Attached while @p warmed up, to replaceables it has not. */
		list_for_each_entry(a, &old->members, member) {
			if (a->attached) {
				detach_locked(a);
				a->stale = true;
			}
		}
		old->active = false;
		oqueue_policy_observers_detach(old);
		old->trans = NULL;
	}
	p->active = true;
	p->revoked[0] = '\0';
	p->trans = NULL;
	t->ended = true;
	pr_info("oqueue: policy %s replaces %s\n", p->name,
		old ? old->name : "the defaults");

	for (unsigned int i = 0; i < t->nr; i++)
		swap_remove(t->cs[i]);
	for (unsigned int i = 0; i < t->nms; i++)
		mswap_remove(t->ms[i]);
	if (old) {
		list_for_each_entry(a, &old->members, member) {
			if (!a->stale)
				continue;
			a->stale = false;
			if (switched(t, a->c))
				unpin(a);
			else
				wait_detached(a);
		}
		/* Every one of its arg-rewriters was in the switch: drained. */
		list_for_each_entry(ma, &old->rw_members, member) {
			if (ma->stale) {
				ma->stale = false;
				munpin(ma);
			}
		}
		detached_locked(old);
		old->throw_why = NULL;
		old->throw_ns = 0;
	}
	/* Revoked by the commit: give back its state before @p takes it. */
	if (t->drain_old) {
		t->drain_old = false;
		deactivate_drain_locked(t->old, t->start_ns);
	}
	activated_locked(p);
}
ZAPOS_WRITES(oqueue_replacements, settle_locked);
ZAPOS_WRITES(oqueue_arg_rewriters, settle_locked);

/* Abort @t if it warms up, else settle it; then free it. */
static void end_locked(struct oqueue_transition *t)
{
	lockdep_assert_held(&replace_lock);
	if (cmpxchg(&t->sw.state, OQUEUE_SWAP_WARMUP, OQUEUE_SWAP_ABORTED) ==
	    OQUEUE_SWAP_WARMUP)
		abort_locked(t);
	else
		settle_locked(t);
	put_transition(t);
}

/* ---- Detach requests ---- */

/* A replacement of @p acknowledged the request to detach. */
static bool detach_acked(struct oqueue_policy *p)
{
	struct replacement_entry *ce;

	list_for_each_entry(ce, &p->members, member)
		if (ce->attached && test_bit(0, &ce->c->detach_done_pending))
			return true;
	return false;
}

/* A guard rejected what one of @p's members did, not yet revoked. */
static bool guard_tripped(struct oqueue_policy *p)
{
	struct replacement_entry *ce;
	struct arg_rewriter_entry *me;

	list_for_each_entry(ce, &p->members, member)
		if (ce->attached && test_bit(0, &ce->c->revoke_pending) &&
		    READ_ONCE(ce->c->rejected) == ce->fn)
			return true;
	list_for_each_entry(me, &p->rw_members, member)
		if (me->attached && test_bit(0, &me->m->revoke_pending) &&
		    READ_ONCE(me->m->rejected) == me->fn)
			return true;
	return false;
}

/*
 * Ask active @p to detach, while its replacements still decide, and wait
 * until @deadline (jiffies) for it to acknowledge. True if it did; false,
 * with why in @p->revoked and @p->throw_why, if it did not, or a guard
 * rejected one of its decisions meanwhile: the caller revokes it.
 */
static bool request_detach_locked(struct oqueue_policy *p,
				  unsigned long deadline)
{
	struct replacement_entry *ce;
	u64 t0 = ktime_get_mono_fast_ns();
	long left = 1;

	lockdep_assert_held(&replace_lock);
	if (!p->detach_fn)
		return true;
	list_for_each_entry(ce, &p->members, member)
		clear_bit(0, &ce->c->detach_done_pending);
	if (p->detach_fn(p, OQUEUE_DETACH_REQUEST, p->detach_data) ==
	    OQUEUE_DETACH_PENDING) {
		left = (long)(deadline - jiffies);
		if (left > 0)
			left = wait_event_timeout(detach_wq,
					detach_acked(p) || guard_tripped(p),
					left);
		else
			left = detach_acked(p) || guard_tripped(p);
	}
	tstats.last_detach_us = div_u64(ktime_get_mono_fast_ns() - t0,
					NSEC_PER_USEC);
	if (guard_tripped(p)) {
		snprintf(p->revoked, sizeof(p->revoked),
			 "guard rejected a decision while it detached");
		p->throw_why = "guard";
		return false;
	}
	if (!left) {
		snprintf(p->revoked, sizeof(p->revoked),
			 "did not acknowledge detach within %u ms",
			 OQUEUE_POLICY_TIMEOUT_MS);
		p->throw_why = "detach-timeout";
		tstats.detach_timeouts++;
		return false;
	}
	p->detach_completed = true;
	return true;
}
/*
 * ZAPOS: trusted zapux infrastructure, protected: a replacement's
 * acknowledgement of a request to detach (bpf_oqueue_detach_done()).
 */
ZAPOS_PROTECTED(oqueue_detach_done, struct oqueue_replaceable,
	       detach_done_pending, ZAPOS_ORDER_FREE);
ZAPOS_WRITES(oqueue_detach_done, request_detach_locked);

/* ---- Proposals: commit or abort ---- */

static const char *const commit_reasons[OQUEUE_NR_COMMIT] = {
	[OQUEUE_COMMITTED]	= "committed",
	[OQUEUE_COMMIT_QUEUED]	= "queued",
	[OQUEUE_ABORT_EPOCH]	= "CPUs not ready",
};

const char *oqueue_commit_reason(enum oqueue_commit r)
{
	return (unsigned int)r < OQUEUE_NR_COMMIT ? commit_reasons[r] : "?";
}
EXPORT_SYMBOL_GPL(oqueue_commit_reason);

/*
 * Abort @t: the new policy is left inactive, with the reason. The old
 * policy goes on deciding, unless it has already left (@old_left: it
 * acknowledged the request to detach, or was revoked), when the defaults
 * decide.
 */
static void abort_commit_locked(struct oqueue_transition *t, bool old_left)
{
	struct oqueue_policy *p = t->p, *old = t->old;

	lockdep_assert_held(&replace_lock);
	snprintf(p->revoked, sizeof(p->revoked), "commit aborted: %s within %u ms",
		 commit_reasons[OQUEUE_ABORT_EPOCH], OQUEUE_POLICY_TIMEOUT_MS);
	p->aborted = true;
	p->aborts++;
	pr_warn("oqueue: policy %s %s\n", p->name, p->revoked);
	if (old_left && old->active) {
		/* Its replacements' switches call the defaults from now on. */
		snprintf(old->revoked, sizeof(old->revoked),
			 "detached for %s, whose commit aborted", p->name);
		pr_info("oqueue: policy %s detached: %s\n", old->name,
			old->revoked);
		old->throw_why = "commit-aborted";
		deactivate_members_locked(old);
	}
	if (cmpxchg(&t->sw.state, OQUEUE_SWAP_WARMUP, OQUEUE_SWAP_ABORTED) ==
	    OQUEUE_SWAP_WARMUP)
		abort_locked(t);
	/* Revoked by the commit: the calls still in it, now it has decided. */
	if (t->drain_old) {
		t->drain_old = false;
		deactivate_drain_locked(old, t->start_ns);
	}
}

/*
 * Commit @t's proposal, or abort it; @t has ended when this returns, for
 * the caller to put. One budget, OQUEUE_POLICY_TIMEOUT_MS from the start
 * of the commit, bounds every wait before the decision, which overlap:
 * the CPUs are asked for readiness first (oqueue_epoch_poll()); the old
 * policy, if any, is asked to detach, and revoked if it has not
 * acknowledged by the deadline (its members are taken off at once, the
 * calls still in them waited for after the decision); then no CPU may
 * still be in an old-side call that began before the commit, which every
 * CPU has until the deadline to get to (oqueue_epoch_wait_ready()), woken
 * as soon as the last one does. No CPU crosses to the new policy before
 * the commit's store, so an abort leaves the old side deciding. What is
 * left of the budget bounds the wait for the cutover (settle_locked());
 * only the SRCU waits for calls still in old code, after the decision,
 * are not bounded.
 */
static enum oqueue_commit commit_locked(struct oqueue_transition *t)
{
	struct oqueue_policy *p = t->p, *old = t->old;
	bool old_left = false;
	enum oqueue_commit r = OQUEUE_COMMITTED;

	lockdep_assert_held(&replace_lock);
	if (WARN_ON(READ_ONCE(t->sw.state) != OQUEUE_SWAP_WARMUP))
		return OQUEUE_ABORT_EPOCH;
	t->start_ns = ktime_get_mono_fast_ns();
	t->deadline = jiffies + msecs_to_jiffies(OQUEUE_POLICY_TIMEOUT_MS);
	oqueue_epoch_poll(&t->sw);
	if (old) {
		old->throw_ns = t->start_ns;
		old_left = old->detach_fn;
		if (!request_detach_locked(old, t->deadline)) {
			pr_warn("oqueue: policy %s revoked: %s\n", old->name,
				old->revoked);
			deactivate_off_locked(old);
			t->drain_old = true;
			old_left = true;
		}
	}
	if (oqueue_epoch_wait_ready(&t->sw, t->deadline))
		r = OQUEUE_ABORT_EPOCH;
	tstats.last_commit_us = div_u64(ktime_get_mono_fast_ns() - t->start_ns,
					NSEC_PER_USEC);
	if (r != OQUEUE_COMMITTED) {
		tstats.commit_timeouts++;
		abort_commit_locked(t, old_left);
		return r;
	}
	/* The commit: one store, which every switch reads. */
	cmpxchg(&t->sw.state, OQUEUE_SWAP_WARMUP, OQUEUE_SWAP_ACTIVE);
	p->commits++;
	tstats.commits++;
	pr_info("oqueue: policy %s committed\n", p->name);
	settle_locked(t);
	return OQUEUE_COMMITTED;
}

/* Proposals from any context, to commit from a workqueue. */
static LLIST_HEAD(propose_list);
ZAPOS_PROTECTED_VAR(oqueue_propose_list, propose_list, ZAPOS_ORDER_FREE);

static void propose_workfn(struct work_struct *work)
{
	struct oqueue_transition *t, *tmp;
	struct llist_node *list;

	oqueue_reset_gate_enter();
	mutex_lock(&replace_lock);
	list = llist_del_all(&propose_list);
	/* Ended meanwhile, or now: this holds them. */
	llist_for_each_entry(t, list, propose_node)
		if (!t->ended)
			commit_locked(t);
	/* No proposal that read their switches still looks at them. */
	synchronize_rcu();
	llist_for_each_entry_safe(t, tmp, list, propose_node)
		free_transition(t);
	mutex_unlock(&replace_lock);
	oqueue_reset_gate_exit();
}
ZAPOS_WRITES(oqueue_propose_list, propose_workfn);
static DECLARE_WORK(propose_work, propose_workfn);

static void propose_irq_work(struct irq_work *iw)
{
	schedule_work(&propose_work);
}
static struct irq_work propose_iw = IRQ_WORK_INIT(propose_irq_work);

/*
 * Under RCU, which keeps the transition of switch @s from being freed
 * (see put_transition()). Any context, including NMI.
 */
static int propose_ready(struct oqueue_swap *s)
{
	struct oqueue_transition *t;

	if (!s || READ_ONCE(s->state) != OQUEUE_SWAP_WARMUP)
		return -EINVAL;
	t = container_of(s, struct oqueue_transition, sw);
	if (test_bit(0, &t->proposed) || test_and_set_bit(0, &t->proposed))
		return -EALREADY;
	llist_add(&t->propose_node, &propose_list);
	irq_work_queue(&propose_iw);
	return OQUEUE_COMMIT_QUEUED;
}
ZAPOS_WRITES(oqueue_propose_list, propose_ready);

/* A replaceable's switch may be that of the arg-rewritable it implies. */
int notrace __oqueue_propose_ready(struct oqueue_replaceable *c)
{
	struct oqueue_swap *s;
	int ret;

	/* Where RCU is not watching, as for calls of replacements. */
	if (!rcu_is_watching())
		return -EAGAIN;
	rcu_read_lock();
	s = READ_ONCE(c->swap);
	if (!s && c->rw)
		s = smp_load_acquire(&c->rw->swap);
	ret = propose_ready(s);
	rcu_read_unlock();
	return ret;
}
EXPORT_SYMBOL_GPL(__oqueue_propose_ready);

int notrace __oqueue_propose_ready_arg_rewritable(struct oqueue_arg_rewritable *m)
{
	int ret;

	if (!rcu_is_watching())
		return -EAGAIN;
	rcu_read_lock();
	ret = propose_ready(smp_load_acquire(&m->swap));
	rcu_read_unlock();
	return ret;
}
EXPORT_SYMBOL_GPL(__oqueue_propose_ready_arg_rewritable);

int oqueue_policy_propose_ready(struct oqueue_policy *p)
{
	struct oqueue_transition *t;
	int r;

	oqueue_reset_gate_enter();
	mutex_lock(&replace_lock);
	t = p->trans;
	if (!t || t->p != p) {
		r = -EINVAL;
	} else {
		r = commit_locked(t);
		put_transition(t);
	}
	mutex_unlock(&replace_lock);
	oqueue_reset_gate_exit();
	return r;
}
EXPORT_SYMBOL_GPL(oqueue_policy_propose_ready);

int oqueue_policy_warmup(struct oqueue_policy *old, struct oqueue_policy *p)
{
	int err;

	oqueue_reset_gate_enter();
	mutex_lock(&replace_lock);
	err = warmup_locked(old, p);
	mutex_unlock(&replace_lock);
	oqueue_reset_gate_exit();
	return err;
}
EXPORT_SYMBOL_GPL(oqueue_policy_warmup);

int oqueue_policy_end_warmup(struct oqueue_policy *p)
{
	int err = 0;

	mutex_lock(&replace_lock);
	if (warming_locked(p))
		end_locked(p->trans);
	else
		err = -EINVAL;
	mutex_unlock(&replace_lock);
	return err;
}
EXPORT_SYMBOL_GPL(oqueue_policy_end_warmup);

bool oqueue_policy_warming_up(struct oqueue_policy *p)
{
	bool warming;

	mutex_lock(&replace_lock);
	warming = warming_locked(p);
	mutex_unlock(&replace_lock);
	return warming;
}
EXPORT_SYMBOL_GPL(oqueue_policy_warming_up);

/* Warm up, and propose at once: -ECANCELED if the commit is aborted. */
int oqueue_policy_replace(struct oqueue_policy *old, struct oqueue_policy *p)
{
	struct oqueue_transition *t;
	int err;

	if (!old)
		return -EINVAL;
	oqueue_reset_gate_enter();
	mutex_lock(&replace_lock);
	err = warmup_locked(old, p);
	if (!err) {
		t = p->trans;
		if (commit_locked(t) != OQUEUE_COMMITTED)
			err = -ECANCELED;
		put_transition(t);
	}
	mutex_unlock(&replace_lock);
	oqueue_reset_gate_exit();
	return err;
}
EXPORT_SYMBOL_GPL(oqueue_policy_replace);

void oqueue_policy_set_state(struct oqueue_policy *p,
			     const struct oqueue_policy_state *st, void *data)
{
	mutex_lock(&replace_lock);
	p->st = st;
	p->st_data = st ? data : NULL;
	mutex_unlock(&replace_lock);
}
EXPORT_SYMBOL_GPL(oqueue_policy_set_state);

/*
 * "<name> <active|warmup|aborted|inactive|revoked> <replaceable>,...[ # <reason>]",
 * where a warming policy's reason is what it takes over from, and an
 * aborted one's why its commit was aborted.
 */
void oqueue_policy_show_all(struct seq_file *m)
{
	struct replacement_entry *ce;
	struct arg_rewriter_entry *me;
	struct oqueue_policy *p;

	mutex_lock(&replace_lock);
	list_for_each_entry(p, &policies, node) {
		bool warming = warming_locked(p);
		bool first = true;

		seq_printf(m, "%s %s ", p->name,
			   p->active ? "active" :
			   warming ? "warmup" :
			   p->aborted ? "aborted" :
			   p->revoked[0] ? "revoked" : "inactive");
		list_for_each_entry(ce, &p->members, member) {
			seq_printf(m, "%s%s", first ? "" : ",", ce->c->name);
			first = false;
		}
		list_for_each_entry(me, &p->rw_members, member) {
			seq_printf(m, "%srw:%s", first ? "" : ",", me->m->name);
			first = false;
		}
		if (first)
			seq_puts(m, "-");
		if (warming)
			seq_printf(m, " # from %s", p->trans->old ?
				   p->trans->old->name : "defaults");
		else if (p->revoked[0])
			seq_printf(m, " # %s", p->revoked);
		seq_putc(m, '\n');
	}
	mutex_unlock(&replace_lock);
}

/* The transition counters, as "transition_<name>: <value>" lines. */
void oqueue_policy_show_transitions(struct seq_file *m)
{
	mutex_lock(&replace_lock);
	seq_printf(m, "transition_timeout_ms: %u\n", OQUEUE_POLICY_TIMEOUT_MS);
	seq_printf(m, "transition_commits: %lu\ntransition_commit_timeouts: %lu\ntransition_detach_timeouts: %lu\ntransition_cutover_timeouts: %lu\n",
		   tstats.commits, tstats.commit_timeouts,
		   tstats.detach_timeouts, tstats.cutover_timeouts);
	seq_printf(m, "transition_last_commit_us: %llu\ntransition_last_detach_us: %llu\n",
		   tstats.last_commit_us, tstats.last_detach_us);
	mutex_unlock(&replace_lock);
}

/*
 * What guards each policy, for oqueuefs's "guards": "coverage <policy>
 * policy_guards=<n> unguarded=<member>,...|-", the guards of its name or of
 * every policy, and its members whose function has no guard (arg-rewriters
 * as rw:<name>).
 */
void oqueue_policy_coverage_show(struct seq_file *m)
{
	struct arg_rewriter_entry *me;
	struct replacement_entry *ce;
	struct oqueue_policy *p;
	bool first;

	mutex_lock(&replace_lock);
	list_for_each_entry(p, &policies, node) {
		seq_printf(m, "coverage %s policy_guards=%u unguarded=", p->name,
			   oqueue_policy_guard_count(p->name));
		first = true;
		list_for_each_entry(ce, &p->members, member) {
			if (READ_ONCE(ce->c->guards))
				continue;
			seq_printf(m, "%s%s", first ? "" : ",", ce->c->name);
			first = false;
		}
		list_for_each_entry(me, &p->rw_members, member) {
			if (READ_ONCE(me->m->guards))
				continue;
			seq_printf(m, "%srw:%s", first ? "" : ",", me->m->name);
			first = false;
		}
		seq_puts(m, first ? "-\n" : "\n");
	}
	mutex_unlock(&replace_lock);
}

/* ---- Revoking ---- */

static LLIST_HEAD(revoke_list);
ZAPOS_PROTECTED_VAR(oqueue_revoke_list, revoke_list, ZAPOS_ORDER_FREE);

static void revoke_locked(struct replacement_entry *ce)
{
	struct oqueue_replaceable *c = ce->c;
	struct oqueue_policy *p = ce->policy;

	lockdep_assert_held(&replace_lock);
	if (p) {
		if (c->has_ret)
			snprintf(p->revoked, sizeof(p->revoked),
				 "guard of %s rejected %llu", c->name,
				 READ_ONCE(c->rejected_value));
		else
			snprintf(p->revoked, sizeof(p->revoked),
				 "exit guard of %s rejected a call", c->name);
		pr_warn("oqueue: policy %s revoked: %s\n", p->name,
			p->revoked);
		/* The policy warming up to take over from it stops, too. */
		if (p->trans && p->trans->p != p)
			snprintf(p->trans->p->revoked,
				 sizeof(p->trans->p->revoked),
				 "warmed up to take over from %s, which was revoked",
				 p->name);
		throw_out_locked(p, "guard", READ_ONCE(c->revoke_start_ns));
		return;
	}
	if (c->has_ret)
		pr_warn("oqueue: %ps revoked: guard of %s rejected %llu\n",
			ce->fn, c->name, READ_ONCE(c->rejected_value));
	else
		pr_warn("oqueue: %ps revoked: exit guard of %s rejected a call\n",
			ce->fn, c->name);
	detach_locked(ce);
	wait_detached(ce);
	list_add(&ce->node, &revoked);
	note_replacement(ce);
	oqueue_reset_request("guard", c->name, READ_ONCE(c->revoke_start_ns),
			     ktime_get_mono_fast_ns());
}
ZAPOS_WRITES(oqueue_revoked, revoke_locked);

static void revoke_workfn(struct work_struct *work)
{
	struct oqueue_replaceable *c, *tmp;
	struct replacement_entry *ce;
	struct llist_node *list;

	list = llist_del_all(&revoke_list);
	llist_for_each_entry_safe(c, tmp, list, revoke_node) {
		mutex_lock(&replace_lock);
		/*
		 * Rejections from now on queue c again; the replacement they
		 * reject will not be the one revoked here.
		 */
		clear_bit(0, &c->revoke_pending);
		ce = find_attached(c);
		if (ce && ce->fn == READ_ONCE(c->rejected)) {
			u64 t = ktime_get_mono_fast_ns() -
				READ_ONCE(c->revoke_start_ns);

			revoke_locked(ce);
			c->revocations++;
			c->revoke_last_ns = t;
			c->revoke_max_ns = max(c->revoke_max_ns, t);
		}
		mutex_unlock(&replace_lock);
	}
}
ZAPOS_WRITES(oqueue_revoke_list, revoke_workfn);
static DECLARE_WORK(revoke_work, revoke_workfn);

static void revoke_irq_work(struct irq_work *iw)
{
	schedule_work(&revoke_work);
	/* A policy asked to detach is revoked, not waited for. */
	wake_up_all(&detach_wq);
}
static struct irq_work revoke_iw = IRQ_WORK_INIT(revoke_irq_work);

/*
 * Guard @g rejected the replacement's @decision, or for a void replaceable
 * the call it made (@decision 0). Any context, including NMI: the revoking
 * is done by a work item.
 */
void notrace __oqueue_rejected(struct oqueue_replaceable *c,
			       struct oqueue_fn_guard *g, u64 decision)
{
	/* In the guard's critical section, which keeps the switch. */
	struct oqueue_swap *s = READ_ONCE(c->swap);
	void *fn = READ_ONCE(c->replacement);

	atomic_long_inc(&g->rejections);
	atomic_long_inc(&c->rejections);
	WRITE_ONCE(c->rejected_value, decision);
	if (test_and_set_bit(0, &c->revoke_pending))
		return;
	WRITE_ONCE(c->revoke_start_ns, ktime_get_mono_fast_ns());
	/*
	 * In a transition, the replacement is whichever its switch called: the
	 * new one if this CPU had crossed (approximately: the guard may run
	 * later, or elsewhere, than the call).
	 */
	if (s) {
		int st = smp_load_acquire(&s->state);

		fn = st == OQUEUE_SWAP_ACTIVE ||
		     (st == OQUEUE_SWAP_WARMUP && oqueue_epoch_crossed(s->ep)) ?
		     READ_ONCE(c->swap_new) : READ_ONCE(c->swap_old);
	}
	WRITE_ONCE(c->rejected, fn);
	llist_add(&c->revoke_node, &revoke_list);
	irq_work_queue(&revoke_iw);
}
EXPORT_SYMBOL_GPL(__oqueue_rejected);
ZAPOS_WRITES(oqueue_revoke_list, __oqueue_rejected);

/* ---- Revoking by a guard of the policy (<linux/oqueue_guard.h>) ---- */

/* @p is active or warms up: revoke it for @reason, which began at @since. */
static void guard_revoke_locked(struct oqueue_policy *p, const char *reason,
				u64 since)
{
	lockdep_assert_held(&replace_lock);
	snprintf(p->revoked, sizeof(p->revoked), "guard: %s", reason);
	pr_warn("oqueue: policy %s revoked: %s\n", p->name, p->revoked);
	/* The policy warming up to take over from it stops, too. */
	if (p->trans && p->trans->p != p)
		snprintf(p->trans->p->revoked, sizeof(p->trans->p->revoked),
			 "warmed up to take over from %s, which was revoked", p->name);
	throw_out_locked(p, "guard", since);
}

/**
 * oqueue_policy_revoke() - Revoke a policy, as a guard does
 * @p: the policy
 * @reason: why, shown in oqueuefs's "policies"
 *
 * Process context. Its members are detached, its observers stopped, and
 * the forced reset rebuilds what it could have written.
 *
 * Return: 0, or -ENOENT if it is neither active nor warming up.
 */
int oqueue_policy_revoke(struct oqueue_policy *p, const char *reason)
{
	int err = -ENOENT;

	mutex_lock(&replace_lock);
	if (p->active || warming_locked(p)) {
		guard_revoke_locked(p, reason, 0);
		err = 0;
	}
	mutex_unlock(&replace_lock);
	return err;
}
EXPORT_SYMBOL_GPL(oqueue_policy_revoke);

/*
 * For guard.c: revoke each policy named @name, or every policy for
 * OQUEUE_GUARD_ANY_POLICY, that is active or warms up.
 */
int __oqueue_policy_revoke_by_name(const char *name, const char *reason,
				   u64 since)
{
	bool any = !strcmp(name, OQUEUE_GUARD_ANY_POLICY);
	struct oqueue_policy *p;
	int err = -ENOENT;

	mutex_lock(&replace_lock);
	list_for_each_entry(p, &policies, node) {
		if ((!any && strcmp(p->name, name)) ||
		    !(p->active || warming_locked(p)))
			continue;
		guard_revoke_locked(p, reason, since);
		err = 0;
	}
	mutex_unlock(&replace_lock);
	return err;
}

/* ---- Detaching ---- */

void oqueue_policy_set_detach(struct oqueue_policy *p, oqueue_detach_fn fn,
			      void *data)
{
	mutex_lock(&replace_lock);
	p->detach_fn = fn;
	p->detach_data = data;
	mutex_unlock(&replace_lock);
}
EXPORT_SYMBOL_GPL(oqueue_policy_set_detach);

static int detach_locked_policy(struct oqueue_policy *p)
{
	lockdep_assert_held(&replace_lock);
	/* Still warming up: it stops. */
	if (warming_locked(p)) {
		end_locked(p->trans);
		return 0;
	}
	if (!p->active)
		return 0;
	/* Another policy warms up to take over from it: that one decides. */
	if (p->trans)
		return -EBUSY;
	/* Its reason, unless it is revoked. */
	p->throw_why = "operator";
	p->throw_ns = ktime_get_mono_fast_ns();
	if (request_detach_locked(p, jiffies +
				  msecs_to_jiffies(OQUEUE_POLICY_TIMEOUT_MS)))
		pr_info("oqueue: policy %s detached\n", p->name);
	else
		pr_warn("oqueue: policy %s revoked: %s\n", p->name,
			p->revoked);
	deactivate_locked(p);
	return 0;
}

int oqueue_policy_detach(struct oqueue_policy *p)
{
	int err;

	mutex_lock(&replace_lock);
	err = detach_locked_policy(p);
	mutex_unlock(&replace_lock);
	return err;
}
EXPORT_SYMBOL_GPL(oqueue_policy_detach);

int oqueue_policy_detach_by_name(const char *name)
{
	struct oqueue_policy *p;
	int err = -ENOENT;

	mutex_lock(&replace_lock);
	list_for_each_entry(p, &policies, node) {
		if (!strcmp(p->name, name)) {
			err = detach_locked_policy(p);
			break;
		}
	}
	mutex_unlock(&replace_lock);
	return err;
}
EXPORT_SYMBOL_GPL(oqueue_policy_detach_by_name);

static void detach_done_irq_work(struct irq_work *iw)
{
	wake_up_all(&detach_wq);
}
static struct irq_work detach_done_iw = IRQ_WORK_INIT(detach_done_irq_work);

/*
 * A replacement of @c acknowledges a request to detach its policy. Any
 * context, including NMI: whoever waits for the acknowledgement is woken
 * from an irq_work. Nothing unless that policy is asked to detach.
 */
void notrace __oqueue_detach_done(struct oqueue_replaceable *c)
{
	if (test_and_set_bit(0, &c->detach_done_pending))
		return;
	irq_work_queue(&detach_done_iw);
}
EXPORT_SYMBOL_GPL(__oqueue_detach_done);
ZAPOS_WRITES(oqueue_detach_done, __oqueue_detach_done);

/* ---- oqueuefs ---- */

void oqueue_show_replaceable(struct oqueue_replaceable *c, struct seq_file *m)
{
	struct replacement_entry *ce;

	mutex_lock(&replace_lock);
	seq_printf(m, "replaceable: %s\n", c->name);
	if (c->replacement)
		seq_printf(m, "replacement: \"%ps\"\n", c->replacement);
	else
		seq_puts(m, "replacement: null\n");
	ce = find_attached(c);
	if (ce && ce->policy)
		seq_printf(m, "policy: \"%s\"\n", ce->policy->name);
	else
		seq_puts(m, "policy: null\n");
	if (ce && ce->policy)
		seq_printf(m, "policy_guards: %u\n",
			   oqueue_policy_guard_count(ce->policy->name));
	oqueue_fn_guards_show(&c->guards, "guards", m);
	seq_printf(m, "rejections: %ld\n", atomic_long_read(&c->rejections));
	seq_printf(m, "revocations: %lu\n", c->revocations);
	seq_printf(m, "revoke_last_us: %llu\n",
		   div_u64(c->revoke_last_ns, NSEC_PER_USEC));
	seq_printf(m, "revoke_max_us: %llu\n",
		   div_u64(c->revoke_max_ns, NSEC_PER_USEC));
	if (c->last_refusal[0])
		seq_printf(m, "last_refusal: \"%s\"\n", c->last_refusal);
	else
		seq_puts(m, "last_refusal: null\n");
	seq_printf(m, "kernel_rejects: %ld\n",
		   atomic_long_read(&c->kernel_rejects));
	if (c->nr_acts)
		seq_printf(m, "actions: %u\n", c->nr_acts);
	mutex_unlock(&replace_lock);
	if (c->rw)
		oqueue_arg_rewritable_show(c->rw, m);
}

/* "<name> <replacement or ->" */
void oqueue_show_replaceable_line(struct oqueue_replaceable *c,
				 struct seq_file *m)
{
	mutex_lock(&replace_lock);
	if (c->replacement)
		seq_printf(m, "%s %ps\n", c->name, c->replacement);
	else
		seq_printf(m, "%s -\n", c->name);
	mutex_unlock(&replace_lock);
}

/* ---- Modules ---- */

/* Detach the replacements and policies that their modules left. */
static int replace_module_notify(struct notifier_block *nb,
				 unsigned long state, void *data)
{
	struct replacement_entry *ce, *tmp, *m;
	struct arg_rewriter_entry *me, *mtmp;
	struct oqueue_policy *p, *ptmp;
	struct module *mod = data;
	LIST_HEAD(detached);
	LIST_HEAD(mdetached);

	if (state != MODULE_STATE_GOING)
		return NOTIFY_DONE;
	/* Rejections queued for the module's replaceables, and proposals. */
	irq_work_sync(&revoke_iw);
	flush_work(&revoke_work);
	irq_work_sync(&mrevoke_iw);
	flush_work(&mrevoke_work);
	irq_work_sync(&propose_iw);
	flush_work(&propose_work);

	mutex_lock(&replace_lock);
	list_for_each_entry_safe(ce, tmp, &replacements, node) {
		if (ce->owner == mod && !ce->policy) {
			pr_warn("oqueue: %s unloaded while replacing %s\n",
				mod->name, ce->c->name);
			detach_locked(ce);
			list_add(&ce->node, &detached);
		}
	}
	list_for_each_entry_safe(ce, tmp, &revoked, node) {
		if (ce->owner == mod) {
			list_del(&ce->node);
			free_replacement(ce);
		}
	}
	list_for_each_entry_safe(me, mtmp, &arg_rewriters, node) {
		if (me->owner == mod && !me->policy) {
			pr_warn("oqueue: %s unloaded while mutating %s\n",
				mod->name, me->m->name);
			mdetach_locked(me);
			list_add(&me->node, &mdetached);
		}
	}
	list_for_each_entry_safe(me, mtmp, &revoked_arg_rewriters, node) {
		if (me->owner == mod) {
			list_del(&me->node);
			free_arg_rewriter(me);
		}
	}
	list_for_each_entry_safe(p, ptmp, &policies, node) {
		if (p->owner == mod) {
			pr_warn("oqueue: %s unloaded with policy %s\n",
				mod->name, p->name);
			throw_out_locked(p, "unloaded", 0);
			list_for_each_entry_safe(m, tmp, &p->members, member)
				free_replacement(m);
			list_for_each_entry_safe(me, mtmp, &p->rw_members,
						 member)
				free_arg_rewriter(me);
			list_del(&p->node);
			kfree(p->kfuncs);
			kfree(p);
			continue;
		}
		/* Inactive members for the module's replaceables. */
		list_for_each_entry_safe(m, tmp, &p->members, member) {
			if (!m->attached && m->c->mod == mod) {
				list_del(&m->member);
				free_replacement(m);
			}
		}
		list_for_each_entry_safe(me, mtmp, &p->rw_members, member) {
			if (!me->attached && me->m->mod == mod) {
				list_del(&me->member);
				free_arg_rewriter(me);
			}
		}
	}
	mutex_unlock(&replace_lock);
	list_for_each_entry_safe(me, mtmp, &mdetached, node) {
		u64 t0 = ktime_get_mono_fast_ns();

		mwait_detached(me);
		note_arg_rewriter(me);
		oqueue_reset_request("unloaded", me->m->name, t0,
				     ktime_get_mono_fast_ns());
		free_arg_rewriter(me);
	}
	list_for_each_entry_safe(ce, tmp, &detached, node) {
		u64 t0 = ktime_get_mono_fast_ns();

		wait_detached(ce);
		note_replacement(ce);
		oqueue_reset_request("unloaded", ce->c->name, t0,
				     ktime_get_mono_fast_ns());
		free_replacement(ce);
	}
	return NOTIFY_DONE;
}
ZAPOS_WRITES(oqueue_revoked, replace_module_notify);
ZAPOS_WRITES(oqueue_revoked_arg_rewriters, replace_module_notify);
ZAPOS_WRITES(oqueue_policies, replace_module_notify);
ZAPOS_WRITES(oqueue_policy_members, replace_module_notify);
ZAPOS_WRITES(oqueue_policy_rw_members, replace_module_notify);

static struct notifier_block replace_module_nb = {
	.notifier_call = replace_module_notify,
};

static int __init oqueue_replace_init(void)
{
	return register_module_notifier(&replace_module_nb);
}
core_initcall(oqueue_replace_init);
