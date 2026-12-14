// SPDX-License-Identifier: GPL-2.0
/*
 * Guards of functions: the decision and exit guards of replaceables
 * (<linux/oqueue_replace.h>) and the guards of arg-rewritables
 * (<linux/oqueue_arg_rewrite.h>), up to OQUEUE_FN_GUARDS_MAX of each
 * function, all of which must accept a call; the oqueue.guards_required
 * switch; and what oqueuefs shows of them.
 *
 * A function's guards are a struct oqueue_fn_guards that its generated code
 * walks in the function's SRCU-fast read-side critical section. Attaching
 * or detaching a guard publishes a new array and frees the old one once no
 * call is still in it; replacing a guard's function stores the new one into
 * the guard, so that each call runs one or the other, and none runs
 * neither.
 */
#include <linux/module.h>
#include <linux/moduleparam.h>
#include <linux/mutex.h>
#include <linux/oqueue_replace.h>
#include <linux/seq_file.h>
#include <linux/slab.h>
#include <linux/zapos.h>

#include "internal.h"

#undef MODULE_PARAM_PREFIX
#define MODULE_PARAM_PREFIX "oqueue."

bool oqueue_guards_required;
module_param_named(guards_required, oqueue_guards_required, bool, 0644);
MODULE_PARM_DESC(guards_required,
		 "Refuse eBPF replacements of unguarded replaceables, and policies no guard of their name or of \"*\" guards");

/* Serialises attaching, replacing and detaching guards of functions. */
static DEFINE_MUTEX(fn_guards_lock);
/* Every guard of a function, to list them and detach a module's. */
static LIST_HEAD(fn_guards);
/*
 * ZAPOS: trusted zapux infrastructure, protected: the record of what is
 * attached, observed or pending; no policy may replace its writers.
 */
ZAPOS_PROTECTED_VAR(oqueue_fn_guards, fn_guards, ZAPOS_ORDER_FREE);

static const char *const kind_name[] = {
	[OQUEUE_GUARD_DECISION]		= "decision",
	[OQUEUE_GUARD_EXIT]		= "exit",
	[OQUEUE_GUARD_ARG_REWRITER]	= "arg_rewriter",
};

/* What a guard is attached to, whichever kind of function it is. */
struct fn_site {
	enum oqueue_fn_guard_kind	kind;
	void				*target;
	struct oqueue_fn_guards		**set;
	/* Enabled while it has guards; NULL for arg-rewritables. */
	struct static_key_false		*key;
	struct srcu_struct		*srcu;
	struct module			*mod;
	const char			*name;
};

static void site_of_replaceable(struct fn_site *s, struct oqueue_replaceable *c)
{
	*s = (struct fn_site) {
		.kind	= c->has_ret ? OQUEUE_GUARD_DECISION : OQUEUE_GUARD_EXIT,
		.target	= c,
		.set	= &c->guards,
		.key	= &c->guarded,
		.srcu	= c->srcu,
		.mod	= c->mod,
		.name	= c->name,
	};
}

static void site_of_arg_rewritable(struct fn_site *s,
				   struct oqueue_arg_rewritable *m)
{
	*s = (struct fn_site) {
		.kind	= OQUEUE_GUARD_ARG_REWRITER,
		.target	= m,
		.set	= &m->guards,
		.srcu	= m->srcu,
		.mod	= m->mod,
		.name	= m->name,
	};
}

static void site_of(struct fn_site *s, struct oqueue_fn_guard *g)
{
	if (g->kind == OQUEUE_GUARD_ARG_REWRITER)
		site_of_arg_rewritable(s, g->target);
	else
		site_of_replaceable(s, g->target);
}

static const char *owner_name(struct module *owner)
{
	return owner ? owner->name : "bpf";
}

static struct oqueue_fn_guard *find_locked(struct fn_site *s, void *fn)
{
	struct oqueue_fn_guards *gs = *s->set;

	lockdep_assert_held(&fn_guards_lock);
	for (unsigned int i = 0; gs && i < gs->nr; i++)
		if (gs->g[i]->fn == fn)
			return gs->g[i];
	return NULL;
}

/*
 * Publish @gs as @s's guards; the old array is returned, for the caller to
 * free once no call is in it.
 */
static struct oqueue_fn_guards *publish_locked(struct fn_site *s,
					       struct oqueue_fn_guards *gs)
{
	struct oqueue_fn_guards *old = *s->set;

	lockdep_assert_held(&fn_guards_lock);
	if (!gs && s->key)
		static_branch_disable(s->key);
	/* Its entries before the array, before the array is seen. */
	smp_store_release(s->set, gs);
	if (gs && s->key)
		static_branch_enable(s->key);
	return old;
}

static int fn_guard_attach(struct fn_site *s, void *fn, struct module *owner)
{
	struct oqueue_fn_guards *old, *gs;
	struct oqueue_fn_guard *g;
	unsigned int n;
	int err = 0;

	if (!fn)
		return -EINVAL;
	g = kzalloc(sizeof(*g), GFP_KERNEL);
	if (!g)
		return -ENOMEM;
	g->fn = fn;
	g->owner = owner;
	g->kind = s->kind;
	g->target = s->target;
	mutex_lock(&fn_guards_lock);
	n = *s->set ? (*s->set)->nr : 0;
	if (find_locked(s, fn)) {
		err = -EEXIST;
		goto out;
	}
	if (n == OQUEUE_FN_GUARDS_MAX) {
		err = -ENOSPC;
		goto out;
	}
	gs = kmalloc(struct_size(gs, g, n + 1), GFP_KERNEL);
	if (!gs) {
		err = -ENOMEM;
		goto out;
	}
	if (s->mod && s->mod != owner) {
		if (!try_module_get(s->mod)) {
			kfree(gs);
			err = -ENODEV;
			goto out;
		}
		g->pinned = s->mod;
	}
	gs->nr = n + 1;
	for (unsigned int i = 0; i < n; i++)
		gs->g[i] = (*s->set)->g[i];
	gs->g[n] = g;
	list_add_tail(&g->node, &fn_guards);
	old = publish_locked(s, gs);
	pr_info("oqueue: %ps guards %s (%s guard, %u in all)\n", fn, s->name,
		kind_name[s->kind], n + 1);
	/* Calls that read the old array are in its critical section. */
	if (old)
		synchronize_srcu(s->srcu);
	mutex_unlock(&fn_guards_lock);
	kfree(old);
	return 0;
out:
	mutex_unlock(&fn_guards_lock);
	kfree(g);
	return err;
}
ZAPOS_WRITES(oqueue_fn_guards, fn_guard_attach);

/* Detach @g from @s; no call is in it once this returns, and it is freed. */
static void fn_guard_detach_locked(struct fn_site *s, struct oqueue_fn_guard *g)
{
	struct oqueue_fn_guards *old = *s->set, *gs = NULL;
	unsigned int n = old->nr - 1, j = 0;

	lockdep_assert_held(&fn_guards_lock);
	if (n) {
		gs = kmalloc(struct_size(gs, g, n), GFP_KERNEL | __GFP_NOFAIL);
		gs->nr = n;
		for (unsigned int i = 0; i <= n; i++)
			if (old->g[i] != g)
				gs->g[j++] = old->g[i];
	}
	publish_locked(s, gs);
	list_del(&g->node);
	pr_info("oqueue: %ps no longer guards %s\n", g->fn, s->name);
	/* Calls into the guard are in the function's critical section. */
	synchronize_srcu(s->srcu);
	kfree(old);
	module_put(g->pinned);
	kfree(g);
}
ZAPOS_WRITES(oqueue_fn_guards, fn_guard_detach_locked);

static void fn_guard_detach(struct fn_site *s, void *fn)
{
	struct oqueue_fn_guard *g;

	mutex_lock(&fn_guards_lock);
	g = find_locked(s, fn);
	if (!WARN(!g, "oqueue: %ps does not guard %s\n", fn, s->name))
		fn_guard_detach_locked(s, g);
	mutex_unlock(&fn_guards_lock);
}

/*
 * Replace @old's function with @fn in place: each call runs one or the
 * other. Once this returns, none runs @old.
 */
static int fn_guard_replace(struct fn_site *s, void *old, void *fn,
			    struct module *owner)
{
	struct oqueue_fn_guard *g;
	int err = 0;

	if (!fn)
		return -EINVAL;
	mutex_lock(&fn_guards_lock);
	g = find_locked(s, old);
	if (!g || g->owner != owner) {
		err = g ? -EPERM : -ENOENT;
		goto out;
	}
	if (find_locked(s, fn)) {
		err = -EEXIST;
		goto out;
	}
	WRITE_ONCE(g->fn, fn);
	pr_info("oqueue: %ps replaces %ps as a guard of %s\n", fn, old,
		s->name);
	synchronize_srcu(s->srcu);
out:
	mutex_unlock(&fn_guards_lock);
	return err;
}
ZAPOS_WRITES(oqueue_fn_guards, fn_guard_replace);

/* ---- Replaceables ---- */

int __oqueue_attach_guard(struct oqueue_replaceable *c, void *fn,
			  struct module *owner)
{
	struct fn_site s;

	site_of_replaceable(&s, c);
	return fn_guard_attach(&s, fn, owner);
}
EXPORT_SYMBOL_GPL(__oqueue_attach_guard);

int __oqueue_replace_guard(struct oqueue_replaceable *c, void *old, void *fn,
			   struct module *owner)
{
	struct fn_site s;

	site_of_replaceable(&s, c);
	return fn_guard_replace(&s, old, fn, owner);
}
EXPORT_SYMBOL_GPL(__oqueue_replace_guard);

void __oqueue_detach_guard(struct oqueue_replaceable *c, void *fn)
{
	struct fn_site s;

	site_of_replaceable(&s, c);
	fn_guard_detach(&s, fn);
}
EXPORT_SYMBOL_GPL(__oqueue_detach_guard);

/* ---- Arg-rewritables ---- */

int __oqueue_attach_arg_rewriter_guard(struct oqueue_arg_rewritable *m,
				       void *fn, struct module *owner)
{
	struct fn_site s;

	site_of_arg_rewritable(&s, m);
	return fn_guard_attach(&s, fn, owner);
}
EXPORT_SYMBOL_GPL(__oqueue_attach_arg_rewriter_guard);

int __oqueue_replace_arg_rewriter_guard(struct oqueue_arg_rewritable *m,
					void *old, void *fn,
					struct module *owner)
{
	struct fn_site s;

	site_of_arg_rewritable(&s, m);
	return fn_guard_replace(&s, old, fn, owner);
}
EXPORT_SYMBOL_GPL(__oqueue_replace_arg_rewriter_guard);

void __oqueue_detach_arg_rewriter_guard(struct oqueue_arg_rewritable *m,
					void *fn)
{
	struct fn_site s;

	site_of_arg_rewritable(&s, m);
	fn_guard_detach(&s, fn);
}
EXPORT_SYMBOL_GPL(__oqueue_detach_arg_rewriter_guard);

/* ---- oqueuefs ---- */

/* "<kind> <function> <owner> rejections=<n> <guard>", for "guards". */
void oqueue_fn_guards_show_all(struct seq_file *m)
{
	struct oqueue_fn_guard *g;
	struct fn_site s;

	mutex_lock(&fn_guards_lock);
	list_for_each_entry(g, &fn_guards, node) {
		site_of(&s, g);
		seq_printf(m, "%s %s %s rejections=%ld %ps\n",
			   kind_name[g->kind], s.name, owner_name(g->owner),
			   atomic_long_read(&g->rejections), g->fn);
	}
	mutex_unlock(&fn_guards_lock);
}

/* The guards in *@set, as a metadata.yaml list named @key. */
void oqueue_fn_guards_show(struct oqueue_fn_guards **set, const char *key,
			   struct seq_file *m)
{
	struct oqueue_fn_guards *gs;

	mutex_lock(&fn_guards_lock);
	gs = *set;
	if (!gs) {
		seq_printf(m, "%s: []\n", key);
		goto out;
	}
	seq_printf(m, "%s:\n", key);
	for (unsigned int i = 0; i < gs->nr; i++)
		seq_printf(m, "  - {kind: %s, fn: \"%ps\", owner: %s, rejections: %ld}\n",
			   kind_name[gs->g[i]->kind], gs->g[i]->fn,
			   owner_name(gs->g[i]->owner),
			   atomic_long_read(&gs->g[i]->rejections));
out:
	mutex_unlock(&fn_guards_lock);
}

/* ---- Modules ---- */

/* Detach the guards that their modules left. */
static int fn_guards_module_notify(struct notifier_block *nb,
				   unsigned long state, void *data)
{
	struct oqueue_fn_guard *g, *tmp;
	struct module *mod = data;
	struct fn_site s;

	if (state != MODULE_STATE_GOING)
		return NOTIFY_DONE;
	mutex_lock(&fn_guards_lock);
	list_for_each_entry_safe(g, tmp, &fn_guards, node) {
		if (g->owner != mod)
			continue;
		site_of(&s, g);
		pr_warn("oqueue: %s unloaded while guarding %s\n", mod->name,
			s.name);
		fn_guard_detach_locked(&s, g);
	}
	mutex_unlock(&fn_guards_lock);
	return NOTIFY_DONE;
}
ZAPOS_WRITES(oqueue_fn_guards, fn_guards_module_notify);

static struct notifier_block fn_guards_module_nb = {
	.notifier_call = fn_guards_module_notify,
};

static int __init oqueue_fn_guards_init(void)
{
	return register_module_notifier(&fn_guards_module_nb);
}
core_initcall(oqueue_fn_guards_init);
