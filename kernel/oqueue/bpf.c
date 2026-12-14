// SPDX-License-Identifier: GPL-2.0
/*
 * BPF programs as OQueue replacements and observers, through struct_ops.
 *
 * Replacements: every replaceable function <name> is also a struct_ops type,
 *
 *   struct oqueue_replacement_<name> {
 *	ret (*replace)(type1 arg1, ...);
 *	struct oqueue_replaceable *replaceable;
 *	char policy[OQUEUE_POLICY_NAME_LEN];
 *   };
 *
 * defined with the replaceable by <linux/oqueue_replace.h>. Registering a
 * struct_ops map of that type attaches its replace() program as the
 * replacement, exactly as oqueue_attach_replacement() attaches a module's
 * function: the replaceable's static call then goes to the program's
 * trampoline. Updating the map's link replaces one program with another
 * without any call going to the default in between. The default,
 * oqueue_replaceable_<name>(), is a kfunc that only the replacements of
 * <name> may call, to fall through. @replaceable is set by the kernel.
 *
 * Replacement maps that name a policy join it instead of attaching, and a
 * struct oqueue_bpf_policy map of that name activates them together;
 * updating its link replaces the whole policy with another. A policy map
 * with @warmup set warms up instead, to take over from the policy it
 * replaces or from the defaults: its replacements are not called while the
 * old policy decides and the policy's observers (struct
 * oqueue_bpf_observer) watch, until one of its programs proposes with
 * bpf_oqueue_propose_ready() and the kernel commits the proposal.
 *
 * Guards: every replaceable <name> is also the type struct
 * oqueue_guard_<name> { bool (*check)(ret decision, ...); ... }, or for a
 * void replaceable { bool (*check)(...); ... }, whose program is attached
 * as one of the replaceable's decision or exit guards; updating its link
 * replaces it with no call left unchecked.
 *
 * Arg-rewriters: every arg-rewritable function <name>, a replaceable or
 * not, is also the type struct oqueue_arg_rewriter_<name> { void
 * (*rewrite)(struct oqueue_rw_<name> *args); ... }, whose program may
 * rewrite the integer and enum arguments of each call before the function
 * runs, and the type struct oqueue_arg_rewriter_guard_<name> { bool
 * (*check)(const struct oqueue_rw_<name> *orig, const struct
 * oqueue_rw_<name> *proposed); ... }, the guard that judges each
 * arg-rewriter's result against the original arguments (see
 * <linux/oqueue_arg_rewrite.h>). At most one arg-rewriter attaches to a
 * function, as one replacement does, and like a replacement it may belong to a
 * policy.
 *
 * Observers: struct oqueue_bpf_observer (below) attaches its programs to
 * the OQueue at @path, either inline in the producer's context or deferred
 * to a workqueue. Only the deferred sleepable members may sleep. With
 * @policy, it is a member of that policy, attached while the policy
 * warms up or is active.
 *
 * Guards of policies: struct oqueue_bpf_guard (below) observes an OQueue,
 * runs a tick() program periodically, a run() program on a thread of its
 * own, or any of them, for the policies of a name, and its programs alone
 * may revoke them with bpf_oqueue_revoke_policy() (see
 * <linux/oqueue_guard.h>).
 *
 * Weak observers and threads: struct oqueue_bpf_weak_observer and struct
 * oqueue_bpf_thread, in bpf_weak.c.
 *
 * Replaceables of modules get their struct_ops types and kfuncs while the
 * module is loaded, if it has BTF.
 */

#include <linux/bpf.h>
#include <linux/bpf_verifier.h>
#include <linux/btf.h>
#include <linux/btf_ids.h>
#include <linux/filter.h>
#include <linux/module.h>
#include <linux/oqueue_replace.h>
#include <linux/oqueue_rebuild.h>
#include <linux/rculist.h>
#include <linux/slab.h>
#include <linux/zapos.h>
#include <linux/zapos_reach.h>

#include "internal.h"
#include "bpf_internal.h"

static const struct bpf_func_proto *
oq_bpf_get_func_proto(enum bpf_func_id func_id, const struct bpf_prog *prog)
{
	return bpf_base_func_proto(func_id, prog);
}

static bool oq_bpf_is_valid_access(int off, int size,
				   enum bpf_access_type type,
				   const struct bpf_prog *prog,
				   struct bpf_insn_access_aux *info)
{
	return bpf_tracing_btf_ctx_access(off, size, type, prog, info);
}

/*
 * Programs write through the pointers they are passed only where this lets
 * them: replacements, guards and observers only read kernel objects. An arg-rewriter
 * writes the struct oqueue_rw_<name> the kernel keeps for the call, which
 * holds the arguments of the function, and only the members of an integer
 * or enum type, so that no program can forge a pointer the function goes on
 * to use. A guard is passed copies, so what it writes changes nothing.
 */
static int oq_bpf_btf_struct_access(struct bpf_verifier_log *log,
				    const struct bpf_reg_state *reg,
				    int off, int size)
{
	const struct btf_type *t = btf_type_by_id(reg->btf, reg->btf_id);
	const struct btf_member *m;
	const char *name;
	int i;

	name = btf_name_by_offset(reg->btf, t->name_off);
	if (!btf_type_is_struct(t) || !name ||
	    strncmp(name, "oqueue_rw_", sizeof("oqueue_rw_") - 1)) {
		bpf_log(log, "only read is supported\n");
		return -EACCES;
	}
	for_each_member(i, t, m) {
		const struct btf_type *mt;
		u32 moff = __btf_member_bit_offset(t, m) / 8;

		if (__btf_member_bitfield_size(t, m))
			continue;
		mt = btf_type_skip_modifiers(reg->btf, m->type, NULL);
		if (!btf_type_is_int(mt) && !btf_type_is_enum(mt))
			continue;
		if (off < moff || off + size > moff + mt->size)
			continue;
		return 0;
	}
	bpf_log(log, "no write support to %s at off %d, size %d: only an integer or enum argument can be written\n",
		name, off, size);
	return -EACCES;
}

const struct bpf_verifier_ops oq_bpf_verifier_ops = {
	.get_func_proto		= oq_bpf_get_func_proto,
	.is_valid_access	= oq_bpf_is_valid_access,
	.btf_struct_access	= oq_bpf_btf_struct_access,
};

int oq_bpf_init(struct btf *btf)
{
	return 0;
}

/*
 * Replacements, guards, policy callbacks and ordinary observer members can
 * run in atomic or NMI context, so their programs cannot sleep.
 */
static int oq_bpf_check_member(const struct btf_type *t,
			       const struct btf_member *member,
			       const struct bpf_prog *prog)
{
	return prog->sleepable ? -EINVAL : 0;
}

/* ---- The kfuncs programs call ---- */

static int oq_bpf_kfunc_add(const char *name, void *data)
{
	/* Only what recovery has work for: protected sets need none. */
	if (!zapos_fn_recoverable(name))
		return 0;
	return oqueue_kfuncs_add(data, name);
}

static int oq_bpf_prog_kfuncs(const struct bpf_prog *prog, void *data)
{
	return bpf_prog_for_each_kfunc(prog, oq_bpf_kfunc_add, data);
}

/*
 * The kfuncs that the programs of the map whose kernel struct is @kdata
 * call and whose regions write a set recovery restores
 * (what a policy could have written includes what the kfuncs it calls
 * write): NULL if none, or an ERR_PTR(). A kfunc the reachability table
 * does not know (a module's) is kept: the reset recovers every set for it.
 */
struct oqueue_kfuncs *oq_bpf_kfuncs(const void *kdata)
{
	struct oqueue_kfuncs *kf = NULL;
	unsigned int i;
	int err;

	err = bpf_struct_ops_for_each_prog(kdata, oq_bpf_prog_kfuncs, &kf);
	if (err) {
		kfree(kf);
		return ERR_PTR(err);
	}
	for (i = 0; kf && i < kf->nr; i++)
		pr_info("oqueue: struct_ops map %u calls kfunc %s: its reset recovers what that writes\n",
			bpf_struct_ops_id(kdata), kf->name[i]);
	return kf;
}

/*
 * A map whose programs are no replacement, arg-rewriter or policy member (a
 * guard, an observer of no policy) was detached: the reset recovers what
 * the kfuncs they called could have written, if anything.
 */
void oq_bpf_reset_after(const void *kdata, const char *why,
			const char *name)
{
	struct oqueue_kfuncs *kf = oq_bpf_kfuncs(kdata);
	u64 t0 = ktime_get_mono_fast_ns();

	if (!kf)
		return;
	if (IS_ERR(kf)) {
		/* Not known: every set. */
		oqueue_reset_note_kfunc("?");
	} else {
		oqueue_kfuncs_note(kf);
		kfree(kf);
	}
	oqueue_reset_request(why, name, t0, t0);
}

/*
 * ZAPOS: a program of any type here, a replacement, a
 * guard, an arg-rewriter, an observer or a policy's, may not call a kfunc
 * whose region writes a protected or SEMANTICORDER set: it would write, on the policy's
 * behalf, state that no recovery restores, unless the kfunc is a side action
 * its subsystem trusts with that write (KF_ZAPOS_TRUSTED). That includes the
 * default of a replaceable, which the replacements and guards of that
 * replaceable may call: a replacement of one whose default reaches a
 * protected set is refused anyway (zapos_replaceable_allowed()), and a guard
 * calling it would make the default's writes again. A kfunc the table does
 * not know (a module's, as "name [module]") is let through, as a module's
 * replaceables are: modules are trusted, and their authors vet them
 * (scripts/zapos/check.py).
 */
static bool oq_bpf_kfunc_trusted(const char *name, const struct bpf_prog *prog)
{
	struct btf *btf = bpf_get_btf_vmlinux();
	u32 *flags;
	s32 id;

	if (IS_ERR_OR_NULL(btf))
		return false;
	id = btf_find_by_name_kind(btf, name, BTF_KIND_FUNC);
	if (id < 0)
		return false;
	flags = btf_kfunc_flags(btf, id, prog);
	return flags && (*flags & KF_ZAPOS_TRUSTED);
}

static int oq_bpf_kfunc_allowed(const char *name, void *data)
{
	const struct bpf_prog *prog = data;
	const char *set, *site;
	char desc[128];

	if (strchr(name, ' '))
		return 0;
	if (zapos_fn_reached_sets(name, NULL, 0) < 0 ||
	    !zapos_fn_reaches_protected(name) ||
	    oq_bpf_kfunc_trusted(name, prog))
		return 0;
	set = zapos_fn_protected_witness(name, &site);
	if (site)
		pr_warn("oqueue: refused BPF program %s: it calls kfunc %s, which reaches an unresolved indirect call at %s and is no trusted side action\n",
			prog->aux->name, name, site);
	else
		pr_warn("oqueue: refused BPF program %s: it calls kfunc %s, which writes %s and is no trusted side action\n",
			prog->aux->name, name,
			zapos_set_desc(set, desc, sizeof(desc)));
	return -EPERM;
}

static int oq_bpf_prog_kfuncs_allowed(const struct bpf_prog *prog, void *data)
{
	return bpf_prog_for_each_kfunc(prog, oq_bpf_kfunc_allowed, (void *)prog);
}

/*
 * For validate(): 0, or -EPERM if a program of the map whose kernel struct
 * is @kdata calls a kfunc that the rule above refuses.
 */
int oq_bpf_kfuncs_allowed(void *kdata)
{
	return bpf_struct_ops_for_each_prog(kdata, oq_bpf_prog_kfuncs_allowed,
					    NULL);
}

/* ---- Policies ---- */

/*
 * A policy, by name, while replacement maps that name it or a policy map
 * exist. Under oq_bpf_policy_lock, which is taken before the core's.
 */
struct oq_bpf_policy_rec {
	struct list_head	node;
	char			name[OQUEUE_POLICY_NAME_LEN];
	struct oqueue_policy	*p;
	/* Replacement maps that name it, and its policy map. */
	unsigned int		refs;
	bool			has_map;
	/*
	 * The policy it warmed up to take over from, which its link held:
	 * deactivated with it, unless it cut over.
	 */
	struct oq_bpf_policy_rec *old;
};

static LIST_HEAD(oq_bpf_policies);
/*
 * ZAPOS: trusted zapux infrastructure, protected: the record of what is
 * attached, observed or pending; no policy may replace its writers.
 */
ZAPOS_PROTECTED_VAR(oqueue_bpf_policies, oq_bpf_policies, ZAPOS_ORDER_FREE);
static DEFINE_MUTEX(oq_bpf_policy_lock);

static struct oq_bpf_policy_rec *oq_bpf_policy_get(const char *name)
{
	struct oq_bpf_policy_rec *r;
	struct oqueue_policy *p;

	lockdep_assert_held(&oq_bpf_policy_lock);
	list_for_each_entry(r, &oq_bpf_policies, node) {
		if (!strcmp(r->name, name)) {
			r->refs++;
			return r;
		}
	}
	r = kzalloc(sizeof(*r), GFP_KERNEL);
	if (!r)
		return ERR_PTR(-ENOMEM);
	p = oqueue_policy_create(name, NULL);
	if (IS_ERR(p)) {
		kfree(r);
		return ERR_CAST(p);
	}
	strscpy(r->name, name);
	r->p = p;
	r->refs = 1;
	list_add_tail(&r->node, &oq_bpf_policies);
	return r;
}
ZAPOS_WRITES(oqueue_bpf_policies, oq_bpf_policy_get);

/* The record of a policy that a registered map names. */
static struct oq_bpf_policy_rec *oq_bpf_policy_find(const char *name)
{
	struct oq_bpf_policy_rec *r;

	lockdep_assert_held(&oq_bpf_policy_lock);
	list_for_each_entry(r, &oq_bpf_policies, node)
		if (!strcmp(r->name, name))
			return r;
	WARN(1, "oqueue: no BPF policy %s\n", name);
	return NULL;
}

static void oq_bpf_policy_put(struct oq_bpf_policy_rec *r)
{
	lockdep_assert_held(&oq_bpf_policy_lock);
	if (--r->refs)
		return;
	oqueue_policy_destroy(r->p);
	list_del(&r->node);
	kfree(r);
}
ZAPOS_WRITES(oqueue_bpf_policies, oq_bpf_policy_put);

/* Copy the policy name at @off in a map's value; empty is allowed. */
int oq_bpf_init_name(void *kdata, const void *udata, u32 off)
{
	const char *u = udata + off;
	char *k = kdata + off;

	if (strnlen(u, OQUEUE_POLICY_NAME_LEN) == OQUEUE_POLICY_NAME_LEN)
		return -EINVAL;
	strscpy(k, u, OQUEUE_POLICY_NAME_LEN);
	return 1;
}

/*
 * A policy map, struct oqueue_bpf_policy: registering it activates the
 * replacements whose maps name the policy, all of them or none; updating its
 * link to another policy's map replaces one policy with the other. Its
 * replacement maps should be registered first: one registered while the
 * policy is active attaches at once.
 *
 * With @warmup, the policy warms up instead (oqueue_policy_warmup()), to
 * take over from the policy whose map the link had, or from the defaults,
 * and proposes to take over when one of its programs calls
 * bpf_oqueue_propose_ready(); the kernel then commits, or aborts (see
 * oqueue_policy_propose_ready()). Until then, the link cannot be updated,
 * and detaching it deactivates both policies.
 *
 * @detach, if set, is the policy's detach protocol (see
 * oqueue_policy_detach()), run when another policy commits over it and by
 * writing "detach <name>" to oqueuefs's "policies": it is called with
 * OQUEUE_DETACH_REQUEST while the policy's replacements are attached, and
 * returns 0 to acknowledge at once, or OQUEUE_DETACH_PENDING to go on
 * deciding until one of its replace() programs calls
 * bpf_oqueue_detach_done(), within OQUEUE_POLICY_TIMEOUT_MS (100 ms), or
 * it is revoked. It is called with OQUEUE_DETACH_FORCED once whenever the
 * policy is deactivated otherwise, while its map is registered.
 *
 * @import and @export are its state handoff; see
 * oqueue_policy_set_state().
 */
struct oqueue_bpf_policy {
	char name[OQUEUE_POLICY_NAME_LEN];
	bool warmup;
	int (*detach)(u32 why);
	int (*import)(void);
	int (*export)(void);
};

static int oq_bpf_policy_detach_stub(u32 why)
{
	return 0;
}

static int oq_bpf_policy_handoff_stub(void)
{
	return 0;
}

static struct oqueue_bpf_policy oq_bpf_policy_stubs = {
	.detach	= oq_bpf_policy_detach_stub,
	.import	= oq_bpf_policy_handoff_stub,
	.export	= oq_bpf_policy_handoff_stub,
};

/* The policy's detach protocol: its map's detach() program. */
static int oq_bpf_policy_detach(struct oqueue_policy *p,
				enum oqueue_detach_reason why, void *data)
{
	struct oqueue_bpf_policy *k = data;

	return k->detach(why);
}

/* Its state handoff: its map's programs, if it has them. */
static int oq_bpf_policy_import(struct oqueue_policy *p, void *data)
{
	struct oqueue_bpf_policy *k = data;

	return k->import ? k->import() : 0;
}

static int oq_bpf_policy_export(struct oqueue_policy *p, void *data)
{
	struct oqueue_bpf_policy *k = data;

	return k->export ? k->export() : 0;
}

static const struct oqueue_policy_state oq_bpf_policy_state = {
	.import	= oq_bpf_policy_import,
	.export	= oq_bpf_policy_export,
};

/*
 * Give @r's policy the detach program and state handoff of map @k, or
 * none for NULL: the kernel calls them only while the map is registered.
 */
static void oq_bpf_policy_set_detach(struct oq_bpf_policy_rec *r,
				     struct oqueue_bpf_policy *k)
{
	oqueue_policy_set_detach(r->p, k && k->detach ?
				 oq_bpf_policy_detach : NULL, k);
	oqueue_policy_set_state(r->p, k ? &oq_bpf_policy_state : NULL, k);
}

static int oq_bpf_policy_init_member(const struct btf_type *t,
				     const struct btf_member *member,
				     void *kdata, const void *udata)
{
	const struct oqueue_bpf_policy *u = udata;
	struct oqueue_bpf_policy *k = kdata;
	u32 moff = __btf_member_bit_offset(t, member) / 8;

	switch (moff) {
	case offsetof(struct oqueue_bpf_policy, name):
		return oq_bpf_init_name(kdata, udata, moff);
	case offsetof(struct oqueue_bpf_policy, warmup):
		k->warmup = u->warmup;
		return 1;
	default:
		return 0;
	}
}

static int oq_bpf_policy_validate(void *kdata)
{
	struct oqueue_bpf_policy *k = kdata;

	return k->name[0] ? oq_bpf_kfuncs_allowed(kdata) : -EINVAL;
}

static int oq_bpf_policy_reg(void *kdata, struct bpf_link *link)
{
	struct oqueue_bpf_policy *k = kdata;
	struct oqueue_kfuncs *kf = oq_bpf_kfuncs(kdata);
	struct oq_bpf_policy_rec *r;
	int err;

	if (IS_ERR(kf))
		return PTR_ERR(kf);
	mutex_lock(&oq_bpf_policy_lock);
	r = oq_bpf_policy_get(k->name);
	if (IS_ERR(r)) {
		kfree(kf);
		err = PTR_ERR(r);
		goto out;
	}
	if (r->has_map) {
		kfree(kf);
		err = -EEXIST;
		oq_bpf_policy_put(r);
		goto out;
	}
	/* Its detach(), import() and export() are the policy's programs. */
	err = oqueue_policy_add_kfuncs(r->p, kf);
	if (err) {
		oq_bpf_policy_put(r);
		goto out;
	}
	/* Before it can be asked to detach. */
	oq_bpf_policy_set_detach(r, k);
	if (k->warmup)
		err = oqueue_policy_warmup(NULL, r->p);
	else
		err = oqueue_policy_activate(r->p);
	if (err) {
		oq_bpf_policy_set_detach(r, NULL);
		oq_bpf_policy_put(r);
	} else {
		r->has_map = true;
	}
out:
	mutex_unlock(&oq_bpf_policy_lock);
	return err;
}

static void oq_bpf_policy_unreg(void *kdata, struct bpf_link *link)
{
	struct oqueue_bpf_policy *k = kdata;
	struct oq_bpf_policy_rec *r;

	mutex_lock(&oq_bpf_policy_lock);
	r = oq_bpf_policy_find(k->name);
	if (r) {
		/*
		 * Ends its warmup, if it still warms up. Its detach program
		 * is told, if it was active: the map is still registered.
		 */
		oqueue_policy_deactivate(r->p);
		oq_bpf_policy_set_detach(r, NULL);
		if (r->old) {
			oqueue_policy_deactivate(r->old->p);
			oq_bpf_policy_put(r->old);
			r->old = NULL;
		}
		r->has_map = false;
		oq_bpf_policy_put(r);
	}
	mutex_unlock(&oq_bpf_policy_lock);
}

static int oq_bpf_policy_update(void *kdata, void *old_kdata,
				struct bpf_link *link)
{
	struct oqueue_bpf_policy *k = kdata, *old = old_kdata;
	struct oqueue_kfuncs *kf = oq_bpf_kfuncs(kdata);
	struct oq_bpf_policy_rec *r, *or;
	int err;

	bool active;

	if (IS_ERR(kf))
		return PTR_ERR(kf);
	mutex_lock(&oq_bpf_policy_lock);
	or = oq_bpf_policy_find(old->name);
	if (!or) {
		err = -EEXIST;
		goto out;
	}
	if (or->old) {
		/* Not before it cuts over, or stops warming up. */
		if (oqueue_policy_warming_up(or->p)) {
			err = -EBUSY;
			goto out;
		}
		oq_bpf_policy_put(or->old);
		or->old = NULL;
	}
	r = oq_bpf_policy_get(k->name);
	if (IS_ERR(r)) {
		err = PTR_ERR(r);
		goto out;
	}
	/* Inactive if revoked: there is nothing to replace. */
	active = oqueue_policy_active(or->p);
	if (r == or || r->has_map) {
		oq_bpf_policy_put(r);
		err = -EEXIST;
		goto out;
	}
	err = oqueue_policy_add_kfuncs(r->p, kf);
	kf = NULL;
	if (err) {
		oq_bpf_policy_put(r);
		goto out;
	}
	oq_bpf_policy_set_detach(r, k);
	if (k->warmup)
		err = oqueue_policy_warmup(active ? or->p : NULL, r->p);
	else if (active)
		err = oqueue_policy_replace(or->p, r->p);
	else
		err = oqueue_policy_activate(r->p);
	if (err) {
		oq_bpf_policy_set_detach(r, NULL);
		oq_bpf_policy_put(r);
		goto out;
	}
	r->has_map = true;
	or->has_map = false;
	/*
	 * Its map may be freed once this returns. Replaced, it was told
	 * already; warmed up over, it is not told when it is deactivated.
	 */
	oq_bpf_policy_set_detach(or, NULL);
	if (k->warmup && active)
		r->old = or;
	else
		oq_bpf_policy_put(or);
out:
	mutex_unlock(&oq_bpf_policy_lock);
	kfree(kf);
	return err;
}

static struct bpf_struct_ops oq_bpf_policy_ops = {
	.verifier_ops	= &oq_bpf_verifier_ops,
	.init		= oq_bpf_init,
	.init_member	= oq_bpf_policy_init_member,
	.validate	= oq_bpf_policy_validate,
	.reg		= oq_bpf_policy_reg,
	.unreg		= oq_bpf_policy_unreg,
	.update		= oq_bpf_policy_update,
	.cfi_stubs	= &oq_bpf_policy_stubs,
	.name		= "oqueue_bpf_policy",
};

/* ---- Replacements and guards ---- */

/* The layout of every struct oqueue_replacement_<name>. */
struct oq_bpf_replacement {
	void				*replace;
	struct oqueue_replaceable	*replaceable;
	char				policy[OQUEUE_POLICY_NAME_LEN];
};

/* The layout of every struct oqueue_guard_<name>. */
struct oq_bpf_guard {
	void				*check;
	struct oqueue_replaceable	*replaceable;
};

/*
 * The layout of every struct oqueue_arg_rewriter_<name>; a struct
 * oqueue_arg_rewriter_guard_<name> is its first two members.
 */
struct oq_bpf_arg_rewriter {
	void				*fn;
	struct oqueue_arg_rewritable		*site;
	char				policy[OQUEUE_POLICY_NAME_LEN];
};

enum oq_bpf_kind {
	OQ_BPF_REPLACEMENT,
	OQ_BPF_GUARD,
	OQ_BPF_ARG_REWRITER,
	OQ_BPF_ARG_REWRITER_GUARD,
};

/* A struct_ops type of a replaceable: its replacements' or its guards'. */
struct oq_bpf_replaceable {
	/* In oq_bpf_replaceables; RCU for the kfunc filter. */
	struct list_head		node;
	/* On a list of entries to free, once off oq_bpf_replaceables. */
	struct list_head		gone;
	enum oq_bpf_kind		kind;
	struct oqueue_replaceable	*c;
	/* The arg-rewritable, for the types of arg-rewriters and their guards. */
	struct oqueue_arg_rewritable		*m;
	/* The module whose BTF has the type, NULL for vmlinux. */
	struct module			*mod;
	/* Only compared: entries go before their module's BTF. */
	const struct btf		*btf;
	/* struct oqueue_replacement_<name> or struct oqueue_guard_<name> */
	u32				type_id;
	/* oqueue_replaceable_<name>(), the kfunc; 0 if it has no BTF. */
	u32				dflt_id;
	/* The type, with the default, or the guard stub. */
	union {
		struct oq_bpf_replacement	replacement;
		struct oq_bpf_guard	guard;
		struct oq_bpf_arg_rewriter	rw;
	} stubs;
	struct bpf_struct_ops		st_ops;
	char				name[];
};

static LIST_HEAD(oq_bpf_replaceables);
ZAPOS_PROTECTED_VAR(oqueue_bpf_types, oq_bpf_replaceables, ZAPOS_ORDER_FREE);
/* Serialises adding and removing entries. */
static DEFINE_MUTEX(oq_bpf_lock);

static struct oq_bpf_replaceable *oq_bpf_find_type(const struct btf_type *t)
{
	struct oq_bpf_replaceable *e;

	list_for_each_entry_rcu(e, &oq_bpf_replaceables, node,
				lockdep_is_held(&oq_bpf_lock)) {
		if (btf_type_by_id(e->btf, e->type_id) == t)
			return e;
	}
	return NULL;
}

/* Both types have @replaceable second, which the kernel sets. */
static int oq_bpf_init_replaceable(const struct btf_type *t, void *kdata)
{
	struct oq_bpf_replaceable *e;

	rcu_read_lock();
	e = oq_bpf_find_type(t);
	if (e)
		((struct oq_bpf_replacement *)kdata)->replaceable = e->c;
	rcu_read_unlock();
	return e ? 1 : -ENOENT;
}

/* Both types of an arg-rewritable have @site second, which the kernel sets. */
static int oq_bpf_init_site(const struct btf_type *t, void *kdata)
{
	struct oq_bpf_replaceable *e;

	rcu_read_lock();
	e = oq_bpf_find_type(t);
	if (e)
		((struct oq_bpf_arg_rewriter *)kdata)->site = e->m;
	rcu_read_unlock();
	return e ? 1 : -ENOENT;
}

static int oq_bpf_replacement_init_member(const struct btf_type *t,
				       const struct btf_member *member,
				       void *kdata, const void *udata)
{
	u32 moff = __btf_member_bit_offset(t, member) / 8;

	switch (moff) {
	case offsetof(struct oq_bpf_replacement, replaceable):
		return oq_bpf_init_replaceable(t, kdata);
	case offsetof(struct oq_bpf_replacement, policy):
		return oq_bpf_init_name(kdata, udata, moff);
	default:
		return 0;
	}
}

static int oq_bpf_replacement_validate(void *kdata)
{
	struct oq_bpf_replacement *k = kdata;

	return k->replace && k->replaceable ? oq_bpf_kfuncs_allowed(kdata) :
	       -EINVAL;
}

static int oq_bpf_replacement_reg(void *kdata, struct bpf_link *link)
{
	struct oq_bpf_replacement *k = kdata;
	struct oqueue_kfuncs *kf = oq_bpf_kfuncs(kdata);
	struct oq_bpf_policy_rec *r;
	int err;

	if (IS_ERR(kf))
		return PTR_ERR(kf);
	if (!k->policy[0])
		return __oqueue_attach_replacement_kf(k->replaceable, k->replace,
						   NULL, kf);
	mutex_lock(&oq_bpf_policy_lock);
	r = oq_bpf_policy_get(k->policy);
	if (IS_ERR(r)) {
		kfree(kf);
		err = PTR_ERR(r);
		goto out;
	}
	err = __oqueue_policy_add_kf(r->p, k->replaceable, k->replace, kf);
	if (err)
		oq_bpf_policy_put(r);
out:
	mutex_unlock(&oq_bpf_policy_lock);
	return err;
}

static void oq_bpf_replacement_unreg(void *kdata, struct bpf_link *link)
{
	struct oq_bpf_replacement *k = kdata;
	struct oq_bpf_policy_rec *r;

	if (!k->policy[0]) {
		__oqueue_detach_replacement(k->replaceable, k->replace);
		return;
	}
	mutex_lock(&oq_bpf_policy_lock);
	r = oq_bpf_policy_find(k->policy);
	if (r) {
		__oqueue_policy_remove(r->p, k->replaceable, k->replace);
		oq_bpf_policy_put(r);
	}
	mutex_unlock(&oq_bpf_policy_lock);
}

static int oq_bpf_replacement_update(void *kdata, void *old_kdata,
				  struct bpf_link *link)
{
	struct oq_bpf_replacement *k = kdata, *old = old_kdata;
	struct oqueue_kfuncs *kf;

	/* Links are only updated with maps of the same type. */
	if (WARN_ON(k->replaceable != old->replaceable))
		return -EINVAL;
	/* A policy's replacements are replaced with the policy. */
	if (k->policy[0] || old->policy[0])
		return -EOPNOTSUPP;
	kf = oq_bpf_kfuncs(kdata);
	if (IS_ERR(kf))
		return PTR_ERR(kf);
	return __oqueue_replace_replacement_kf(k->replaceable, old->replace,
					    k->replace, kf);
}

static int oq_bpf_guard_init_member(const struct btf_type *t,
				    const struct btf_member *member,
				    void *kdata, const void *udata)
{
	u32 moff = __btf_member_bit_offset(t, member) / 8;

	if (moff != offsetof(struct oq_bpf_guard, replaceable))
		return 0;
	return oq_bpf_init_replaceable(t, kdata);
}

static int oq_bpf_guard_validate(void *kdata)
{
	struct oq_bpf_guard *k = kdata;

	if (!k->check) {
		pr_warn("oqueue: struct_ops map %u: a guard needs a check program\n",
			bpf_struct_ops_id(kdata));
		return -EINVAL;
	}
	return k->replaceable ? oq_bpf_kfuncs_allowed(kdata) : -EINVAL;
}

static int oq_bpf_guard_reg(void *kdata, struct bpf_link *link)
{
	struct oq_bpf_guard *k = kdata;

	return __oqueue_attach_guard(k->replaceable, k->check, NULL);
}

static void oq_bpf_guard_unreg(void *kdata, struct bpf_link *link)
{
	struct oq_bpf_guard *k = kdata;

	__oqueue_detach_guard(k->replaceable, k->check);
	oq_bpf_reset_after(kdata, "guard-detached", k->replaceable->name);
}

/* Replace a guard with another, leaving no call unchecked. */
static int oq_bpf_guard_update(void *kdata, void *old_kdata,
			       struct bpf_link *link)
{
	struct oq_bpf_guard *k = kdata, *old = old_kdata;

	/* Links are only updated with maps of the same type. */
	if (WARN_ON(k->replaceable != old->replaceable))
		return -EINVAL;
	return __oqueue_replace_guard(k->replaceable, old->check, k->check,
				      NULL);
}

static int oq_bpf_rw_init_member(const struct btf_type *t,
				  const struct btf_member *member,
				  void *kdata, const void *udata)
{
	u32 moff = __btf_member_bit_offset(t, member) / 8;

	switch (moff) {
	case offsetof(struct oq_bpf_arg_rewriter, site):
		return oq_bpf_init_site(t, kdata);
	case offsetof(struct oq_bpf_arg_rewriter, policy):
		return oq_bpf_init_name(kdata, udata, moff);
	default:
		return 0;
	}
}

static int oq_bpf_rw_validate(void *kdata)
{
	struct oq_bpf_arg_rewriter *k = kdata;

	return k->fn && k->site ? oq_bpf_kfuncs_allowed(kdata) : -EINVAL;
}

/* Only the arg-rewriter type has a policy member. */
static int oq_bpf_arg_rewriter_reg(void *kdata, struct bpf_link *link)
{
	struct oq_bpf_arg_rewriter *k = kdata;
	struct oqueue_kfuncs *kf = oq_bpf_kfuncs(kdata);
	struct oq_bpf_policy_rec *r;
	int err;

	if (IS_ERR(kf))
		return PTR_ERR(kf);
	if (!k->policy[0])
		return __oqueue_attach_arg_rewriter_kf(k->site, k->fn, NULL, kf);
	mutex_lock(&oq_bpf_policy_lock);
	r = oq_bpf_policy_get(k->policy);
	if (IS_ERR(r)) {
		kfree(kf);
		err = PTR_ERR(r);
		goto out;
	}
	err = __oqueue_policy_add_arg_rewriter_kf(r->p, k->site, k->fn, kf);
	if (err)
		oq_bpf_policy_put(r);
out:
	mutex_unlock(&oq_bpf_policy_lock);
	return err;
}

static void oq_bpf_arg_rewriter_unreg(void *kdata, struct bpf_link *link)
{
	struct oq_bpf_arg_rewriter *k = kdata;
	struct oq_bpf_policy_rec *r;

	if (!k->policy[0]) {
		__oqueue_detach_arg_rewriter(k->site, k->fn);
		return;
	}
	mutex_lock(&oq_bpf_policy_lock);
	r = oq_bpf_policy_find(k->policy);
	if (r) {
		__oqueue_policy_remove_arg_rewriter(r->p, k->site, k->fn);
		oq_bpf_policy_put(r);
	}
	mutex_unlock(&oq_bpf_policy_lock);
}

static int oq_bpf_arg_rewriter_guard_reg(void *kdata, struct bpf_link *link)
{
	struct oq_bpf_arg_rewriter *k = kdata;

	return __oqueue_attach_arg_rewriter_guard(k->site, k->fn, NULL);
}

static void oq_bpf_arg_rewriter_guard_unreg(void *kdata, struct bpf_link *link)
{
	struct oq_bpf_arg_rewriter *k = kdata;

	__oqueue_detach_arg_rewriter_guard(k->site, k->fn);
	oq_bpf_reset_after(kdata, "guard-detached", k->site->name);
}

static int oq_bpf_arg_rewriter_guard_update(void *kdata, void *old_kdata,
					    struct bpf_link *link)
{
	struct oq_bpf_arg_rewriter *k = kdata, *old = old_kdata;

	if (WARN_ON(k->site != old->site))
		return -EINVAL;
	return __oqueue_replace_arg_rewriter_guard(k->site, old->fn, k->fn,
						   NULL);
}

/*
 * The default of a replaceable is a kfunc for the replacements and decision
 * guards of that replaceable only: anywhere else, its caller's locks and
 * context are not those it expects, and an exit guard calling it would
 * make the call a second time.
 */
static int oq_bpf_kfunc_filter(const struct bpf_prog *prog, u32 kfunc_id)
{
	struct oq_bpf_replaceable *e;
	bool ours = false, allowed = false;

	rcu_read_lock();
	list_for_each_entry_rcu(e, &oq_bpf_replaceables, node) {
		if (e->dflt_id != kfunc_id)
			continue;
		ours = true;
		if (prog->type == BPF_PROG_TYPE_STRUCT_OPS &&
		    prog->aux->attach_btf == e->btf &&
		    prog->aux->attach_btf_id == e->type_id &&
		    (e->kind != OQ_BPF_GUARD || e->c->has_ret))
			allowed = true;
	}
	rcu_read_unlock();
	return ours && !allowed ? -EACCES : 0;
}

/* The replacement type that @prog is a program of, if any. Under RCU. */
static struct oq_bpf_replaceable *oq_bpf_replacement_type(const struct bpf_prog *prog)
{
	struct oq_bpf_replaceable *e;

	if (prog->type != BPF_PROG_TYPE_STRUCT_OPS)
		return NULL;
	list_for_each_entry_rcu(e, &oq_bpf_replaceables, node) {
		if (e->kind == OQ_BPF_REPLACEMENT &&
		    prog->aux->attach_btf == e->btf &&
		    prog->aux->attach_btf_id == e->type_id)
			return e;
	}
	return NULL;
}

/* replace() is the first member of every replacement type. */
#define OQ_BPF_REPLACE_IDX	0

/**
 * oqueue_bpf_prog_replaceable() - The replaceable a replace() program is of
 * @prog: a BPF program being verified
 *
 * For the filters of kfuncs that only the replacements of some replaceables
 * may call, such as the side actions a subsystem offers them.
 *
 * Return: the replaceable, or NULL if @prog is not a replace() program.
 */
struct oqueue_replaceable *oqueue_bpf_prog_replaceable(const struct bpf_prog *prog)
{
	struct oq_bpf_replaceable *e;
	struct oqueue_replaceable *c = NULL;

	rcu_read_lock();
	e = oq_bpf_replacement_type(prog);
	if (e && prog->expected_attach_type == OQ_BPF_REPLACE_IDX)
		c = e->c;
	rcu_read_unlock();
	return c;
}
EXPORT_SYMBOL_GPL(oqueue_bpf_prog_replaceable);

/*
 * The replace() programs of a replaceable of actions may return only its
 * actions: not OQUEUE_ACT_DONE, since they cannot make the change
 * themselves.
 */
static int oq_bpf_replacement_retval_range(const struct bpf_prog *prog,
					struct bpf_retval_range *range)
{
	struct oqueue_replaceable *c = oqueue_bpf_prog_replaceable(prog);

	if (!c || !c->nr_acts)
		return -ENOENT;
	range->minval = 0;
	range->maxval = c->nr_acts - 1;
	return 0;
}

__bpf_kfunc_start_defs();

/**
 * bpf_oqueue_propose_ready() - Propose that a warming-up policy take over
 * @name__str: a replaceable or arg-rewritable function the policy will take over
 *
 * From any program of the policy, such as one of its observers, or a
 * syscall program: proposes that the policy that warms up (see struct
 * oqueue_bpf_policy) to take over @name is ready. The kernel then commits
 * the proposal, from a workqueue, so the policy takes over every function
 * at once, or aborts it, with the reason in oqueuefs's "policies". Any
 * context.
 *
 * Return: OQUEUE_COMMIT_QUEUED (1), -EALREADY if a proposal is queued
 * already, -EINVAL if no policy warms up to take over @name, or -ENOENT
 * if there is no such function.
 */
__bpf_kfunc int bpf_oqueue_propose_ready(const char *name__str)
{
	struct oq_bpf_replaceable *e;
	int err = -ENOENT;

	rcu_read_lock();
	list_for_each_entry_rcu(e, &oq_bpf_replaceables, node) {
		if (e->kind == OQ_BPF_REPLACEMENT && !strcmp(e->c->name, name__str)) {
			err = __oqueue_propose_ready(e->c);
			break;
		}
		if (e->kind == OQ_BPF_ARG_REWRITER && !strcmp(e->m->name, name__str)) {
			err = __oqueue_propose_ready_arg_rewritable(e->m);
			break;
		}
	}
	rcu_read_unlock();
	return err;
}

__bpf_kfunc_end_defs();

BTF_KFUNCS_START(oq_bpf_propose_ids)
BTF_ID_FLAGS(func, bpf_oqueue_propose_ready, KF_ZAPOS_TRUSTED)
BTF_KFUNCS_END(oq_bpf_propose_ids)

static const struct btf_kfunc_id_set oq_bpf_propose_set = {
	.owner	= THIS_MODULE,
	.set	= &oq_bpf_propose_ids,
};

__bpf_kfunc_start_defs();

/**
 * bpf_oqueue_detach_done() - Acknowledge a request to detach
 * @aux: the calling program's, which the verifier supplies: pass NULL
 *
 * From a replace() program of a policy whose detach() returned
 * OQUEUE_DETACH_PENDING (see struct oqueue_bpf_policy): the policy is
 * deactivated, as if detach() had returned 0, unless it is past its
 * OQUEUE_POLICY_TIMEOUT_MS and revoked. Nothing if it is not asked to
 * detach. Any context.
 */
__bpf_kfunc void bpf_oqueue_detach_done(struct bpf_prog_aux *aux)
{
	struct oq_bpf_replaceable *e;

	rcu_read_lock();
	e = oq_bpf_replacement_type(aux->prog);
	if (e && aux->prog->expected_attach_type == OQ_BPF_REPLACE_IDX)
		__oqueue_detach_done(e->c);
	rcu_read_unlock();
}

__bpf_kfunc_end_defs();

BTF_KFUNCS_START(oq_bpf_detach_ids)
BTF_ID_FLAGS(func, bpf_oqueue_detach_done, KF_ZAPOS_TRUSTED)
BTF_KFUNCS_END(oq_bpf_detach_ids)

/* bpf_oqueue_detach_done() is for replace() programs only. */
static int oq_bpf_detach_filter(const struct bpf_prog *prog, u32 kfunc_id)
{
	if (!btf_id_set8_contains(&oq_bpf_detach_ids, kfunc_id))
		return 0;
	return oqueue_bpf_prog_replaceable(prog) ? 0 : -EACCES;
}

static const struct btf_kfunc_id_set oq_bpf_detach_set = {
	.owner	= THIS_MODULE,
	.set	= &oq_bpf_detach_ids,
	.filter	= oq_bpf_detach_filter,
};

static const char *const oq_bpf_prefix[] = {
	[OQ_BPF_REPLACEMENT]	= "oqueue_replacement_",
	[OQ_BPF_GUARD]		= "oqueue_guard_",
	[OQ_BPF_ARG_REWRITER]	= "oqueue_arg_rewriter_",
	[OQ_BPF_ARG_REWRITER_GUARD]	= "oqueue_arg_rewriter_guard_",
};

/*
 * Make @c's replacements or guards a struct_ops type in @btf, the BTF of @mod.
 * Adds the default to @set, if it is in BTF, for the caller to register as
 * kfuncs.
 */
static int oq_bpf_add_type(struct oqueue_replaceable *c, enum oq_bpf_kind kind,
			   struct module *mod, const struct btf *btf,
			   struct btf_id_set8 *set)
{
	const char *prefix = oq_bpf_prefix[kind];
	struct oq_bpf_replaceable *e;
	char dflt[KSYM_NAME_LEN];
	s32 id;
	int err;

	if (kind == OQ_BPF_GUARD && !c->guard_stub)
		return 0;
	e = kzalloc(struct_size(e, name, strlen(prefix) + strlen(c->name) + 1),
		    GFP_KERNEL);
	if (!e)
		return -ENOMEM;
	sprintf(e->name, "%s%s", prefix, c->name);
	id = btf_find_by_name_kind(btf, e->name, BTF_KIND_STRUCT);
	if (id < 0) {
		/* Not from <linux/oqueue_replace.h> with CONFIG_OQUEUE_BPF. */
		kfree(e);
		return id;
	}
	e->kind = kind;
	e->c = c;
	e->mod = mod;
	e->btf = btf;
	e->type_id = id;
	snprintf(dflt, sizeof(dflt), "oqueue_replaceable_%s", c->name);
	id = btf_find_by_name_kind(btf, dflt, BTF_KIND_FUNC);
	e->dflt_id = id > 0 ? id : 0;

	e->st_ops = (struct bpf_struct_ops) {
		.verifier_ops	= &oq_bpf_verifier_ops,
		.init		= oq_bpf_init,
		.check_member	= oq_bpf_check_member,
		.cfi_stubs	= &e->stubs,
		.owner		= mod,
		.name		= e->name,
	};
	if (kind == OQ_BPF_REPLACEMENT) {
		e->stubs.replacement.replace = c->dflt;
		e->st_ops.init_member = oq_bpf_replacement_init_member;
		e->st_ops.validate = oq_bpf_replacement_validate;
		e->st_ops.reg = oq_bpf_replacement_reg;
		e->st_ops.unreg = oq_bpf_replacement_unreg;
		e->st_ops.update = oq_bpf_replacement_update;
		e->st_ops.get_retval_range = oq_bpf_replacement_retval_range;
	} else {
		e->stubs.guard.check = c->guard_stub;
		e->st_ops.init_member = oq_bpf_guard_init_member;
		e->st_ops.validate = oq_bpf_guard_validate;
		e->st_ops.reg = oq_bpf_guard_reg;
		e->st_ops.unreg = oq_bpf_guard_unreg;
		e->st_ops.update = oq_bpf_guard_update;
	}

	/* Before registering: maps can be made as soon as it is. */
	mutex_lock(&oq_bpf_lock);
	list_add_tail_rcu(&e->node, &oq_bpf_replaceables);
	mutex_unlock(&oq_bpf_lock);

	err = __register_bpf_struct_ops(&e->st_ops);
	if (err) {
		pr_warn("oqueue: cannot make %s a struct_ops type: %d\n",
			e->name, err);
		mutex_lock(&oq_bpf_lock);
		list_del_rcu(&e->node);
		mutex_unlock(&oq_bpf_lock);
		synchronize_rcu();
		kfree(e);
		return err;
	}
	/*
	 * The default of a replaceable of actions makes the change, which
	 * a BPF replacement would then have no action left to return for.
	 */
	if (kind == OQ_BPF_REPLACEMENT && e->dflt_id && !c->nr_acts) {
		set->pairs[set->cnt].id = e->dflt_id;
		set->pairs[set->cnt].flags = 0;
		set->cnt++;
	}
	return 0;
}
ZAPOS_WRITES(oqueue_bpf_types, oq_bpf_add_type);

static void oq_bpf_add_replaceable(struct oqueue_replaceable *c,
				  struct module *mod, const struct btf *btf,
				  struct btf_id_set8 *set)
{
	if (!oq_bpf_add_type(c, OQ_BPF_REPLACEMENT, mod, btf, set))
		oq_bpf_add_type(c, OQ_BPF_GUARD, mod, btf, set);
}

/*
 * Make @m's arg-rewriters or their guard a struct_ops type in @btf, the BTF of
 * @mod.
 */
static int oq_bpf_add_rw_type(struct oqueue_arg_rewritable *m, enum oq_bpf_kind kind,
			       struct module *mod, const struct btf *btf)
{
	const char *prefix = oq_bpf_prefix[kind];
	struct oq_bpf_replaceable *e;
	s32 id;
	int err;

	e = kzalloc(struct_size(e, name, strlen(prefix) + strlen(m->name) + 1),
		    GFP_KERNEL);
	if (!e)
		return -ENOMEM;
	sprintf(e->name, "%s%s", prefix, m->name);
	id = btf_find_by_name_kind(btf, e->name, BTF_KIND_STRUCT);
	if (id < 0) {
		/* Not from <linux/oqueue_arg_rewrite.h> with CONFIG_OQUEUE_BPF. */
		kfree(e);
		return id;
	}
	e->kind = kind;
	e->m = m;
	e->mod = mod;
	e->btf = btf;
	e->type_id = id;
	e->st_ops = (struct bpf_struct_ops) {
		.verifier_ops	= &oq_bpf_verifier_ops,
		.init		= oq_bpf_init,
		.check_member	= oq_bpf_check_member,
		.cfi_stubs	= &e->stubs,
		.owner		= mod,
		.name		= e->name,
		.init_member	= oq_bpf_rw_init_member,
		.validate	= oq_bpf_rw_validate,
	};
	if (kind == OQ_BPF_ARG_REWRITER) {
		e->stubs.rw.fn = m->arg_rewriter_stub;
		e->st_ops.reg = oq_bpf_arg_rewriter_reg;
		e->st_ops.unreg = oq_bpf_arg_rewriter_unreg;
	} else {
		e->stubs.rw.fn = m->guard_stub;
		e->st_ops.reg = oq_bpf_arg_rewriter_guard_reg;
		e->st_ops.unreg = oq_bpf_arg_rewriter_guard_unreg;
		e->st_ops.update = oq_bpf_arg_rewriter_guard_update;
	}

	/* Before registering: maps can be made as soon as it is. */
	mutex_lock(&oq_bpf_lock);
	list_add_tail_rcu(&e->node, &oq_bpf_replaceables);
	mutex_unlock(&oq_bpf_lock);

	err = __register_bpf_struct_ops(&e->st_ops);
	if (err) {
		pr_warn("oqueue: cannot make %s a struct_ops type: %d\n",
			e->name, err);
		mutex_lock(&oq_bpf_lock);
		list_del_rcu(&e->node);
		mutex_unlock(&oq_bpf_lock);
		synchronize_rcu();
		kfree(e);
	}
	return err;
}
ZAPOS_WRITES(oqueue_bpf_types, oq_bpf_add_rw_type);

static void oq_bpf_add_arg_rewritable(struct oqueue_arg_rewritable *m, struct module *mod,
			       const struct btf *btf)
{
	if (!oq_bpf_add_rw_type(m, OQ_BPF_ARG_REWRITER, mod, btf))
		oq_bpf_add_rw_type(m, OQ_BPF_ARG_REWRITER_GUARD, mod, btf);
}

static struct btf_id_set8 *oq_bpf_alloc_set(unsigned int n)
{
	struct btf_id_set8 *set;

	set = kzalloc(struct_size(set, pairs, n), GFP_KERNEL);
	if (set)
		set->flags = BTF_SET8_KFUNCS;
	return set;
}

static void oq_bpf_register_kfuncs(struct module *mod,
				   struct btf_id_set8 *set)
{
	struct btf_kfunc_id_set kset = {
		.owner	= mod,
		.set	= set,
		.filter	= oq_bpf_kfunc_filter,
	};
	int err;

	if (!set->cnt)
		return;
	/* The pairs are copied into the BTF's own set. */
	err = register_btf_kfunc_id_set(BPF_PROG_TYPE_STRUCT_OPS, &kset);
	if (err)
		pr_warn("oqueue: cannot register defaults of %s as kfuncs: %d\n",
			mod ? mod->name : "vmlinux", err);
}

/* Built-in replaceables. */
struct oq_bpf_builtin {
	struct btf		*btf;
	struct btf_id_set8	*set;
	unsigned int		nr;
};

static int oq_bpf_count_builtin(struct oqueue_replaceable *c, void *data)
{
	struct oq_bpf_builtin *b = data;

	if (!c->mod)
		b->nr++;
	return 0;
}

static int oq_bpf_add_builtin(struct oqueue_replaceable *c, void *data)
{
	struct oq_bpf_builtin *b = data;

	if (!c->mod)
		oq_bpf_add_replaceable(c, NULL, b->btf, b->set);
	return 0;
}

static int oq_bpf_add_builtin_arg_rewritable(struct oqueue_arg_rewritable *m, void *data)
{
	struct oq_bpf_builtin *b = data;

	if (!m->mod)
		oq_bpf_add_arg_rewritable(m, NULL, b->btf);
	return 0;
}

/* Replaceables of modules, while they are loaded. */
static void oq_bpf_module_coming(struct module *mod)
{
	struct oqueue_replaceable *c;
	struct btf_id_set8 *set;
	struct btf *btf;
	unsigned int i;

	btf = btf_get_module_btf(mod);
	if (IS_ERR_OR_NULL(btf))
		return;
	set = oq_bpf_alloc_set(mod->num_oqueue_static_sites);
	if (!set)
		goto out;
	for (i = 0; i < mod->num_oqueue_static_sites; i++) {
		struct oqueue_static_site *s = mod->oqueue_static_sites[i];

		c = s->replaceable;
		if (c && !s->exit && c->mod == mod)
			oq_bpf_add_replaceable(c, mod, btf, set);
		if (s->arg_rewritable && s->arg_rewritable->mod == mod)
			oq_bpf_add_arg_rewritable(s->arg_rewritable, mod, btf);
	}
	oq_bpf_register_kfuncs(mod, set);
	kfree(set);
out:
	btf_put(btf);
}

static void oq_bpf_module_going(struct module *mod)
{
	struct oq_bpf_replaceable *e, *tmp;
	LIST_HEAD(gone);

	mutex_lock(&oq_bpf_lock);
	list_for_each_entry_safe(e, tmp, &oq_bpf_replaceables, node) {
		if (e->mod == mod) {
			list_del_rcu(&e->node);
			list_add(&e->gone, &gone);
		}
	}
	mutex_unlock(&oq_bpf_lock);
	if (list_empty(&gone))
		return;
	synchronize_rcu();
	/*
	 * The module's BTF, which the struct_ops types are in, goes with it,
	 * as for struct_ops types that modules register themselves.
	 */
	list_for_each_entry_safe(e, tmp, &gone, gone)
		kfree(e);
}
ZAPOS_WRITES(oqueue_bpf_types, oq_bpf_module_going);

static int oq_bpf_module_notify(struct notifier_block *nb,
				unsigned long state, void *data)
{
	struct module *mod = data;

	if (!mod->num_oqueue_static_sites)
		return NOTIFY_DONE;
	if (state == MODULE_STATE_COMING)
		oq_bpf_module_coming(mod);
	else if (state == MODULE_STATE_GOING)
		oq_bpf_module_going(mod);
	return NOTIFY_DONE;
}

/*
 * After the BTF notifier, which adds the module's BTF, and fn.c's, which
 * claims replaceables for livepatches.
 */
static struct notifier_block oq_bpf_module_nb = {
	.notifier_call	= oq_bpf_module_notify,
	.priority	= -1,
};

/* ---- Observers ---- */

#define OQUEUE_BPF_PATH_MAX	128

/*
 * The members an observer of one OQueue has, first in both struct
 * oqueue_bpf_observer and struct oqueue_bpf_guard. Exactly one program
 * must match the OQueue's elements: entry for a function's entry OQueue,
 * exit for its exit OQueue, elem for any other, with the element's size.
 * @mode defaults to inline; deferred callbacks consume byte snapshots, not
 * references to the objects described by elements. The *_sleepable
 * members are only usable in deferred mode. @elem_size is set by the
 * kernel.
 */
#define OQ_BPF_OBSERVE_MEMBERS						\
	void (*entry)(const struct oqueue_fn_entry *e);			\
	void (*exit)(const struct oqueue_fn_exit *e);			\
	void (*elem)(const void *elem, u32 size);			\
	void (*entry_sleepable)(const struct oqueue_fn_entry *e);	\
	void (*exit_sleepable)(const struct oqueue_fn_exit *e);		\
	void (*elem_sleepable)(const void *elem, u32 size);		\
	char path[OQUEUE_BPF_PATH_MAX];					\
	u32 mode;							\
	u32 elem_size

/* Either map, as its observer callbacks see it. */
struct oq_bpf_observe {
	OQ_BPF_OBSERVE_MEMBERS;
};

/*
 * A BPF observer of the OQueue at @path ("fn.vfs_read.entry"); see
 * OQ_BPF_OBSERVE_MEMBERS. With @policy, it is a member of that policy
 * (<linux/oqueue_policy_observer.h>), attached while the policy warms
 * up or is active, as the policy's replacement maps are; else it is attached at
 * once. @observer and @member are set by the kernel.
 */
struct oqueue_bpf_observer {
	OQ_BPF_OBSERVE_MEMBERS;
	struct oqueue_callback_observer *observer;
	char policy[OQUEUE_POLICY_NAME_LEN];
	struct oqueue_policy_observer *member;
};

static void oqueue_bpf_observer__entry(const struct oqueue_fn_entry *e) { }
static void oqueue_bpf_observer__exit(const struct oqueue_fn_exit *e) { }
static void oqueue_bpf_observer__elem(const void *elem, u32 size) { }

static struct oqueue_bpf_observer oq_bpf_observer_stubs = {
	.entry	= oqueue_bpf_observer__entry,
	.exit	= oqueue_bpf_observer__exit,
	.elem	= oqueue_bpf_observer__elem,
	.entry_sleepable	= oqueue_bpf_observer__entry,
	.exit_sleepable	= oqueue_bpf_observer__exit,
	.elem_sleepable	= oqueue_bpf_observer__elem,
};

static void oq_bpf_observe_entry(const void *elem, void *data)
{
	struct oq_bpf_observe *o = data;

	o->entry(elem);
}

static void oq_bpf_observe_exit(const void *elem, void *data)
{
	struct oq_bpf_observe *o = data;

	o->exit(elem);
}

static void oq_bpf_observe_elem(const void *elem, void *data)
{
	struct oq_bpf_observe *o = data;

	o->elem(elem, o->elem_size);
}

static void oq_bpf_observe_entry_sleepable(const void *elem, void *data)
{
	struct oq_bpf_observe *o = data;

	o->entry_sleepable(elem);
}

static void oq_bpf_observe_exit_sleepable(const void *elem, void *data)
{
	struct oq_bpf_observe *o = data;

	o->exit_sleepable(elem);
}

static void oq_bpf_observe_elem_sleepable(const void *elem, void *data)
{
	struct oq_bpf_observe *o = data;

	o->elem_sleepable(elem, o->elem_size);
}

static int oq_bpf_observer_check_member(const struct btf_type *t,
					const struct btf_member *member,
					const struct bpf_prog *prog)
{
	u32 moff = __btf_member_bit_offset(t, member) / 8;

	switch (moff) {
	case offsetof(struct oq_bpf_observe, entry_sleepable):
	case offsetof(struct oq_bpf_observe, exit_sleepable):
	case offsetof(struct oq_bpf_observe, elem_sleepable):
		return 0;
	default:
		return oq_bpf_check_member(t, member, prog);
	}
}

static u32 oq_bpf_base_mode(u32 mode)
{
	return mode & ~OQUEUE_OBSERVER_TIMESTAMPS;
}

/* Inline or deferred, optionally reading timestamps. */
static bool oq_bpf_mode_valid(u32 mode)
{
	return oq_bpf_base_mode(mode) == OQUEUE_OBSERVER_INLINE ||
	       oq_bpf_base_mode(mode) == OQUEUE_OBSERVER_DEFERRED;
}

/* Copy @path or @mode, at @moff of either map; 0 for another member. */
static int oq_bpf_observe_init_member(u32 moff, void *kdata, const void *udata)
{
	const struct oq_bpf_observe *u = udata;
	struct oq_bpf_observe *k = kdata;

	switch (moff) {
	case offsetof(struct oq_bpf_observe, path):
		if (strnlen(u->path, sizeof(u->path)) == sizeof(u->path))
			return -EINVAL;
		strscpy(k->path, u->path);
		return 1;
	case offsetof(struct oq_bpf_observe, mode):
		if (!oq_bpf_mode_valid(u->mode))
			return -EINVAL;
		k->mode = u->mode;
		return 1;
	default:
		return 0;
	}
}

static int oq_bpf_observer_init_member(const struct btf_type *t,
				       const struct btf_member *member,
				       void *kdata, const void *udata)
{
	u32 moff = __btf_member_bit_offset(t, member) / 8;

	if (moff == offsetof(struct oqueue_bpf_observer, policy))
		return oq_bpf_init_name(kdata, udata, moff);
	return oq_bpf_observe_init_member(moff, kdata, udata);
}

/* How many observer programs @o has. */
static unsigned int oq_bpf_observe_callbacks(const struct oq_bpf_observe *o)
{
	return !!o->entry + !!o->exit + !!o->elem + !!o->entry_sleepable +
	       !!o->exit_sleepable + !!o->elem_sleepable;
}

/* One program, for an OQueue at @path, in a mode it can run in. */
static int oq_bpf_observe_validate(const struct oq_bpf_observe *o)
{
	if (!oq_bpf_mode_valid(o->mode))
		return -EINVAL;
	if (oq_bpf_observe_callbacks(o) != 1 || !o->path[0])
		return -EINVAL;
	if (oq_bpf_base_mode(o->mode) == OQUEUE_OBSERVER_INLINE &&
	    (o->entry_sleepable || o->exit_sleepable || o->elem_sleepable))
		return -EINVAL;
	return 0;
}

static int oq_bpf_observer_validate(void *kdata)
{
	return oq_bpf_observe_validate(kdata) ?: oq_bpf_kfuncs_allowed(kdata);
}

/*
 * The callback that runs @o's program for the elements of the OQueue at
 * its path, setting its @elem_size: -EINVAL if it has no program for them.
 */
static int oq_bpf_observe_fn(struct oq_bpf_observe *o, oqueue_observer_fn *fn)
{
	struct oqueue *q;

	q = oqueue_find(o->path);
	if (IS_ERR(q))
		return PTR_ERR(q);
	*fn = NULL;
	switch (oqueue_fn_kind(q)) {
	case 0:
		if (o->entry)
			*fn = oq_bpf_observe_entry;
		else if (o->entry_sleepable)
			*fn = oq_bpf_observe_entry_sleepable;
		break;
	case 1:
		if (o->exit)
			*fn = oq_bpf_observe_exit;
		else if (o->exit_sleepable)
			*fn = oq_bpf_observe_exit_sleepable;
		break;
	default:
		if (o->elem)
			*fn = oq_bpf_observe_elem;
		else if (o->elem_sleepable)
			*fn = oq_bpf_observe_elem_sleepable;
		o->elem_size = q->type->size;
		break;
	}
	oqueue_put(q);
	return *fn ? 0 : -EINVAL;
}

/* Make @o a member of its policy, which it attaches with. */
static int oq_bpf_observer_join(struct oqueue_bpf_observer *o,
				oqueue_observer_fn fn)
{
	struct oqueue_kfuncs *kf = oq_bpf_kfuncs(o);
	struct oqueue_policy_observer *m;
	struct oq_bpf_policy_rec *r;
	int err = 0;

	if (IS_ERR(kf))
		return PTR_ERR(kf);
	mutex_lock(&oq_bpf_policy_lock);
	r = oq_bpf_policy_get(o->policy);
	if (IS_ERR(r)) {
		kfree(kf);
		err = PTR_ERR(r);
		goto out;
	}
	/* What it writes through kfuncs, the policy's throw-out recovers. */
	err = oqueue_policy_add_kfuncs(r->p, kf);
	if (err) {
		oq_bpf_policy_put(r);
		goto out;
	}
	m = oqueue_policy_add_observer(r->p, o->path, o->mode, fn, o);
	if (IS_ERR(m)) {
		err = PTR_ERR(m);
		oq_bpf_policy_put(r);
	} else {
		o->member = m;
	}
out:
	mutex_unlock(&oq_bpf_policy_lock);
	return err;
}

/**
 * oq_bpf_member_add() - Make a map a member of the policy named @policy
 * @policy: the name, which the member holds until oq_bpf_member_remove()
 * @kdata: the map, whose kfuncs the policy's throw-out then recovers
 * @ops: as for oqueue_policy_add_member()
 * @data: passed to @ops
 *
 * For the members of bpf_weak.c. Process context.
 *
 * Return: the member, or an ERR_PTR.
 */
struct oqueue_policy_observer *
oq_bpf_member_add(const char *policy, const void *kdata,
		  const struct oqueue_policy_member_ops *ops, void *data)
{
	struct oqueue_kfuncs *kf = oq_bpf_kfuncs(kdata);
	struct oqueue_policy_observer *m;
	struct oq_bpf_policy_rec *r;
	int err;

	if (IS_ERR(kf))
		return ERR_CAST(kf);
	mutex_lock(&oq_bpf_policy_lock);
	r = oq_bpf_policy_get(policy);
	if (IS_ERR(r)) {
		kfree(kf);
		m = ERR_CAST(r);
		goto out;
	}
	err = oqueue_policy_add_kfuncs(r->p, kf);
	m = err ? ERR_PTR(err) : oqueue_policy_add_member(r->p, ops, data);
	if (IS_ERR(m))
		oq_bpf_policy_put(r);
out:
	mutex_unlock(&oq_bpf_policy_lock);
	return m;
}

/* Remove a member of oq_bpf_member_add(), and let go of its policy. */
void oq_bpf_member_remove(const char *policy, struct oqueue_policy_observer *m)
{
	struct oq_bpf_policy_rec *r;

	mutex_lock(&oq_bpf_policy_lock);
	oqueue_policy_remove_observer(m);
	r = oq_bpf_policy_find(policy);
	if (r)
		oq_bpf_policy_put(r);
	mutex_unlock(&oq_bpf_policy_lock);
}

static int oq_bpf_observer_reg(void *kdata, struct bpf_link *link)
{
	struct oqueue_bpf_observer *o = kdata;
	struct oqueue_callback_observer *observer;
	oqueue_observer_fn fn;
	struct oqueue *q;
	int err;

	err = oq_bpf_observer_validate(o);
	if (!err)
		err = oq_bpf_observe_fn((struct oq_bpf_observe *)o, &fn);
	if (err)
		return err;
	if (o->policy[0])
		return oq_bpf_observer_join(o, fn);

	q = oqueue_find(o->path);
	if (IS_ERR(q))
		return PTR_ERR(q);
	observer = oqueue_attach_observer(q, o->mode, fn, o);
	oqueue_put(q);
	if (IS_ERR(observer))
		return PTR_ERR(observer);
	o->observer = observer;
	return 0;
}

static void oq_bpf_observer_unreg(void *kdata, struct bpf_link *link)
{
	struct oqueue_bpf_observer *o = kdata;
	struct oqueue_callback_stats stats;
	struct oq_bpf_policy_rec *r;

	if (o->member) {
		mutex_lock(&oq_bpf_policy_lock);
		oqueue_policy_remove_observer(o->member);
		o->member = NULL;
		r = oq_bpf_policy_find(o->policy);
		if (r)
			oq_bpf_policy_put(r);
		mutex_unlock(&oq_bpf_policy_lock);
		return;
	}
	oqueue_detach_observer(o->observer, &stats);
	o->observer = NULL;
	if (oq_bpf_base_mode(o->mode) == OQUEUE_OBSERVER_DEFERRED)
		pr_info("oqueue: observer path=%s mode=deferred queued=%llu delivered=%llu revoked=%u\n",
			o->path, (unsigned long long)stats.queued,
			(unsigned long long)stats.delivered, stats.revoked);
	oq_bpf_reset_after(kdata, "observer-detached", o->path);
}

static struct bpf_struct_ops oq_bpf_observer_ops = {
	.verifier_ops	= &oq_bpf_verifier_ops,
	.init		= oq_bpf_init,
	.check_member	= oq_bpf_observer_check_member,
	.init_member	= oq_bpf_observer_init_member,
	.validate	= oq_bpf_observer_validate,
	.reg		= oq_bpf_observer_reg,
	.unreg		= oq_bpf_observer_unreg,
	.cfi_stubs	= &oq_bpf_observer_stubs,
	.name		= "oqueue_bpf_observer",
};

/* ---- Guards of policies ---- */

/*
 * A BPF guard of the policies named @policy (<linux/oqueue_guard.h>): an
 * observer of the OQueue at @path (see OQ_BPF_OBSERVE_MEMBERS), a tick()
 * the kernel calls every @period_ms from a workqueue, a run() the kernel
 * calls over and over on a thread of the guard's own
 * (<linux/oqueue_thread.h>; it returns the milliseconds to the next call,
 * or a negative number to end them), or any of them. tick() and run() may
 * be sleepable. Its programs, and only they, may call
 * bpf_oqueue_revoke_policy(), and keep what state they like in maps. The
 * guard stays installed, whether or not a policy of that name is, until
 * its map is detached. @guard is set by the kernel.
 */
struct oqueue_bpf_guard {
	OQ_BPF_OBSERVE_MEMBERS;
	char policy[OQUEUE_POLICY_NAME_LEN];
	void (*tick)(void);
	u32 period_ms;
	struct oqueue_guard *guard;
	int (*run)(void);
};

static void oqueue_bpf_guard__tick(void) { }
static int oqueue_bpf_guard__run(void) { return 0; }

static struct oqueue_bpf_guard oq_bpf_guard_stubs = {
	.entry	= oqueue_bpf_observer__entry,
	.exit	= oqueue_bpf_observer__exit,
	.elem	= oqueue_bpf_observer__elem,
	.entry_sleepable	= oqueue_bpf_observer__entry,
	.exit_sleepable	= oqueue_bpf_observer__exit,
	.elem_sleepable	= oqueue_bpf_observer__elem,
	.tick	= oqueue_bpf_guard__tick,
	.run	= oqueue_bpf_guard__run,
};

static int oq_bpf_guard_check_member(const struct btf_type *t,
				     const struct btf_member *member,
				     const struct bpf_prog *prog)
{
	u32 moff = __btf_member_bit_offset(t, member) / 8;

	/* Called from a workqueue, or the guard's thread. */
	if (moff == offsetof(struct oqueue_bpf_guard, tick) ||
	    moff == offsetof(struct oqueue_bpf_guard, run))
		return 0;
	return oq_bpf_observer_check_member(t, member, prog);
}

static int oq_bpf_guard_map_init_member(const struct btf_type *t,
					const struct btf_member *member,
					void *kdata, const void *udata)
{
	const struct oqueue_bpf_guard *u = udata;
	struct oqueue_bpf_guard *k = kdata;
	u32 moff = __btf_member_bit_offset(t, member) / 8;

	switch (moff) {
	case offsetof(struct oqueue_bpf_guard, policy):
		return oq_bpf_init_name(kdata, udata, moff);
	case offsetof(struct oqueue_bpf_guard, period_ms):
		k->period_ms = u->period_ms;
		return 1;
	default:
		return oq_bpf_observe_init_member(moff, kdata, udata);
	}
}

static int oq_bpf_guard_map_validate(void *kdata)
{
	struct oqueue_bpf_guard *k = kdata;
	struct oq_bpf_observe *o = kdata;
	bool observes = oq_bpf_observe_callbacks(o) || o->path[0];
	int err;

	if (!k->policy[0]) {
		pr_warn("oqueue: guard map %u: no policy name (\"%s\" guards every policy)\n",
			bpf_struct_ops_id(kdata), OQUEUE_GUARD_ANY_POLICY);
		return -EINVAL;
	}
	if (!observes && !k->tick && !k->run) {
		pr_warn("oqueue: guard map %u of %s: neither an observer, a tick nor a run\n",
			bpf_struct_ops_id(kdata), k->policy);
		return -EINVAL;
	}
	if (observes) {
		err = oq_bpf_observe_validate(o);
		if (err) {
			pr_warn("oqueue: guard map %u of %s: bad observer of \"%s\": %d\n",
				bpf_struct_ops_id(kdata), k->policy, o->path,
				err);
			return err;
		}
	}
	if (!k->tick != !k->period_ms ||
	    (k->tick && (k->period_ms < OQUEUE_GUARD_PERIOD_MIN_MS ||
			 k->period_ms > OQUEUE_GUARD_PERIOD_MAX_MS))) {
		pr_warn("oqueue: guard map %u of %s: a tick needs a period_ms of %u to %u\n",
			bpf_struct_ops_id(kdata), k->policy,
			OQUEUE_GUARD_PERIOD_MIN_MS, OQUEUE_GUARD_PERIOD_MAX_MS);
		return -EINVAL;
	}
	return oq_bpf_kfuncs_allowed(kdata);
}

static void oq_bpf_guard_tick(struct oqueue_guard *g, void *data)
{
	struct oqueue_bpf_guard *k = data;

	k->tick();
}

static int oq_bpf_guard_run(struct oqueue_guard *g, void *data)
{
	struct oqueue_bpf_guard *k = data;

	return k->run();
}

static int oq_bpf_guard_map_reg(void *kdata, struct bpf_link *link)
{
	struct oqueue_bpf_guard *k = kdata;
	struct oq_bpf_observe *o = kdata;
	oqueue_observer_fn fn = NULL;
	struct oqueue_guard *g;
	int err;

	err = oq_bpf_guard_map_validate(k);
	if (!err && o->path[0])
		err = oq_bpf_observe_fn(o, &fn);
	if (err)
		return err;
	g = oqueue_policy_add_guard(k->policy, NULL);
	if (IS_ERR(g))
		return PTR_ERR(g);
	/* Before its programs run, which may revoke through it. */
	WRITE_ONCE(k->guard, g);
	if (fn)
		err = oqueue_policy_add_guard_observer(g, o->path, o->mode, fn,
						       k);
	if (!err && k->tick)
		err = oqueue_policy_add_guard_timer(g, k->period_ms,
						    oq_bpf_guard_tick, k);
	if (!err && k->run)
		err = oqueue_policy_add_guard_thread(g, oq_bpf_guard_run, k);
	if (err) {
		oqueue_policy_remove_guard(g);
		WRITE_ONCE(k->guard, NULL);
	}
	return err;
}

static void oq_bpf_guard_map_unreg(void *kdata, struct bpf_link *link)
{
	struct oqueue_bpf_guard *k = kdata;

	/* Its programs are not called after this. */
	oqueue_policy_remove_guard(k->guard);
	WRITE_ONCE(k->guard, NULL);
	oq_bpf_reset_after(kdata, "guard-detached", k->policy);
}

struct bpf_struct_ops oq_bpf_guard_ops = {
	.verifier_ops	= &oq_bpf_verifier_ops,
	.init		= oq_bpf_init,
	.check_member	= oq_bpf_guard_check_member,
	.init_member	= oq_bpf_guard_map_init_member,
	.validate	= oq_bpf_guard_map_validate,
	.reg		= oq_bpf_guard_map_reg,
	.unreg		= oq_bpf_guard_map_unreg,
	.cfi_stubs	= &oq_bpf_guard_stubs,
	.name		= "oqueue_bpf_guard",
};

__bpf_kfunc_start_defs();

/**
 * bpf_oqueue_revoke_policy() - Revoke the policy the calling guard guards
 * @reason__str: why, shown in oqueuefs's "policies": a constant string
 *	(in the program's read-only data, as a static const array is); cut
 *	to OQUEUE_GUARD_REASON_LEN - 1 characters
 * @aux: the calling program's, which the verifier supplies: pass NULL
 *
 * From a program of a struct oqueue_bpf_guard map, in any context: every
 * policy of the map's @policy name that is active or warming up is
 * revoked, from a workqueue, through the policy revocation path.
 *
 * Return: 0, or -EINVAL if the program is not of exactly one guard map
 * that is registered.
 */
__bpf_kfunc int bpf_oqueue_revoke_policy(const char *reason__str,
					 struct bpf_prog_aux *aux)
{
	char buf[OQUEUE_GUARD_REASON_LEN];
	struct oqueue_bpf_guard *k;
	struct oqueue_guard *g;

	k = bpf_prog_get_assoc_struct_ops(aux);
	g = k ? READ_ONCE(k->guard) : NULL;
	if (!g)
		return -EINVAL;
	strscpy(buf, reason__str);
	oqueue_guard_revoke(g, buf);
	return 0;
}

__bpf_kfunc_end_defs();

BTF_KFUNCS_START(oq_bpf_revoke_ids)
BTF_ID_FLAGS(func, bpf_oqueue_revoke_policy, KF_ZAPOS_TRUSTED)
BTF_KFUNCS_END(oq_bpf_revoke_ids)

/* bpf_oqueue_revoke_policy() is for the programs of guard maps only. */
static int oq_bpf_revoke_filter(const struct bpf_prog *prog, u32 kfunc_id)
{
	if (!btf_id_set8_contains(&oq_bpf_revoke_ids, kfunc_id))
		return 0;
	return prog->type == BPF_PROG_TYPE_STRUCT_OPS &&
	       prog->aux->st_ops == &oq_bpf_guard_ops ? 0 : -EACCES;
}

static const struct btf_kfunc_id_set oq_bpf_revoke_set = {
	.owner	= THIS_MODULE,
	.set	= &oq_bpf_revoke_ids,
	.filter	= oq_bpf_revoke_filter,
};

static int __init oqueue_bpf_init(void)
{
	struct oq_bpf_builtin b = { };
	int err;

	err = register_bpf_struct_ops(&oq_bpf_observer_ops,
				      oqueue_bpf_observer);
	if (err)
		pr_warn("oqueue: cannot register BPF observers: %d\n", err);
	err = register_bpf_struct_ops(&oq_bpf_policy_ops, oqueue_bpf_policy);
	if (err)
		pr_warn("oqueue: cannot register BPF policies: %d\n", err);
	err = register_bpf_struct_ops(&oq_bpf_guard_ops, oqueue_bpf_guard);
	if (err)
		pr_warn("oqueue: cannot register BPF guards: %d\n", err);
	err = register_btf_kfunc_id_set(BPF_PROG_TYPE_STRUCT_OPS,
					&oq_bpf_propose_set) ?:
	      register_btf_kfunc_id_set(BPF_PROG_TYPE_SYSCALL,
					&oq_bpf_propose_set);
	if (err)
		pr_warn("oqueue: cannot register bpf_oqueue_propose_ready: %d\n",
			err);
	err = register_btf_kfunc_id_set(BPF_PROG_TYPE_STRUCT_OPS,
					&oq_bpf_detach_set);
	if (err)
		pr_warn("oqueue: cannot register bpf_oqueue_detach_done: %d\n",
			err);
	err = register_btf_kfunc_id_set(BPF_PROG_TYPE_STRUCT_OPS,
					&oq_bpf_revoke_set);
	if (err)
		pr_warn("oqueue: cannot register bpf_oqueue_revoke_policy: %d\n",
			err);

	b.btf = btf_get_module_btf(NULL);
	if (IS_ERR_OR_NULL(b.btf))
		return 0;
	oqueue_for_each_replaceable(oq_bpf_count_builtin, &b);
	b.set = oq_bpf_alloc_set(b.nr);
	if (b.set) {
		oqueue_for_each_replaceable(oq_bpf_add_builtin, &b);
		oq_bpf_register_kfuncs(NULL, b.set);
		kfree(b.set);
	}
	oqueue_for_each_arg_rewritable(oq_bpf_add_builtin_arg_rewritable, &b);
	btf_put(b.btf);
	return register_module_notifier(&oq_bpf_module_nb);
}
late_initcall(oqueue_bpf_init);
