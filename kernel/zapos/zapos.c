// SPDX-License-Identifier: GPL-2.0
/*
 * ZAPOS tags, registries and recovery: see <linux/zapos.h> and
 * Documentation/trace/oqueue.rst, "ZAPOS tags".
 *
 * debugfs zapos/:
 *   sets      one line per set: name class order[(resort)] type.member
 *             rebuild=|purge=fn file:line
 *   tags      one line per ZAPOS_WRITES: set function class order file:line,
 *             with the class and order of the set it writes
 *   check     the boot-time self-check's result and its errors
 *   registry  the ZAPOS_DERIVED and ZAPOS_CONFIG entries, static and
 *             registered, and the sets' rebuild, purge and resort
 *             functions, with how often each was called
 */
#define pr_fmt(fmt) "zapos: " fmt

#include <linux/bitmap.h>
#include <linux/debugfs.h>
#include <linux/init.h>
#include <linux/module.h>
#include <linux/mutex.h>
#include <linux/kallsyms.h>
#include <linux/zapos.h>
#include <linux/zapos_reach.h>
#include <linux/sched/clock.h>
#include <linux/seq_file.h>
#include <linux/slab.h>
#include <linux/string.h>

extern const struct zapos_set __start__zapos_sets[], __stop__zapos_sets[];
extern const struct zapos_tag __start__zapos_tags[], __stop__zapos_tags[];
extern const struct zapos_derived __start__zapos_derived[],
	__stop__zapos_derived[];
extern const struct zapos_config __start__zapos_config[], __stop__zapos_config[];

#define for_each_set(s)							\
	for (s = __start__zapos_sets; s < __stop__zapos_sets; s++)
#define for_each_tag(t)							\
	for (t = __start__zapos_tags; t < __stop__zapos_tags; t++)

static const char * const class_names[ZAPOS_NR_CLASSES] = {
	[ZAPOS_CLS_PROTECTED]		= "protected",
	[ZAPOS_CLS_RECONSTRUCTIBLE]	= "reconstructible",
	[ZAPOS_CLS_CACHE]		= "cache",
};

const char *zapos_class_name(enum zapos_class c)
{
	return c < ZAPOS_NR_CLASSES ? class_names[c] : "?";
}
EXPORT_SYMBOL_GPL(zapos_class_name);

static const char *order_name(const struct zapos_set *s)
{
	switch (s->order) {
	case ZAPOS_ORD_FREE:
		return "order_free";
	case ZAPOS_ORD_DERIVED:
		return "order_derived";
	case ZAPOS_ORD_SEMANTICORDER:
		return "order_semanticorder";
	}
	return "?";
}

unsigned int zapos_nr_sets(void)
{
	return __stop__zapos_sets - __start__zapos_sets;
}
EXPORT_SYMBOL_GPL(zapos_nr_sets);

const struct zapos_set *zapos_set_at(unsigned int i)
{
	return i < zapos_nr_sets() ? &__start__zapos_sets[i] : NULL;
}
EXPORT_SYMBOL_GPL(zapos_set_at);

/* ---- Registry ---- */

static DEFINE_MUTEX(registry_lock);
static LIST_HEAD(derived_list);
static LIST_HEAD(config_list);
/*
 * ZAPOS: trusted zapux infrastructure, protected: the record of what is
 * attached, observed or pending; no policy may replace its writers.
 */
ZAPOS_PROTECTED_VAR(zapos_derived_list, derived_list, ZAPOS_ORDER_FREE);
ZAPOS_PROTECTED_VAR(zapos_config_list, config_list, ZAPOS_ORDER_FREE);

int zapos_derived_register(struct zapos_derived *d)
{
	if (!d->name || !d->recompute)
		return -EINVAL;
	mutex_lock(&registry_lock);
	d->calls = 0;
	list_add_tail(&d->node, &derived_list);
	mutex_unlock(&registry_lock);
	pr_info("derived %s registered (%s)\n", d->name,
		d->owner ? module_name(d->owner) : "kernel");
	return 0;
}
EXPORT_SYMBOL_GPL(zapos_derived_register);
ZAPOS_WRITES(zapos_derived_list, zapos_derived_register);

void zapos_derived_unregister(struct zapos_derived *d)
{
	mutex_lock(&registry_lock);
	list_del_init(&d->node);
	mutex_unlock(&registry_lock);
	pr_info("derived %s unregistered after %lu calls\n", d->name,
		d->calls);
}
EXPORT_SYMBOL_GPL(zapos_derived_unregister);
ZAPOS_WRITES(zapos_derived_list, zapos_derived_unregister);

int zapos_config_register(struct zapos_config *c)
{
	if (!c->name || !c->rederive)
		return -EINVAL;
	mutex_lock(&registry_lock);
	c->calls = 0;
	list_add_tail(&c->node, &config_list);
	mutex_unlock(&registry_lock);
	pr_info("config %s registered (%s)\n", c->name,
		c->owner ? module_name(c->owner) : "kernel");
	return 0;
}
EXPORT_SYMBOL_GPL(zapos_config_register);
ZAPOS_WRITES(zapos_config_list, zapos_config_register);

void zapos_config_unregister(struct zapos_config *c)
{
	mutex_lock(&registry_lock);
	list_del_init(&c->node);
	mutex_unlock(&registry_lock);
	pr_info("config %s unregistered after %lu calls\n", c->name,
		c->calls);
}
EXPORT_SYMBOL_GPL(zapos_config_unregister);
ZAPOS_WRITES(zapos_config_list, zapos_config_unregister);

/* Static entries' and sets' calls, by index in their section. */
static unsigned long *derived_calls, *config_calls, *recover_calls,
	*resort_calls;

unsigned int zapos_recompute_all(void)
{
	const struct zapos_derived *s;
	struct zapos_derived *d;
	unsigned int n = 0;

	mutex_lock(&registry_lock);
	for (s = __start__zapos_derived; s < __stop__zapos_derived; s++, n++) {
		s->recompute();
		if (derived_calls)
			derived_calls[s - __start__zapos_derived]++;
	}
	list_for_each_entry(d, &derived_list, node) {
		d->recompute();
		d->calls++;
		n++;
	}
	mutex_unlock(&registry_lock);
	return n;
}
EXPORT_SYMBOL_GPL(zapos_recompute_all);

unsigned int zapos_rederive_all(void)
{
	const struct zapos_config *s;
	struct zapos_config *c;
	unsigned int n = 0;

	mutex_lock(&registry_lock);
	for (s = __start__zapos_config; s < __stop__zapos_config; s++, n++) {
		s->rederive();
		if (config_calls)
			config_calls[s - __start__zapos_config]++;
	}
	list_for_each_entry(c, &config_list, node) {
		c->rederive();
		c->calls++;
		n++;
	}
	mutex_unlock(&registry_lock);
	return n;
}
EXPORT_SYMBOL_GPL(zapos_rederive_all);

/* The function that rebuilds or purges @s, NULL for a protected set. */
static void (*recover_fn(const struct zapos_set *s))(void)
{
	return s->cls == ZAPOS_CLS_PROTECTED ? NULL : s->recover;
}

static void (*resort_fn(const struct zapos_set *s))(void)
{
	return s->order == ZAPOS_ORD_DERIVED ? s->resort : NULL;
}

static bool in_mask(const unsigned long *mask, unsigned int i)
{
	return !mask || test_bit(i, mask);
}

/*
 * Whether @fn is the rebuild or purge (@rec) or the resort (@res) function
 * of a set before set @upto in @mask (NULL: every set): sets that share a
 * function (the run queues' rebuild, which is also their resort) get one
 * call per recovery.
 */
static bool shared_fn(const unsigned long *mask, unsigned int upto,
		      void (*fn)(void), bool rec, bool res)
{
	unsigned int j;

	for (j = 0; j < upto; j++) {
		const struct zapos_set *s = &__start__zapos_sets[j];

		if (!in_mask(mask, j))
			continue;
		if ((rec && recover_fn(s) == fn) ||
		    (res && resort_fn(s) == fn))
			return true;
	}
	return false;
}

/*
 * Sort every ZAPOS_ORDER_DERIVED set by its key again; each distinct
 * resort function once. Only in-tree sets exist (sets are static).
 */
unsigned int zapos_resort_all(void)
{
	unsigned int i, n = 0, ns = zapos_nr_sets();

	mutex_lock(&registry_lock);
	for (i = 0; i < ns; i++) {
		void (*fn)(void) = resort_fn(&__start__zapos_sets[i]);

		if (!fn || shared_fn(NULL, i, fn, false, true))
			continue;
		fn();
		if (resort_calls)
			resort_calls[i]++;
		n++;
	}
	mutex_unlock(&registry_lock);
	return n;
}
EXPORT_SYMBOL_GPL(zapos_resort_all);

/* Mark in @mask the sets @fn's region writes; false if it is not known. */
static bool mark_reached(const char *fn, const struct zapos_set **buf,
			 unsigned long *mask)
{
	int i, n = zapos_fn_reached_sets(fn, buf, zapos_nr_sets());

	if (n < 0)
		return false;
	for (i = 0; i < min_t(int, n, zapos_nr_sets()); i++)
		__set_bit(buf[i] - __start__zapos_sets, mask);
	return true;
}

/*
 * The sets a revoked policy's replacement of, or arg-rewriter of, @fn (a
 * replaceable's name or an arg-rewritable function's) could have written:
 * those the region of the replaceable's default, oqueue_replaceable_<fn>,
 * and of the function @fn write (<linux/zapos_reach.h>), any class. The
 * default of a replaceable of actions has an edge to its applier in the
 * table, so its region holds what applying any action writes. If the
 * table knows neither (a module's function, an arg-rewritable named apart
 * from its function, no table built) or there is no memory, every set.
 * zapos_recover() re-sorts each ZAPOS_ORDER_DERIVED one among them.
 */
void zapos_recovery_sets(const char *fn, unsigned long *mask)
{
	const struct zapos_set **buf;
	char name[KSYM_NAME_LEN];
	bool known;

	buf = kmalloc_array(max(zapos_nr_sets(), 1U), sizeof(*buf),
			    GFP_KERNEL);
	if (!buf) {
		bitmap_fill(mask, zapos_nr_sets());
		return;
	}
	known = mark_reached(fn, buf, mask);
	if (snprintf(name, sizeof(name), "oqueue_replaceable_%s", fn) <
	    sizeof(name))
		known |= mark_reached(name, buf, mask);
	if (!known)
		bitmap_fill(mask, zapos_nr_sets());
	kfree(buf);
}
EXPORT_SYMBOL_GPL(zapos_recovery_sets);

/*
 * The sets an eBPF policy that calls kfunc @kfunc could have written
 * through it: those its region writes. The table has kfuncs as it has any
 * function built into vmlinux; one it does not know (a module's, named
 * "name [module]", one inlined everywhere) could have written anything,
 * so every set.
 */
void zapos_kfunc_recovery_sets(const char *kfunc, unsigned long *mask)
{
	const struct zapos_set **buf;

	buf = kmalloc_array(max(zapos_nr_sets(), 1U), sizeof(*buf),
			    GFP_KERNEL);
	if (!buf || !mark_reached(kfunc, buf, mask)) {
		if (buf)
			pr_notice_once("kfunc %s is not in the reachability table: recovering every set after a policy that calls it\n",
				       kfunc);
		bitmap_fill(mask, zapos_nr_sets());
	}
	kfree(buf);
}
EXPORT_SYMBOL_GPL(zapos_kfunc_recovery_sets);

/*
 * Whether recovery has work for what @fn's region writes: a set with a
 * rebuild, purge or resort function. True if the table does not know @fn.
 */
bool zapos_fn_recoverable(const char *fn)
{
	const struct zapos_set **buf;
	bool ret = true;
	int i, n;

	buf = kmalloc_array(max(zapos_nr_sets(), 1U), sizeof(*buf),
			    GFP_KERNEL);
	if (!buf)
		return true;
	n = zapos_fn_reached_sets(fn, buf, zapos_nr_sets());
	if (n >= 0) {
		ret = false;
		for (i = 0; i < min_t(int, n, zapos_nr_sets()) && !ret; i++)
			ret = recover_fn(buf[i]) || resort_fn(buf[i]);
	}
	kfree(buf);
	return ret;
}
EXPORT_SYMBOL_GPL(zapos_fn_recoverable);

/*
 * Recovery: after a revocation, rebuild each
 * reconstructible set, re-sort each ZAPOS_ORDER_DERIVED set and drop the
 * contents of each cache, among those @mask names (NULL: every set);
 * protected sets need no action. Rebuilds and purges run before re-sorts, so a set is re-sorted
 * after whatever rebuilt it.
 */
unsigned int zapos_recover(const unsigned long *mask,
			  struct zapos_recovered *out)
{
	unsigned int i, n = 0, ns = zapos_nr_sets();
	u64 *t;

	t = kcalloc(max(ns, 1U), sizeof(*t), GFP_KERNEL);
	mutex_lock(&registry_lock);
	for (i = 0; i < ns; i++) {
		void (*fn)(void) = recover_fn(&__start__zapos_sets[i]);
		u64 t0;

		if (!in_mask(mask, i) || !fn ||
		    shared_fn(mask, i, fn, true, false))
			continue;
		t0 = local_clock();
		fn();
		if (t)
			t[i] += local_clock() - t0;
		if (recover_calls)
			recover_calls[i]++;
		cond_resched();
	}
	for (i = 0; i < ns; i++) {
		void (*fn)(void) = resort_fn(&__start__zapos_sets[i]);
		u64 t0;

		/* Not again if a rebuild of a set in @mask was it. */
		if (!in_mask(mask, i) || !fn ||
		    shared_fn(mask, ns, fn, true, false) ||
		    shared_fn(mask, i, fn, false, true))
			continue;
		t0 = local_clock();
		fn();
		if (t)
			t[i] += local_clock() - t0;
		if (resort_calls)
			resort_calls[i]++;
		cond_resched();
	}
	mutex_unlock(&registry_lock);
	for (i = 0; i < ns; i++) {
		const struct zapos_set *s = &__start__zapos_sets[i];

		if (!in_mask(mask, i) || (!recover_fn(s) && !resort_fn(s)))
			continue;
		if (out)
			out[n] = (struct zapos_recovered) {
				.set = s,
				.ns = t ? t[i] : 0,
				.recovered = !!recover_fn(s),
				.resorted = !!resort_fn(s),
			};
		n++;
	}
	kfree(t);
	return n;
}
EXPORT_SYMBOL_GPL(zapos_recover);

/* ---- Boot-time self-check ---- */

static unsigned int check_errors;
static char *check_log;
static size_t check_len;
#define CHECK_LOG_SIZE	4096

static __printf(1, 2) void check_err(const char *fmt, ...)
{
	struct va_format vaf;
	va_list args;

	check_errors++;
	va_start(args, fmt);
	vaf.fmt = fmt;
	vaf.va = &args;
	pr_err("%pV", &vaf);
	if (check_log && check_len < CHECK_LOG_SIZE)
		check_len += scnprintf(check_log + check_len,
				       CHECK_LOG_SIZE - check_len, "%pV", &vaf);
	va_end(args);
}

static const struct zapos_set *find_set(const char *name)
{
	const struct zapos_set *s;

	for_each_set(s)
		if (!strcmp(s->name, name))
			return s;
	return NULL;
}

static void __init self_check(void)
{
	const struct zapos_set *s, *s2;
	const struct zapos_tag *t, *t2;
	unsigned int nsets = 0, ntags = 0;

	for_each_set(s) {
		nsets++;
		for (s2 = __start__zapos_sets; s2 < s; s2++)
			if (!strcmp(s->name, s2->name))
				check_err("set %s declared twice (%s:%u, %s:%u)\n",
					  s->name, s2->file, s2->line, s->file,
					  s->line);
		if (s->cls >= ZAPOS_NR_CLASSES)
			check_err("set %s: bad class %u\n", s->name, s->cls);
		else if (s->cls == ZAPOS_CLS_RECONSTRUCTIBLE && !s->recover)
			check_err("reconstructible set %s has no rebuild function\n",
				  s->name);
		else if (s->cls == ZAPOS_CLS_CACHE && !s->recover)
			check_err("cache %s has no purge function\n", s->name);
		if (s->order > ZAPOS_ORD_SEMANTICORDER)
			check_err("set %s: bad order mode %u\n", s->name,
				  s->order);
		else if (s->order == ZAPOS_ORD_DERIVED && !s->resort)
			check_err("ZAPOS_ORDER_DERIVED set %s has no resort function\n",
				  s->name);
		/*
		 * The order of a SEMANTICORDER set is part of its contents:
		 * nothing recomputes it, so no rebuild or resort may claim to.
		 */
		else if (s->order == ZAPOS_ORD_SEMANTICORDER && s->resort)
			check_err("ZAPOS_ORDER_SEMANTICORDER set %s has a resort function %s\n",
				  s->name, s->resort_name ?: "?");
		else if (s->order == ZAPOS_ORD_SEMANTICORDER &&
			 s->cls == ZAPOS_CLS_RECONSTRUCTIBLE)
			check_err("ZAPOS_ORDER_SEMANTICORDER set %s is reconstructible (rebuild %s): its order cannot be rebuilt\n",
				  s->name, s->recover_name ?: "?");
	}
	for_each_tag(t) {
		ntags++;
		if (!find_set(t->set))
			check_err("%s:%u: ZAPOS_WRITES(%s, %s) names an undeclared set\n",
				  t->file, t->line, t->set, t->fn);
		/* One tag per function and set. */
		for (t2 = __start__zapos_tags; t2 < t; t2++)
			if (!strcmp(t->fn, t2->fn) && !strcmp(t->set, t2->set))
				check_err("%s tagged twice for %s (%s:%u, %s:%u)\n",
					  t->fn, t->set, t2->file, t2->line,
					  t->file, t->line);
	}
	pr_info("%u sets, %u tags, %ld derived, %ld config entries: %u errors\n",
		nsets, ntags, (long)(__stop__zapos_derived - __start__zapos_derived),
		(long)(__stop__zapos_config - __start__zapos_config),
		check_errors);
}

/* ---- debugfs ---- */

static int sets_show(struct seq_file *m, void *v)
{
	const struct zapos_set *s;

	for_each_set(s) {
		seq_printf(m, "%s %s %s", s->name, zapos_class_name(s->cls),
			   order_name(s));
		if (s->order == ZAPOS_ORD_DERIVED)
			seq_printf(m, "(%s)", s->resort_name ?: "?");
		seq_printf(m, " %s", s->field);
		if (s->cls == ZAPOS_CLS_RECONSTRUCTIBLE)
			seq_printf(m, " rebuild=%s", s->recover_name ?: "?");
		else if (s->cls == ZAPOS_CLS_CACHE)
			seq_printf(m, " purge=%s", s->recover_name ?: "?");
		seq_printf(m, " %s:%u\n", s->file, s->line);
	}
	return 0;
}
DEFINE_SHOW_ATTRIBUTE(sets);

static int tags_show(struct seq_file *m, void *v)
{
	const struct zapos_tag *t;

	for_each_tag(t) {
		const struct zapos_set *s = find_set(t->set);

		seq_printf(m, "%s %s %s %s %s:%u\n", t->set, t->fn,
			   s ? zapos_class_name(s->cls) : "no_set",
			   s ? order_name(s) : "-", t->file, t->line);
	}
	return 0;
}
DEFINE_SHOW_ATTRIBUTE(tags);

static int check_show(struct seq_file *m, void *v)
{
	seq_printf(m, "sets=%ld tags=%ld errors=%u\n",
		   (long)(__stop__zapos_sets - __start__zapos_sets),
		   (long)(__stop__zapos_tags - __start__zapos_tags),
		   check_errors);
	if (check_log && check_len)
		seq_write(m, check_log, check_len);
	return 0;
}
DEFINE_SHOW_ATTRIBUTE(check);

static int registry_show(struct seq_file *m, void *v)
{
	const struct zapos_derived *sd;
	const struct zapos_config *sc;
	struct zapos_derived *d;
	struct zapos_config *c;
	const struct zapos_set *s;

	mutex_lock(&registry_lock);
	for (sd = __start__zapos_derived; sd < __stop__zapos_derived; sd++)
		seq_printf(m, "derived %s %ps static calls=%lu\n", sd->name,
			   sd->recompute,
			   derived_calls ? derived_calls[sd - __start__zapos_derived] : 0);
	list_for_each_entry(d, &derived_list, node)
		seq_printf(m, "derived %s %ps %s calls=%lu\n", d->name,
			   d->recompute,
			   d->owner ? module_name(d->owner) : "kernel", d->calls);
	for (sc = __start__zapos_config; sc < __stop__zapos_config; sc++)
		seq_printf(m, "config %s setter=%s %ps static calls=%lu\n",
			   sc->name, sc->setter, sc->rederive,
			   config_calls ? config_calls[sc - __start__zapos_config] : 0);
	list_for_each_entry(c, &config_list, node)
		seq_printf(m, "config %s setter=%s %ps %s calls=%lu\n", c->name,
			   c->setter ?: "-", c->rederive,
			   c->owner ? module_name(c->owner) : "kernel", c->calls);
	for (s = __start__zapos_sets; s < __stop__zapos_sets; s++) {
		long i = s - __start__zapos_sets;

		if (recover_fn(s))
			seq_printf(m, "%s %s %ps static calls=%lu\n",
				   s->cls == ZAPOS_CLS_CACHE ? "purge" : "rebuild",
				   s->name, s->recover,
				   recover_calls ? recover_calls[i] : 0);
		if (resort_fn(s))
			seq_printf(m, "resort %s %ps static calls=%lu\n",
				   s->name, s->resort,
				   resort_calls ? resort_calls[i] : 0);
	}
	mutex_unlock(&registry_lock);
	return 0;
}
DEFINE_SHOW_ATTRIBUTE(registry);

static int __init zapos_init(void)
{
	struct dentry *d;
	long nd = __stop__zapos_derived - __start__zapos_derived;
	long nc = __stop__zapos_config - __start__zapos_config;
	long ns = __stop__zapos_sets - __start__zapos_sets;

	derived_calls = kcalloc(max(nd, 1L), sizeof(*derived_calls),
				GFP_KERNEL);
	config_calls = kcalloc(max(nc, 1L), sizeof(*config_calls), GFP_KERNEL);
	recover_calls = kcalloc(max(ns, 1L), sizeof(*recover_calls),
				GFP_KERNEL);
	resort_calls = kcalloc(max(ns, 1L), sizeof(*resort_calls), GFP_KERNEL);
	check_log = kzalloc(CHECK_LOG_SIZE, GFP_KERNEL);
	self_check();
	d = debugfs_create_dir("zapos", NULL);
	debugfs_create_file("sets", 0444, d, NULL, &sets_fops);
	debugfs_create_file("tags", 0444, d, NULL, &tags_fops);
	debugfs_create_file("check", 0444, d, NULL, &check_fops);
	debugfs_create_file("registry", 0444, d, NULL, &registry_fops);
	return 0;
}
/* After core_initcall's list of built-in replaceables. */
late_initcall_sync(zapos_init);
