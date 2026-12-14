// SPDX-License-Identifier: GPL-2.0
/*
 * Implicit OQueues on every kernel function, backed by fprobes.
 *
 * Every ftrace-able function <sym> has two OQueues, "fn.<sym>.entry" and
 * "fn.<sym>.exit", created on first use. Each owns an fprobe on <sym> that is
 * registered only while the OQueue has observers, so unobserved functions
 * cost nothing.
 *
 * This is the Linux counterpart of Asterinas' automatic OQueues on
 * functions: there, a function's arguments are captured into a struct by
 * the compiler; here, an fprobe captures the argument registers. With
 * CONFIG_DEBUG_INFO_BTF, the function's prototype, generated at build time
 * by pahole, names and types the arguments and return value; without it,
 * they are reported as raw registers.
 */

#include <linux/bsearch.h>
#include <linux/btf.h>
#include <linux/fprobe.h>
#include <linux/ftrace.h>
#include <linux/hardirq.h>
#include <linux/hashtable.h>
#include <linux/kallsyms.h>
#include <linux/kprobes.h>
#include <linux/module.h>
#include <linux/oqueue_replace.h>
#include <linux/sched.h>
#include <linux/sched/clock.h>
#include <linux/seq_buf.h>
#include <linux/seq_file.h>
#include <linux/slab.h>
#include <linux/sort.h>
#include <linux/string.h>
#include <linux/timekeeping.h>
#include <linux/timex.h>
#include <linux/math64.h>
#include <linux/zapos.h>
#ifdef CONFIG_X86
#include <asm/cpufeature.h>
#include <asm/tsc.h>
#endif

#include "internal.h"

#undef MODULE_PARAM_PREFIX
#define MODULE_PARAM_PREFIX "oqueue."

/*
 * Element timestamps. Where the TSC is constant and nonstop, producers store
 * raw TSC cycles marked with FN_TS_RAW, cheaper to read than the clock, and
 * fn_entry_fixup()/fn_exit_fixup() convert each copy to CLOCK_MONOTONIC ns
 * when it is read. Inline callbacks see the producer's element itself, so
 * OQueues with any get ktime_get_mono_fast_ns() directly, as do all with
 * fn_clock=0.
 */
static unsigned int fn_clock = 1;
module_param(fn_clock, uint, 0644);
MODULE_PARM_DESC(fn_clock, "Element timestamps: 0 ktime_get_mono_fast_ns, 1 raw TSC converted when read, where usable");

#define FN_TS_RAW	BIT_ULL(63)

/* Set at init if the TSC runs at a constant rate in every state. */
static bool fn_tsc_ok __read_mostly;

/*
 * A timestamp for an element of @q, if an observer of it reads them (NULL:
 * of any OQueue), or 0.
 */
static __always_inline u64 fn_now(struct oqueue *q)
{
	if (q && !READ_ONCE(q->ts_inline) && !READ_ONCE(q->ts_other))
		return 0;
#ifdef CONFIG_X86
	if (READ_ONCE(fn_clock) && fn_tsc_ok && (!q || !READ_ONCE(q->ts_inline)))
		return rdtsc() | FN_TS_RAW;
#endif
	return ktime_get_mono_fast_ns();
}

/* TSC cycles as nanoseconds. */
static u64 fn_cycles_ns(u64 cycles)
{
#ifdef CONFIG_X86
	return mul_u64_u32_div(cycles, NSEC_PER_MSEC, tsc_khz);
#else
	return cycles;
#endif
}

/*
 * A timestamp as CLOCK_MONOTONIC ns: a raw one is converted by its distance
 * from now, which the TSC's calibration bounds to parts per million.
 */
static u64 fn_ts_ns(u64 ts)
{
#ifdef CONFIG_X86
	u64 cycles = ts & ~FN_TS_RAW, now_ns, now;

	if (!(ts & FN_TS_RAW))
		return ts;
	now_ns = ktime_get_mono_fast_ns();
	now = rdtsc_ordered();
	return now > cycles ? now_ns - fn_cycles_ns(now - cycles) : now_ns;
#else
	return ts;
#endif
}

/* The time from @start to @end, raw if both are; 0 if either is missing. */
static u64 fn_duration(u64 end, u64 start)
{
	if (!end || !start)
		return 0;
	if ((end & FN_TS_RAW) && (start & FN_TS_RAW))
		return end > start ? (end - start) | FN_TS_RAW : FN_TS_RAW;
	end = fn_ts_ns(end);
	start = fn_ts_ns(start);
	return end > start ? end - start : 0;
}

/* Static functions may share a name; probe up to this many of them. */
#define OQUEUE_FN_MAX_ADDRS	16

const char *const oqueue_fn_kinds[] = { "entry", "exit", NULL };

static const char *const ctx_names[] = { "task", "softirq", "hardirq", "nmi" };

/* How to decode an argument or return value register. */
enum fn_val_kind {
	FN_VAL_UINT,
	FN_VAL_SINT,
	FN_VAL_BOOL,
	FN_VAL_PTR,
};

struct fn_val {
	const char	*name;
	/* C type, or NULL if unknown. */
	const char	*type;
	u8		kind;
	u8		size;
};

/* A function's prototype, from BTF when available. */
struct fn_proto {
	/* The arguments that are captured and decoded. */
	unsigned int	nr_args;
	struct fn_val	args[OQUEUE_FN_NR_ARGS];
	/* Set if the function has arguments that are not captured. */
	bool		args_truncated;
	bool		ret_void;
	struct fn_val	ret;
	/* The C declaration, or NULL without BTF. */
	const char	*decl;
};

struct oqueue_fn {
	struct hlist_node	node;
	struct fprobe		fp;
	struct oqueue		*q;
	/* Per-function, so its encoder can find proto. */
	struct oqueue_type	type;
	struct fn_proto		proto;
	bool			exit;
	/*
	 * Set if code produces this OQueue itself; under q->lock, as the
	 * site of a module comes and goes with it.
	 */
	struct oqueue_static_site *site;
	/* Under q->lock: observed, and how. */
	bool			active;
	enum {
		FN_PRODUCER_STATIC,
		FN_PRODUCER_FPROBE,
	} producer;
	unsigned int		nr_addrs;
	unsigned long		addrs[OQUEUE_FN_MAX_ADDRS];
	char			sym[];
};

static DEFINE_HASHTABLE(fn_table, 10);
/*
 * ZAPOS: trusted zapux infrastructure, protected: the record of what is
 * attached, observed or pending; no policy may replace its writers.
 */
ZAPOS_PROTECTED_VAR(oqueue_fn_table, fn_table, ZAPOS_ORDER_FREE);
static DEFINE_MUTEX(fn_lock);

/* Addresses from OQUEUE_STRONG_OBSERVABLE() in vmlinux, sorted. */
extern unsigned long __start_oqueue_strong_fns[];
extern unsigned long __stop_oqueue_strong_fns[];
static unsigned long *strong_addrs;
static unsigned int nr_strong_addrs;

/* Static sites in vmlinux, from __OQUEUE_STATIC_SITE(). */
extern struct oqueue_static_site *__start_oqueue_static_sites[];
extern struct oqueue_static_site *__stop_oqueue_static_sites[];
static struct oqueue_static_site **static_sites;
static unsigned int nr_static_sites;

/*
 * Loaded modules with OQUEUE_STRONG_OBSERVABLE() annotations or static
 * sites. Taken after fn_lock.
 */
struct oq_mod {
	struct list_head	node;
	struct module		*mod;
};
static LIST_HEAD(oq_mods);
ZAPOS_PROTECTED_VAR(oqueue_fn_mods, oq_mods, ZAPOS_ORDER_FREE);
static DEFINE_MUTEX(oq_mods_lock);

static u8 fn_ctx(void)
{
	if (in_nmi())
		return OQUEUE_FN_CTX_NMI;
	if (in_hardirq())
		return OQUEUE_FN_CTX_HARDIRQ;
	if (in_serving_softirq())
		return OQUEUE_FN_CTX_SOFTIRQ;
	return OQUEUE_FN_CTX_TASK;
}

/* ---- Element types ---- */

/* Elements produced while no observer read timestamps have none (ts 0). */
static void encode_common(struct oqueue_cbor *c, u64 ts, u64 caller, u32 cpu,
			  u32 pid, u8 ctx)
{
	if (ts) {
		oqueue_cbor_text(c, "ts");
		oqueue_cbor_uint(c, ts);
	}
	oqueue_cbor_text(c, "caller");
	oqueue_cbor_uint(c, caller);
	oqueue_cbor_text(c, "cpu");
	oqueue_cbor_uint(c, cpu);
	oqueue_cbor_text(c, "pid");
	oqueue_cbor_uint(c, pid);
	oqueue_cbor_text(c, "ctx");
	oqueue_cbor_text(c, ctx < ARRAY_SIZE(ctx_names) ? ctx_names[ctx] : "?");
}

static void encode_val(struct oqueue_cbor *c, const struct fn_val *v, u64 x)
{
	switch (v->kind) {
	case FN_VAL_SINT:
		oqueue_cbor_int(c, v->size == 1 ? (s8)x :
				   v->size == 2 ? (s16)x :
				   v->size == 4 ? (s32)x : (s64)x);
		return;
	case FN_VAL_BOOL:
		oqueue_cbor_bool(c, x & 0xff);
		return;
	case FN_VAL_UINT:
		if (v->size < sizeof(x))
			x &= (1ULL << (v->size * BITS_PER_BYTE)) - 1;
		fallthrough;
	default:
		oqueue_cbor_uint(c, x);
	}
}

static void encode_entry(const struct oqueue_type *type,
			 struct oqueue_cbor *c, const void *elem)
{
	const struct fn_proto *p = &container_of(type, struct oqueue_fn,
						 type)->proto;
	const struct oqueue_fn_entry *e = elem;
	unsigned int i;

	oqueue_cbor_map(c, 5 + !!e->ts);
	encode_common(c, e->ts, e->caller, e->cpu, e->pid, e->ctx);
	oqueue_cbor_text(c, "args");
	oqueue_cbor_map(c, p->nr_args);
	for (i = 0; i < p->nr_args; i++) {
		oqueue_cbor_text(c, p->args[i].name);
		encode_val(c, &p->args[i], e->args[i]);
	}
}

static void encode_exit(const struct oqueue_type *type,
			struct oqueue_cbor *c, const void *elem)
{
	const struct fn_proto *p = &container_of(type, struct oqueue_fn,
						 type)->proto;
	const struct oqueue_fn_exit *e = elem;

	oqueue_cbor_map(c, (p->ret_void ? 4 : 5) + 2 * !!e->ts);
	encode_common(c, e->ts, e->caller, e->cpu, e->pid, e->ctx);
	if (!p->ret_void) {
		oqueue_cbor_text(c, "ret");
		encode_val(c, &p->ret, e->ret);
	}
	if (e->ts) {
		oqueue_cbor_text(c, "duration");
		oqueue_cbor_uint(c, e->duration);
	}
}

static void fn_entry_fixup(const struct oqueue_type *type, void *elem)
{
	struct oqueue_fn_entry *e = elem;

	e->ts = fn_ts_ns(e->ts);
}

static void fn_exit_fixup(const struct oqueue_type *type, void *elem)
{
	struct oqueue_fn_exit *e = elem;

	e->ts = fn_ts_ns(e->ts);
	if (e->duration & FN_TS_RAW)
		e->duration = fn_cycles_ns(e->duration & ~FN_TS_RAW);
}

static const struct oqueue_type entry_type = {
	.name	= "oqueue_fn_entry",
	.size	= sizeof(struct oqueue_fn_entry),
	.encode	= encode_entry,
	.fixup	= fn_entry_fixup,
};

static const struct oqueue_type exit_type = {
	.name	= "oqueue_fn_exit",
	.size	= sizeof(struct oqueue_fn_exit),
	.encode	= encode_exit,
	.fixup	= fn_exit_fixup,
};

/* ---- Prototypes ---- */

static const char *const raw_arg_names[OQUEUE_FN_NR_ARGS] = {
	"arg0", "arg1", "arg2", "arg3", "arg4", "arg5",
};

/* Without BTF: six raw argument registers and a raw return register. */
static void fn_proto_init_raw(struct fn_proto *p)
{
	unsigned int i;

	memset(p, 0, sizeof(*p));
	p->nr_args = OQUEUE_FN_NR_ARGS;
	for (i = 0; i < OQUEUE_FN_NR_ARGS; i++) {
		p->args[i].name = raw_arg_names[i];
		p->args[i].kind = FN_VAL_UINT;
		p->args[i].size = sizeof(u64);
	}
	p->ret.name = "ret";
	p->ret.kind = FN_VAL_UINT;
	p->ret.size = sizeof(u64);
}

#ifdef CONFIG_DEBUG_INFO_BTF
#define FN_TYPE_MAX	128
#define FN_DECL_MAX	512

/* Append the C spelling of BTF type @id to @s. */
static void fn_fmt_type(const struct btf *btf, u32 id, struct seq_buf *s,
			int depth)
{
	const struct btf_type *t = id ? btf_type_by_id(btf, id) : NULL;
	const char *name;

	if (!t) {
		seq_buf_puts(s, "void");
		return;
	}
	if (depth > 8) {
		seq_buf_puts(s, "...");
		return;
	}
	name = btf_name_by_offset(btf, t->name_off);
	if (!name || !*name)
		name = "<anon>";

	switch (BTF_INFO_KIND(t->info)) {
	case BTF_KIND_PTR:
		fn_fmt_type(btf, t->type, s, depth + 1);
		seq_buf_puts(s, s->len && s->buffer[s->len - 1] == '*' ?
				"*" : " *");
		break;
	case BTF_KIND_CONST:
		seq_buf_puts(s, "const ");
		fn_fmt_type(btf, t->type, s, depth + 1);
		break;
	case BTF_KIND_VOLATILE:
		seq_buf_puts(s, "volatile ");
		fn_fmt_type(btf, t->type, s, depth + 1);
		break;
	case BTF_KIND_RESTRICT:
	case BTF_KIND_TYPE_TAG:
		fn_fmt_type(btf, t->type, s, depth + 1);
		break;
	case BTF_KIND_ARRAY:
		fn_fmt_type(btf, btf_array(t)->type, s, depth + 1);
		seq_buf_puts(s, "[]");
		break;
	case BTF_KIND_STRUCT:
		seq_buf_printf(s, "struct %s", name);
		break;
	case BTF_KIND_UNION:
		seq_buf_printf(s, "union %s", name);
		break;
	case BTF_KIND_FWD:
		seq_buf_printf(s, "%s %s",
			       btf_type_kflag(t) ? "union" : "struct", name);
		break;
	case BTF_KIND_ENUM:
	case BTF_KIND_ENUM64:
		seq_buf_printf(s, "enum %s", name);
		break;
	case BTF_KIND_FUNC_PROTO:
		seq_buf_puts(s, "function");
		break;
	default:
		seq_buf_puts(s, name);
	}
}

static const char *fn_type_name(const struct btf *btf, u32 id)
{
	char *buf = kmalloc(FN_TYPE_MAX, GFP_KERNEL);
	struct seq_buf s;

	if (!buf)
		return NULL;
	seq_buf_init(&s, buf, FN_TYPE_MAX);
	fn_fmt_type(btf, id, &s, 0);
	seq_buf_str(&s);
	return buf;
}

/*
 * Work out how to decode BTF type @id from a single register. Returns false
 * for values that are not passed in one general purpose register.
 */
static bool fn_val_init(const struct btf *btf, u32 id, struct fn_val *v)
{
	const struct btf_type *t = btf_type_skip_modifiers(btf, id, NULL);
	u8 enc;

	if (!t)
		return false;
	switch (BTF_INFO_KIND(t->info)) {
	case BTF_KIND_PTR:
		v->kind = FN_VAL_PTR;
		v->size = sizeof(void *);
		break;
	case BTF_KIND_INT:
		if (t->size > sizeof(u64))
			return false;
		enc = btf_int_encoding(t);
		v->kind = enc & BTF_INT_BOOL ? FN_VAL_BOOL :
			  enc & BTF_INT_SIGNED ? FN_VAL_SINT : FN_VAL_UINT;
		v->size = t->size;
		break;
	case BTF_KIND_ENUM:
	case BTF_KIND_ENUM64:
		if (t->size > sizeof(u64))
			return false;
		v->kind = btf_type_kflag(t) ? FN_VAL_SINT : FN_VAL_UINT;
		v->size = t->size;
		break;
	default:
		/* Structs and unions by value, floats... */
		return false;
	}
	v->type = fn_type_name(btf, id);
	return true;
}

/* Fill @p from @sym's BTF prototype, if there is one. */
static void fn_proto_init_btf(struct fn_proto *p, const char *sym)
{
	const struct btf_type *func, *proto;
	const struct btf_param *params;
	unsigned int i, n, nr = 0;
	struct seq_buf decl;
	struct btf *btf;
	char *buf;
	s32 id;

	id = bpf_find_btf_id(sym, BTF_KIND_FUNC, &btf);
	if (id < 0)
		return;
	func = btf_type_by_id(btf, id);
	proto = func ? btf_type_by_id(btf, func->type) : NULL;
	if (!proto || !btf_type_is_func_proto(proto))
		goto out;

	params = btf_params(proto);
	n = btf_type_vlen(proto);
	for (i = 0; i < n && nr < OQUEUE_FN_NR_ARGS; i++, nr++) {
		struct fn_val *v = &p->args[nr];
		const char *name;

		/* Variadic, or not in a single register. */
		if (!params[i].type || !fn_val_init(btf, params[i].type, v))
			break;
		name = btf_name_by_offset(btf, params[i].name_off);
		v->name = name && *name ? kstrdup(name, GFP_KERNEL) :
					  kasprintf(GFP_KERNEL, "arg%u", i);
		if (!v->name)
			v->name = raw_arg_names[nr];
	}
	p->nr_args = nr;
	p->args_truncated = nr < n;

	p->ret_void = !proto->type;
	if (!p->ret_void && !fn_val_init(btf, proto->type, &p->ret)) {
		p->ret.kind = FN_VAL_UINT;
		p->ret.size = sizeof(u64);
		p->ret.type = fn_type_name(btf, proto->type);
	}

	buf = kmalloc(FN_DECL_MAX, GFP_KERNEL);
	if (!buf)
		goto out;
	seq_buf_init(&decl, buf, FN_DECL_MAX);
	fn_fmt_type(btf, proto->type, &decl, 0);
	seq_buf_printf(&decl, "%s%s(", decl.len && buf[decl.len - 1] == '*' ?
		       "" : " ", sym);
	for (i = 0; i < n; i++) {
		const char *name = btf_name_by_offset(btf, params[i].name_off);

		if (i)
			seq_buf_puts(&decl, ", ");
		if (!params[i].type) {
			seq_buf_puts(&decl, "...");
			continue;
		}
		fn_fmt_type(btf, params[i].type, &decl, 0);
		if (name && *name)
			seq_buf_printf(&decl, "%s%s",
				       buf[decl.len - 1] == '*' ? "" : " ",
				       name);
	}
	seq_buf_puts(&decl, n ? ")" : "void)");
	seq_buf_str(&decl);
	p->decl = buf;
out:
	btf_put(btf);
}
#else
static void fn_proto_init_btf(struct fn_proto *p, const char *sym) { }
#endif

static void fn_proto_init(struct fn_proto *p, const char *sym)
{
	fn_proto_init_raw(p);
	fn_proto_init_btf(p, sym);
}

/* ---- fprobe handlers ---- */

static void fn_produce_entry(struct oqueue_fn *f, unsigned long ret_ip,
			     struct ftrace_regs *fregs)
{
	struct oqueue_fn_entry e;
	int i;

	if (!rcu_is_watching())
		return;

	e.ts = fn_now(f->q);
	e.caller = ret_ip;
	for (i = 0; i < OQUEUE_FN_NR_ARGS; i++)
		e.args[i] = ftrace_regs_get_argument(fregs, i);
	e.cpu = raw_smp_processor_id();
	e.pid = current->pid;
	e.ctx = fn_ctx();
	oqueue_produce(f->q, &e);
}

static int fn_entry_handler(struct fprobe *fp, unsigned long entry_ip,
			    unsigned long ret_ip, struct ftrace_regs *fregs,
			    void *data)
{
	struct oqueue_fn *f = container_of(fp, struct oqueue_fn, fp);

	if (f->exit) {
		/* Stash the start time for fn_exit_handler(). */
		*(u64 *)data = fn_now(f->q);
		return 0;
	}
	fn_produce_entry(f, ret_ip, fregs);
	return 0;
}

static void fn_exit_handler(struct fprobe *fp, unsigned long entry_ip,
			    unsigned long ret_ip, struct ftrace_regs *fregs,
			    void *data)
{
	struct oqueue_fn *f = container_of(fp, struct oqueue_fn, fp);
	struct oqueue_fn_exit e;

	if (!rcu_is_watching())
		return;

	e.ts = fn_now(f->q);
	e.caller = ret_ip;
	e.ret = ftrace_regs_get_return_value(fregs);
	e.duration = fn_duration(e.ts, *(u64 *)data);
	e.cpu = raw_smp_processor_id();
	e.pid = current->pid;
	e.ctx = fn_ctx();
	oqueue_produce(f->q, &e);
}

/* ---- Static sites ---- */

u64 __oqueue_static_now(void)
{
	return fn_now(NULL);
}
EXPORT_SYMBOL_GPL(__oqueue_static_now);

void __oqueue_static_entry(struct oqueue_static_site *s, unsigned long caller,
			   const u64 *args)
{
	struct oqueue_fn_entry e;

	if (!rcu_is_watching())
		return;

	e.ts = fn_now(s->q);
	e.caller = caller;
	memcpy(e.args, args, sizeof(e.args));
	e.cpu = raw_smp_processor_id();
	e.pid = current->pid;
	e.ctx = fn_ctx();
	oqueue_produce(s->q, &e);
}
EXPORT_SYMBOL_GPL(__oqueue_static_entry);

void __oqueue_static_exit(struct oqueue_static_site *s, unsigned long caller,
			  u64 ret, u64 start_ns)
{
	struct oqueue_fn_exit e;

	if (!rcu_is_watching())
		return;

	e.ts = fn_now(s->q);
	e.caller = caller;
	e.ret = ret;
	e.duration = fn_duration(e.ts, start_ns);
	e.cpu = raw_smp_processor_id();
	e.pid = current->pid;
	e.ctx = fn_ctx();
	oqueue_produce(s->q, &e);
}
EXPORT_SYMBOL_GPL(__oqueue_static_exit);

static struct oqueue_static_site *
fn_find_site(struct oqueue_static_site **sites, unsigned int nr,
	     const char *sym, bool exit)
{
	unsigned int i;

	for (i = 0; i < nr; i++)
		if (sites[i]->exit == exit && !strcmp(sites[i]->sym, sym))
			return sites[i];
	return NULL;
}

/* The static site of @sym's @exit OQueue, in vmlinux or a loaded module. */
static struct oqueue_static_site *fn_static_site(const char *sym, bool exit)
{
	struct oqueue_static_site *s;
	struct oq_mod *sm;

	s = fn_find_site(static_sites, nr_static_sites, sym, exit);
	if (s)
		return s;
	mutex_lock(&oq_mods_lock);
	list_for_each_entry(sm, &oq_mods, node) {
		s = fn_find_site(sm->mod->oqueue_static_sites,
				 sm->mod->num_oqueue_static_sites, sym, exit);
		if (s)
			break;
	}
	mutex_unlock(&oq_mods_lock);
	return s;
}

static unsigned int fn_resolve(const char *sym, unsigned long *addrs);

/* ---- Activation ---- */

static int fn_activate(struct oqueue *q)
{
	struct oqueue_fn *f = q->priv;
	int ret;

	/* Modules may have come or gone since the last activation. */
	f->nr_addrs = fn_resolve(f->sym, f->addrs);
	if (!f->nr_addrs)
		return -ENOENT;

	/* A static site is the only producer of its OQueue. */
	if (f->site) {
		static_branch_enable(&f->site->key);
		f->producer = FN_PRODUCER_STATIC;
		f->active = true;
		return 0;
	}
	memset(&f->fp, 0, sizeof(f->fp));
	f->fp.entry_handler = fn_entry_handler;
	if (f->exit) {
		f->fp.exit_handler = fn_exit_handler;
		f->fp.entry_data_size = sizeof(u64);
	}
	ret = register_fprobe_ips(&f->fp, f->addrs, f->nr_addrs);
	f->producer = FN_PRODUCER_FPROBE;
	f->active = !ret;
	return ret;
}

static void fn_deactivate(struct oqueue *q)
{
	struct oqueue_fn *f = q->priv;

	switch (f->producer) {
	case FN_PRODUCER_FPROBE:
		unregister_fprobe(&f->fp);
		break;
	case FN_PRODUCER_STATIC:
		if (f->site)
			static_branch_disable(&f->site->key);
		break;
	}
	f->active = false;
}

static void fn_show_proto(struct seq_file *m, const struct fn_proto *p,
			  bool exit)
{
	unsigned int i;

	if (p->decl)
		seq_printf(m, "prototype: \"%s\"\n", p->decl);
	else
		seq_puts(m, "prototype: null\n");
	if (!exit) {
		seq_puts(m, p->nr_args ? "args:\n" : "args: []\n");
		for (i = 0; i < p->nr_args; i++) {
			seq_printf(m, "  - name: %s\n", p->args[i].name);
			if (p->args[i].type)
				seq_printf(m, "    type: \"%s\"\n",
					   p->args[i].type);
		}
		if (p->args_truncated)
			seq_puts(m, "args_truncated: true\n");
	} else if (p->ret_void) {
		seq_puts(m, "ret: void\n");
	} else if (p->ret.type) {
		seq_printf(m, "ret: \"%s\"\n", p->ret.type);
	}
}

/* Called with q->lock held: how @f is produced, or would be if observed. */
static const char *fn_producer_name(struct oqueue_fn *f)
{
	if (f->active)
		return f->producer == FN_PRODUCER_FPROBE ? "fprobe" : "static";
	return f->site ? "static" : "fprobe";
}

static void fn_show(struct oqueue *q, struct seq_file *m)
{
	struct oqueue_fn *f = q->priv;
	struct oqueue_replaceable *c = NULL;
	const char *producer;

	seq_printf(m, "function: %s\n", f->sym);
	seq_printf(m, "kind: %s\n", f->exit ? "exit" : "entry");
	seq_printf(m, "instances: %u\n", f->nr_addrs);
	fn_show_proto(m, &f->proto, f->exit);
	mutex_lock(&q->lock);
	producer = fn_producer_name(f);
	seq_printf(m, "producer: %s\n", producer);
	if (f->site) {
		seq_printf(m, "static_branch_enabled: %s\n",
			   static_key_enabled(&f->site->key) ? "true" : "false");
		/*
		 * Shown after q->lock is dropped: replacements attach observers
		 * (q->lock) under the replaceable mutex. The module reference
		 * keeps the replaceable, which q->lock kept bound, meanwhile.
		 */
		c = f->site->replaceable;
		if (c && !try_module_get(c->mod))
			c = NULL;
	}
	mutex_unlock(&q->lock);
	if (c) {
		oqueue_show_replaceable(c, m);
		module_put(c->mod);
	}
	if (strcmp(producer, "fprobe"))
		return;
	seq_printf(m, "fprobe_registered: %s\n",
		   fprobe_is_registered(&f->fp) ? "true" : "false");
	seq_printf(m, "fprobe_nmissed: %lu\n", READ_ONCE(f->fp.nmissed));
}

static const struct oqueue_ops fn_ops = {
	.activate	= fn_activate,
	.deactivate	= fn_deactivate,
	.show		= fn_show,
};

/* 0 for a function's entry OQueue, 1 for its exit, -1 for others. */
int oqueue_fn_kind(struct oqueue *q)
{
	if (q->ops != &fn_ops)
		return -1;
	return ((struct oqueue_fn *)q->priv)->exit;
}

/* ---- Lookup ---- */

struct fn_addrs {
	unsigned int	nr;
	unsigned long	*addrs;
};

static int fn_addrs_one(void *data, unsigned long addr)
{
	struct fn_addrs *a = data;

	if (!ftrace_location(addr))
		return 0;
	if (a->addrs)
		a->addrs[a->nr] = addr;
	return ++a->nr == OQUEUE_FN_MAX_ADDRS;
}

struct fn_mod_match {
	const char	*sym;
	struct fn_addrs	*a;
};

static int fn_mod_match_one(void *data, const char *name, unsigned long addr)
{
	struct fn_mod_match *m = data;

	return strcmp(name, m->sym) ? 0 : fn_addrs_one(m->a, addr);
}

/*
 * Find the ftrace-able functions called @sym, in vmlinux and in modules;
 * static functions may share a name. @addrs may be NULL to only count them.
 */
static unsigned int fn_resolve(const char *sym, unsigned long *addrs)
{
	struct fn_addrs a = { .addrs = addrs };
	struct fn_mod_match m = { .sym = sym, .a = &a };

	kallsyms_on_each_match_symbol(fn_addrs_one, sym, &a);
	if (a.nr < OQUEUE_FN_MAX_ADDRS)
		module_kallsyms_on_each_symbol(NULL, fn_mod_match_one, &m);
	return a.nr;
}

bool oqueue_fn_traceable(const char *sym)
{
	return fn_resolve(sym, NULL);
}

static int addr_cmp(const void *a, const void *b)
{
	unsigned long x = *(const unsigned long *)a;
	unsigned long y = *(const unsigned long *)b;

	return x < y ? -1 : x > y;
}

/* Called with oq_mods_lock held. */
static bool fn_addr_strong(unsigned long addr)
{
	struct oq_mod *sm;
	unsigned int i;

	if (bsearch(&addr, strong_addrs, nr_strong_addrs,
		    sizeof(*strong_addrs), addr_cmp))
		return true;
	list_for_each_entry(sm, &oq_mods, node)
		for (i = 0; i < sm->mod->num_oqueue_strong_fns; i++)
			if (sm->mod->oqueue_strong_fns[i] == addr)
				return true;
	return false;
}

static bool fn_addrs_strong(const unsigned long *addrs, unsigned int nr)
{
	bool strong = false;
	unsigned int i;

	mutex_lock(&oq_mods_lock);
	for (i = 0; i < nr && !strong; i++)
		strong = fn_addr_strong(addrs[i]);
	mutex_unlock(&oq_mods_lock);
	return strong;
}

/* Was @sym annotated with OQUEUE_STRONG_OBSERVABLE()? */
bool oqueue_fn_strong(const char *sym)
{
	unsigned long addrs[OQUEUE_FN_MAX_ADDRS];

	return fn_addrs_strong(addrs, fn_resolve(sym, addrs));
}

/* List the strongly observable functions, one per line. */
void oqueue_fn_show_strong(struct seq_file *m)
{
	struct oq_mod *sm;
	unsigned int i;

	for (i = 0; i < nr_strong_addrs; i++)
		seq_printf(m, "%ps\n", (void *)strong_addrs[i]);
	mutex_lock(&oq_mods_lock);
	list_for_each_entry(sm, &oq_mods, node)
		for (i = 0; i < sm->mod->num_oqueue_strong_fns; i++)
			/* %ps appends " [module]". */
			seq_printf(m, "%ps\n",
				   (void *)sm->mod->oqueue_strong_fns[i]);
	mutex_unlock(&oq_mods_lock);
}

static int fn_each_replaceable(struct oqueue_static_site **sites,
			      unsigned int nr,
			      int (*fn)(struct oqueue_replaceable *c, void *data),
			      void *data)
{
	unsigned int i;
	int ret;

	for (i = 0; i < nr; i++) {
		if (sites[i]->exit || !sites[i]->replaceable)
			continue;
		ret = fn(sites[i]->replaceable, data);
		if (ret)
			return ret;
	}
	return 0;
}

/*
 * The modules with static sites, each with a reference, so that their
 * sites can be walked without oq_mods_lock: the walkers' callbacks attach
 * replacements, which takes locks (the reset gate, the replaceable mutex) that
 * are held where oq_mods_lock is taken. Only live modules: a reference
 * does not keep a module whose init fails. Release with fn_mods_put().
 */
static struct module **fn_mods_get(unsigned int *nr)
{
	struct module **mods;
	struct oq_mod *sm;
	unsigned int n = 0;

	mutex_lock(&oq_mods_lock);
	list_for_each_entry(sm, &oq_mods, node)
		n++;
	mods = kmalloc_array(max(n, 1U), sizeof(*mods), GFP_KERNEL);
	if (mods) {
		n = 0;
		list_for_each_entry(sm, &oq_mods, node)
			if (READ_ONCE(sm->mod->state) == MODULE_STATE_LIVE &&
			    try_module_get(sm->mod))
				mods[n++] = sm->mod;
	}
	mutex_unlock(&oq_mods_lock);
	*nr = n;
	return mods;
}

static void fn_mods_put(struct module **mods, unsigned int nr)
{
	while (nr--)
		module_put(mods[nr]);
	kfree(mods);
}

/* Call @fn on each replaceable function until it returns non-zero. */
int oqueue_for_each_replaceable(int (*fn)(struct oqueue_replaceable *c,
					 void *data), void *data)
{
	struct module **mods;
	unsigned int i, nr;
	int ret;

	ret = fn_each_replaceable(static_sites, nr_static_sites, fn, data);
	if (ret)
		return ret;
	mods = fn_mods_get(&nr);
	if (!mods)
		return -ENOMEM;
	for (i = 0; i < nr && !ret; i++)
		ret = fn_each_replaceable(mods[i]->oqueue_static_sites,
					 mods[i]->num_oqueue_static_sites,
					 fn, data);
	fn_mods_put(mods, nr);
	return ret;
}
EXPORT_SYMBOL_GPL(oqueue_for_each_replaceable);

static int fn_each_arg_rewritable(struct oqueue_static_site **sites, unsigned int nr,
			   int (*fn)(struct oqueue_arg_rewritable *m, void *data),
			   void *data)
{
	unsigned int i;
	int ret;

	for (i = 0; i < nr; i++) {
		if (!sites[i]->arg_rewritable)
			continue;
		ret = fn(sites[i]->arg_rewritable, data);
		if (ret)
			return ret;
	}
	return 0;
}

/* Call @fn on each arg-rewritable until it returns non-zero. */
int oqueue_for_each_arg_rewritable(int (*fn)(struct oqueue_arg_rewritable *m, void *data),
			    void *data)
{
	struct module **mods;
	unsigned int i, nr;
	int ret;

	ret = fn_each_arg_rewritable(static_sites, nr_static_sites, fn, data);
	if (ret)
		return ret;
	mods = fn_mods_get(&nr);
	if (!mods)
		return -ENOMEM;
	for (i = 0; i < nr && !ret; i++)
		ret = fn_each_arg_rewritable(mods[i]->oqueue_static_sites,
					     mods[i]->num_oqueue_static_sites,
					     fn, data);
	fn_mods_put(mods, nr);
	return ret;
}
EXPORT_SYMBOL_GPL(oqueue_for_each_arg_rewritable);

static int fn_show_arg_rewritable(struct oqueue_arg_rewritable *m, void *s)
{
	oqueue_arg_rewritable_show_line(m, s);
	return 0;
}

/* List the arg-rewritable functions, one per line, with their arg-rewriters. */
void oqueue_fn_show_arg_rewritables(struct seq_file *m)
{
	oqueue_for_each_arg_rewritable(fn_show_arg_rewritable, m);
}

static int fn_show_replaceable(struct oqueue_replaceable *c, void *m)
{
	oqueue_show_replaceable_line(c, m);
	return 0;
}

/* List the replaceable functions, one per line, with their replacements. */
void oqueue_fn_show_replaceables(struct seq_file *m)
{
	oqueue_for_each_replaceable(fn_show_replaceable, m);
}

/*
 * Bind the static sites of @mod to their function OQueues as it comes, and
 * enable those already observed (the module was reloaded while observed);
 * unbind them as it goes.
 */
static void fn_bind_sites(struct module *mod, bool bind)
{
	struct oqueue_static_site *s;
	struct oqueue_fn *f;
	int bkt;

	mutex_lock(&fn_lock);
	hash_for_each(fn_table, bkt, f, node) {
		s = fn_find_site(mod->oqueue_static_sites,
				 mod->num_oqueue_static_sites, f->sym, f->exit);
		if (!s)
			continue;
		mutex_lock(&f->q->lock);
		if (bind) {
			s->q = f->q;
			f->site = s;
			if (f->active && f->producer == FN_PRODUCER_STATIC)
				static_branch_enable(&s->key);
		} else if (f->site == s) {
			f->site = NULL;
		}
		mutex_unlock(&f->q->lock);
	}
	mutex_unlock(&fn_lock);
}

/*
 * Replaceable functions a livepatch adds were compiled as vmlinux code, so
 * their THIS_MODULE is NULL: give them their module, so that replacements in
 * other modules pin it while attached.
 */
static void fn_claim_replaceables(struct module *mod)
{
	struct oqueue_replaceable *c;
	unsigned int i;

	for (i = 0; i < mod->num_oqueue_static_sites; i++) {
		struct oqueue_arg_rewritable *m = mod->oqueue_static_sites[i]->arg_rewritable;

		c = mod->oqueue_static_sites[i]->replaceable;
		if (c && !c->mod && within_module((unsigned long)c, mod))
			c->mod = mod;
		if (m && !m->mod && within_module((unsigned long)m, mod))
			m->mod = mod;
	}
}

/* Track modules' annotations while they are loaded. */
static int fn_module_notify(struct notifier_block *nb, unsigned long state,
			    void *data)
{
	struct module *mod = data;
	struct oq_mod *sm;

	if (!mod->num_oqueue_strong_fns && !mod->num_oqueue_static_sites)
		return NOTIFY_DONE;

	if (state == MODULE_STATE_COMING) {
		sm = kzalloc(sizeof(*sm), GFP_KERNEL);
		if (!sm) {
			pr_warn("oqueue: %s: cannot allow strong observers or static sites\n",
				mod->name);
			return NOTIFY_DONE;
		}
		sm->mod = mod;
		fn_claim_replaceables(mod);
		mutex_lock(&oq_mods_lock);
		list_add_tail(&sm->node, &oq_mods);
		mutex_unlock(&oq_mods_lock);
		fn_bind_sites(mod, true);
	} else if (state == MODULE_STATE_GOING) {
		fn_bind_sites(mod, false);
		mutex_lock(&oq_mods_lock);
		list_for_each_entry(sm, &oq_mods, node) {
			if (sm->mod == mod) {
				list_del(&sm->node);
				kfree(sm);
				break;
			}
		}
		mutex_unlock(&oq_mods_lock);
	}
	return NOTIFY_DONE;
}
ZAPOS_WRITES(oqueue_fn_mods, fn_module_notify);

static struct notifier_block fn_module_nb = {
	.notifier_call = fn_module_notify,
};

/* Copy the annotations and sites out of init data before it is freed. */
static int __init oqueue_fn_init(void)
{
	unsigned int nr = __stop_oqueue_strong_fns - __start_oqueue_strong_fns;

#ifdef CONFIG_X86
	fn_tsc_ok = boot_cpu_has(X86_FEATURE_CONSTANT_TSC) &&
		    boot_cpu_has(X86_FEATURE_NONSTOP_TSC) && tsc_khz;
#endif

	strong_addrs = kmemdup_array(__start_oqueue_strong_fns, nr,
				     sizeof(*strong_addrs), GFP_KERNEL);
	if (!strong_addrs)
		return -ENOMEM;
	sort(strong_addrs, nr, sizeof(*strong_addrs), addr_cmp, NULL);
	nr_strong_addrs = nr;

	nr = __stop_oqueue_static_sites - __start_oqueue_static_sites;
	static_sites = kmemdup_array(__start_oqueue_static_sites, nr,
				     sizeof(*static_sites), GFP_KERNEL);
	if (!static_sites)
		return -ENOMEM;
	nr_static_sites = nr;
	return register_module_notifier(&fn_module_nb);
}
core_initcall(oqueue_fn_init);

/*
 * Get the OQueue for @kind ("entry" or "exit") of function @sym, creating it
 * if needed. Function OQueues live forever once created: they are small, and
 * fprobe exit handlers may still reference them after unregistration.
 */
struct oqueue *oqueue_fn_get(const char *sym, const char *kind)
{
	bool exit = !strcmp(kind, "exit");
	u32 hash = full_name_hash(NULL, sym, strlen(sym)) ^ exit;
	struct oqueue_fn *f;
	char *path;

	if (!exit && strcmp(kind, "entry"))
		return ERR_PTR(-ENOENT);

	mutex_lock(&fn_lock);
	hash_for_each_possible(fn_table, f, node, hash) {
		if (f->exit == exit && !strcmp(f->sym, sym)) {
			/* Modules with annotations may have come or gone. */
			WRITE_ONCE(f->q->no_strong, !oqueue_fn_strong(sym));
			oqueue_get(f->q);
			mutex_unlock(&fn_lock);
			return f->q;
		}
	}

	f = kzalloc(struct_size(f, sym, strlen(sym) + 1), GFP_KERNEL);
	path = kasprintf(GFP_KERNEL, "fn.%s.%s", sym, kind);
	if (!f || !path)
		goto nomem;
	f->nr_addrs = fn_resolve(sym, f->addrs);
	if (!f->nr_addrs) {
		mutex_unlock(&fn_lock);
		kfree(path);
		kfree(f);
		return ERR_PTR(-ENOENT);
	}
	strcpy(f->sym, sym);
	f->exit = exit;
	f->type = exit ? exit_type : entry_type;
	fn_proto_init(&f->proto, sym);
	f->q = __oqueue_alloc(path, &f->type, &fn_ops, f, 0);
	if (!f->q)
		goto nomem;
	f->q->no_strong = !fn_addrs_strong(f->addrs, f->nr_addrs);
	f->site = fn_static_site(sym, exit);
	if (f->site)
		f->site->q = f->q;
	kfree(path);
	hash_add(fn_table, &f->node, hash);
	oqueue_get(f->q);
	mutex_unlock(&fn_lock);
	return f->q;
nomem:
	mutex_unlock(&fn_lock);
	kfree(path);
	kfree(f);
	return ERR_PTR(-ENOMEM);
}
ZAPOS_WRITES(oqueue_fn_table, oqueue_fn_get);

/* ---- Listing ---- */

struct fn_list_state {
	struct oqueue_fn_list	*l;
	/* Names and bytes counted by the first pass. */
	unsigned int		cap;
	size_t			len;
	bool			fill;
};

static int fn_list_one(void *data, const char *name, unsigned long addr)
{
	struct fn_list_state *s = data;
	size_t n;

	if (!ftrace_location(addr))
		return 0;
	n = strlen(name) + 1;
	if (s->fill) {
		/* kallsyms cannot grow, but be careful anyway. */
		if (s->l->nr == s->cap ||
		    s->l->names[s->l->nr] + n > s->l->buf + s->len)
			return 1;
		memcpy((char *)s->l->names[s->l->nr], name, n);
		s->l->nr++;
		s->l->names[s->l->nr] = s->l->names[s->l->nr - 1] + n;
	} else {
		s->l->nr++;
		s->len += n;
	}
	return 0;
}

static int fn_name_cmp(const void *a, const void *b)
{
	return strcmp(*(const char *const *)a, *(const char *const *)b);
}

/* List the ftrace-able functions in vmlinux and loaded modules. */
int oqueue_fn_list(struct oqueue_fn_list *l)
{
	struct fn_list_state s = { .l = l };
	unsigned int i, j, nr;

	memset(l, 0, sizeof(*l));
	kallsyms_on_each_symbol(fn_list_one, &s);
	module_kallsyms_on_each_symbol(NULL, fn_list_one, &s);
	nr = s.cap = l->nr;

	l->names = kvmalloc_array(nr + 1, sizeof(*l->names), GFP_KERNEL);
	l->buf = kvmalloc(s.len, GFP_KERNEL);
	if (!l->names || !l->buf) {
		kvfree(l->names);
		kvfree(l->buf);
		return -ENOMEM;
	}
	l->nr = 0;
	l->names[0] = l->buf;
	s.fill = true;
	kallsyms_on_each_symbol(fn_list_one, &s);
	module_kallsyms_on_each_symbol(NULL, fn_list_one, &s);

	/* Static functions may share a name; list each name once. */
	sort(l->names, l->nr, sizeof(*l->names), fn_name_cmp, NULL);
	for (i = j = 0; i < l->nr; i++)
		if (!j || strcmp(l->names[j - 1], l->names[i]))
			l->names[j++] = l->names[i];
	l->nr = j;
	return 0;
}
