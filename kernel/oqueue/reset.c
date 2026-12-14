// SPDX-License-Identifier: GPL-2.0
/*
 * The forced reset (CONFIG_OQUEUE_FORCED_RESET): after a policy, or a
 * replacement of no policy, is thrown out, reset what any policy may have
 * left in the kernel, from the kernel's own objects. See
 * Documentation/trace/oqueue.rst, "Forced reset".
 *
 * Order. kernel/oqueue/replace.c detaches the policy's replacements (static
 * calls back to the defaults), waits for the calls still in them, runs its
 * export(), and only then calls oqueue_reset_request(), with the policies' mutex (replace_lock) held,
 * after oqueue_reset_note() for each function the policy replaced or
 * rewrote the arguments of, and oqueue_reset_note_kfunc() for each kfunc
 * its eBPF programs call that writes a set recovery restores (kernel/
 * oqueue/bpf.c records them when the programs attach). The reset runs
 * later from a workqueue, never in the caller:
 *
 *   1. ZAPOS_DERIVED caches recomputed, ZAPOS_CONFIG values rederived
 *      (<linux/zapos.h>);
 *   2. recovery (zapos_recover()) of the ZAPOS sets
 *      those functions and kfuncs could have written (zapos_recovery_sets(),
 *      zapos_kfunc_recovery_sets()): each
 *      reconstructible set rebuilt, each cache purged, each
 *      ZAPOS_ORDER_DERIVED set re-sorted. The LRU lists (mm_lru), the run
 *      queues and the readahead state (mm_file_ra) are such sets; see
 *      their rebuild functions.
 *
 * Coalescing. oqueue_reset_note() marks a request's sets in the pending
 * mask before the request. A request queues the work; one made while the
 * reset runs queues it again, so it runs once more after (a work item never runs
 * nested or concurrently with itself), and any number of requests made
 * meanwhile are covered by that one run. "covered" counts the requests
 * whose reset has completed: a request is complete when covered reaches
 * the value "requests" had right after it.
 *
 * Serialisation. The reset holds reset_mutex while it runs. Attaching
 * (a replacement, an activation, a warmup, a replace, a commit) first waits
 * for a queued or running reset and holds reset_mutex across its work, so
 * no policy starts mid-reset and the reset does not reset a policy that
 * started after the throw-out it serves. Lock order: replace_lock, then
 * mask_lock (requests); reset_mutex, then the ZAPOS registry's mutex, then
 * replace_lock (taken by mm_lru_rebuild() only to look at
 * lruvec_scan_list's replacement), rq and lru locks; the reset takes
 * mask_lock alone. Nothing that holds replace_lock waits for the reset.
 *
 * Module unload: the reset calls no policy code; registered ZAPOS entries
 * are called under the registry's mutex, which unregistering takes. CPU
 * hotplug: every step takes the per-object locks the kernel's own paths
 * take (rq lock per task, lru_lock per lruvec) and holds no CPU's state
 * across a sleep, so a CPU may go or come at any point.
 */
#include <linux/bitmap.h>
#include <linux/ktime.h>
#include <linux/mm.h>
#include <linux/mm_inline.h>
#include <linux/oqueue_replace.h>
#include <linux/oqueue_rebuild.h>
#include <linux/zapos.h>
#include <linux/sched/clock.h>
#include <linux/slab.h>
#include <linux/seq_file.h>
#include <linux/spinlock.h>
#include <linux/string.h>
#include <linux/workqueue.h>

/* Held by the reset while it runs, and by attaches (the gate). */
static DEFINE_MUTEX(reset_mutex);

/* What one reset did; times in ns. */
struct reset_run {
	u64 seq;
	char why[24];
	char name[OQUEUE_POLICY_NAME_LEN];
	/* Requests it covers. */
	u64 requests;
	/* Of the last request it covers: throw-out began, quiesced, asked. */
	u64 trigger_ns, quiesced_ns, request_ns;
	u64 start_ns, end_ns;
	u64 recompute_ns, recover_ns, rederive_ns;
	unsigned int derived, config;
	/* The sets recovered, zapos_nr_sets() entries allocated. */
	unsigned int nr_recovered;
	struct zapos_recovered *recovered;
	/* mm_lru: "rebuilt", "owned" (by a policy's lists), "mglru"; "-". */
	const char *lru;
	struct oqueue_rebuild_stats lru_st, ra_st;
};

/* Under req_lock. */
static DEFINE_SPINLOCK(req_lock);
static struct {
	u64 requests, covered, runs, coalesced, lru_skipped;
	/* Requests while disabled: not reset, but covered. */
	u64 ignored;
	bool running;
	/* The last request. */
	char why[24];
	char name[OQUEUE_POLICY_NAME_LEN];
	u64 trigger_ns, quiesced_ns, request_ns;
	struct reset_run last;
	/* Settings. */
	bool enabled;
} rs = {
	.enabled	= true,
};

/*
 * The sets the requests not yet taken by a run could have written; under
 * mask_lock (requests sleep to look them up). NULL (no memory): every set.
 */
static DEFINE_MUTEX(mask_lock);
static unsigned long *pending_mask;

static int __init reset_init(void)
{
	pending_mask = bitmap_zalloc(max(zapos_nr_sets(), 1U), GFP_KERNEL);
	return 0;
}
core_initcall(reset_init);

void oqueue_reset_note(const char *fn)
{
	if (!fn)
		return;
	mutex_lock(&mask_lock);
	if (pending_mask)
		zapos_recovery_sets(fn, pending_mask);
	mutex_unlock(&mask_lock);
}

void oqueue_reset_note_kfunc(const char *name)
{
	mutex_lock(&mask_lock);
	if (pending_mask)
		zapos_kfunc_recovery_sets(name, pending_mask);
	mutex_unlock(&mask_lock);
}

static void reset_workfn(struct work_struct *work);
static DECLARE_WORK(reset_work, reset_workfn);

void oqueue_reset_request(const char *why, const char *name, u64 trigger_ns,
			  u64 quiesced_ns)
{
	u64 now = ktime_get_mono_fast_ns();
	unsigned long flags;
	bool queue;

	spin_lock_irqsave(&req_lock, flags);
	rs.requests++;
	queue = rs.enabled;
	if (!queue) {
		rs.ignored++;
		/* Nothing runs; whoever waits for it is done. */
		if (!rs.running && !work_pending(&reset_work))
			rs.covered = rs.requests;
	}
	strscpy(rs.why, why ?: "-");
	strscpy(rs.name, name ?: "-");
	rs.trigger_ns = trigger_ns ?: quiesced_ns;
	rs.quiesced_ns = quiesced_ns;
	rs.request_ns = now;
	spin_unlock_irqrestore(&req_lock, flags);
	if (queue)
		queue_work(system_unbound_wq, &reset_work);
}

void oqueue_reset_gate_enter(void)
{
	flush_work(&reset_work);
	mutex_lock(&reset_mutex);
}
EXPORT_SYMBOL_GPL(oqueue_reset_gate_enter);

void oqueue_reset_gate_exit(void)
{
	mutex_unlock(&reset_mutex);
}
EXPORT_SYMBOL_GPL(oqueue_reset_gate_exit);

/* ---- The steps ---- */

static u64 since(u64 *t)
{
	u64 now = local_clock(), d = now - *t;

	*t = now;
	return d;
}

static void reset_log(const struct reset_run *r)
{
	pr_info("oqueue: reset %llu (%s %s, %llu requests): trigger_to_quiesced_us=%llu quiesced_to_request_us=%llu request_to_start_us=%llu total_us=%llu zapos_us=%llu (recompute=%llu recover=%llu rederive=%llu; derived=%u sets=%u config=%u) lru=%s lru_us=%llu folios=%llu max_hold_us=%llu ra_us=%llu files=%llu\n",
		r->seq, r->why, r->name, r->requests,
		div_u64(r->quiesced_ns - r->trigger_ns, NSEC_PER_USEC),
		div_u64(r->request_ns - r->quiesced_ns, NSEC_PER_USEC),
		div_u64(r->start_ns - r->request_ns, NSEC_PER_USEC),
		div_u64(r->end_ns - r->start_ns, NSEC_PER_USEC),
		div_u64(r->recompute_ns + r->recover_ns + r->rederive_ns,
			NSEC_PER_USEC),
		div_u64(r->recompute_ns, NSEC_PER_USEC),
		div_u64(r->recover_ns, NSEC_PER_USEC),
		div_u64(r->rederive_ns, NSEC_PER_USEC),
		r->derived, r->nr_recovered, r->config, r->lru,
		div_u64(r->lru_st.total_ns, NSEC_PER_USEC), r->lru_st.objs,
		div_u64(r->lru_st.max_hold_ns, NSEC_PER_USEC),
		div_u64(r->ra_st.total_ns, NSEC_PER_USEC), r->ra_st.objs);
}

/* Whether @r recovered the set named @name. */
static bool recovered(const struct reset_run *r, const char *name)
{
	unsigned int i;

	for (i = 0; i < r->nr_recovered; i++)
		if (!strcmp(r->recovered[i].set->name, name))
			return true;
	return false;
}

/*
 * Take the pending mask into @mask (every set if there is none) and
 * recover those sets.
 */
static void reset_recover(struct reset_run *r, unsigned long *mask)
{
	unsigned int ns = zapos_nr_sets();

	mutex_lock(&mask_lock);
	if (pending_mask) {
		bitmap_copy(mask, pending_mask, ns);
		bitmap_zero(pending_mask, ns);
	} else {
		bitmap_fill(mask, ns);
	}
	mutex_unlock(&mask_lock);
	r->nr_recovered = zapos_recover(mask, r->recovered);
	r->lru = "-";
	if (recovered(r, "mm_lru")) {
		r->lru = oqueue_rebuild_last.lru;
		r->lru_st = oqueue_rebuild_last.lru_st;
	}
	if (recovered(r, "mm_file_ra"))
		r->ra_st = oqueue_rebuild_last.ra_st;
}

static void reset_workfn(struct work_struct *work)
{
	unsigned int ns = max(zapos_nr_sets(), 1U);
	struct zapos_recovered *old = NULL;
	unsigned long *mask;
	struct reset_run *r;
	u64 upto, t;

	r = kzalloc(sizeof(*r), GFP_KERNEL);
	mask = bitmap_zalloc(ns, GFP_KERNEL);
	if (r)
		r->recovered = kcalloc(ns, sizeof(*r->recovered), GFP_KERNEL);
	mutex_lock(&reset_mutex);
	spin_lock_irq(&req_lock);
	upto = rs.requests;
	/* Covered by a run already, or not to run (disabled meanwhile). */
	if (!r || !r->recovered || !mask || upto == rs.covered ||
	    !rs.enabled) {
		if (!rs.enabled)
			rs.covered = upto;
		spin_unlock_irq(&req_lock);
		mutex_unlock(&reset_mutex);
		if (r)
			kfree(r->recovered);
		kfree(r);
		bitmap_free(mask);
		return;
	}
	rs.running = true;
	r->seq = rs.runs + 1;
	r->requests = upto - rs.covered;
	strscpy(r->why, rs.why);
	strscpy(r->name, rs.name);
	r->trigger_ns = rs.trigger_ns;
	r->quiesced_ns = rs.quiesced_ns;
	r->request_ns = rs.request_ns;
	spin_unlock_irq(&req_lock);

	r->start_ns = ktime_get_mono_fast_ns();
	t = local_clock();
	r->derived = zapos_recompute_all();
	r->recompute_ns = since(&t);
	r->config = zapos_rederive_all();
	r->rederive_ns = since(&t);
	reset_recover(r, mask);
	r->recover_ns = since(&t);
	r->end_ns = ktime_get_mono_fast_ns();

	spin_lock_irq(&req_lock);
	rs.covered = upto;
	rs.runs++;
	rs.coalesced += r->requests - 1;
	rs.lru_skipped += !strcmp(r->lru, "owned") || !strcmp(r->lru, "mglru");
	rs.running = false;
	old = rs.last.recovered;
	rs.last = *r;
	spin_unlock_irq(&req_lock);
	reset_log(r);
	mutex_unlock(&reset_mutex);
	kfree(old);
	kfree(r);
	bitmap_free(mask);
}

/* ---- oqueuefs "reset" ---- */

void oqueue_reset_show(struct seq_file *m)
{
	unsigned int ns = max(zapos_nr_sets(), 1U), batch, n;
	struct reset_run *r = kmalloc(sizeof(*r), GFP_KERNEL);
	struct zapos_recovered *rec = kcalloc(ns, sizeof(*rec), GFP_KERNEL);
	u64 requests, covered, runs, coalesced, skipped, ignored;
	bool enabled, running, pending;

	if (!r || !rec)
		goto out;
	batch = READ_ONCE(oqueue_rebuild_batch);
	spin_lock_irq(&req_lock);
	requests = rs.requests;
	covered = rs.covered;
	runs = rs.runs;
	coalesced = rs.coalesced;
	skipped = rs.lru_skipped;
	ignored = rs.ignored;
	enabled = rs.enabled;
	running = rs.running;
	*r = rs.last;
	if (r->recovered)
		memcpy(rec, r->recovered, r->nr_recovered * sizeof(*rec));
	spin_unlock_irq(&req_lock);
	pending = work_pending(&reset_work);
	seq_printf(m, "enabled: %d\nbatch: %u\n", enabled, batch);
	seq_printf(m, "state: %s\n", running ? "running" :
		   pending ? "pending" : "idle");
	seq_printf(m, "requests: %llu\ncovered: %llu\nruns: %llu\ncoalesced: %llu\nlru_skipped: %llu\nignored: %llu\n",
		   requests, covered, runs, coalesced, skipped, ignored);
	if (!r->seq) {
		seq_puts(m, "last: none\n");
		goto out;
	}
	seq_printf(m, "last: seq=%llu why=%s name=%s requests=%llu end_ns=%llu trigger_to_quiesced_us=%llu quiesced_to_request_us=%llu request_to_start_us=%llu total_us=%llu recompute_us=%llu recover_us=%llu rederive_us=%llu derived=%u sets=%u config=%u lru=%s lru_us=%llu lru_folios=%llu lru_max_hold_us=%llu lru_holds=%llu ra_us=%llu ra_files=%llu\n",
		   r->seq, r->why, r->name, r->requests, r->end_ns,
		   div_u64(r->quiesced_ns - r->trigger_ns, NSEC_PER_USEC),
		   div_u64(r->request_ns - r->quiesced_ns, NSEC_PER_USEC),
		   div_u64(r->start_ns - r->request_ns, NSEC_PER_USEC),
		   div_u64(r->end_ns - r->start_ns, NSEC_PER_USEC),
		   div_u64(r->recompute_ns, NSEC_PER_USEC),
		   div_u64(r->recover_ns, NSEC_PER_USEC),
		   div_u64(r->rederive_ns, NSEC_PER_USEC),
		   r->derived, r->nr_recovered, r->config, r->lru,
		   div_u64(r->lru_st.total_ns, NSEC_PER_USEC), r->lru_st.objs,
		   div_u64(r->lru_st.max_hold_ns, NSEC_PER_USEC),
		   r->lru_st.holds,
		   div_u64(r->ra_st.total_ns, NSEC_PER_USEC), r->ra_st.objs);
	/*
	 * One line per set recovered: name class action(s) time; a set
	 * whose functions ran for another set shows 0 us.
	 */
	seq_printf(m, "recovered: %u\n", r->nr_recovered);
	for (n = 0; n < r->nr_recovered; n++) {
		const struct zapos_recovered *e = &rec[n];
		const struct zapos_set *s = e->set;

		seq_printf(m, "  %s %s %s%s%s %lluus\n", s->name,
			   zapos_class_name(s->cls),
			   !e->recovered ? "" :
			   s->cls == ZAPOS_CLS_CACHE ? "purge" : "rebuild",
			   e->recovered && e->resorted ? "+" : "",
			   e->resorted ? "resort" : "",
			   div_u64(e->ns, NSEC_PER_USEC));
	}
out:
	kfree(rec);
	kfree(r);
}

/*
 * "enable 0|1" (0: requests are counted, not run: a plain detach),
 * "batch N" (folios or tasks per hold).
 */
int oqueue_reset_write(char *cmd)
{
	char *arg = strchr(cmd, ' ');
	unsigned int v;

	if (!arg)
		return -EINVAL;
	*arg++ = '\0';
	arg = strim(arg);
	if (!strcmp(cmd, "enable")) {
		if (kstrtouint(arg, 0, &v) || v > 1)
			return -EINVAL;
		spin_lock_irq(&req_lock);
		rs.enabled = v;
		spin_unlock_irq(&req_lock);
		return 0;
	}
	if (!strcmp(cmd, "batch")) {
		if (kstrtouint(arg, 0, &v) || !v || v > 65536)
			return -EINVAL;
		WRITE_ONCE(oqueue_rebuild_batch, v);
		return 0;
	}
	return -EINVAL;
}
