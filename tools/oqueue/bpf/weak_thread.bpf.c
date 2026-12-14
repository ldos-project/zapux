// SPDX-License-Identifier: GPL-2.0
/*
 * A policy, "wkthr", that warms up on a weak observer and a thread: struct
 * oqueue_bpf_weak_observer and struct oqueue_bpf_thread maps that name it.
 *
 * The weak observer keeps per-CPU histories of vfs_read()'s calls while
 * the policy warms up or is active. The thread's run() is called every
 * 10 ms on a kernel thread of its own, "oq-wkthr": it drains at most 256
 * calls a run with bpf_oqueue_weak_next(), keeps how many it read and how
 * many it lost, and once it has seen 64 proposes that the policy take over
 * ra_window, which its replacement then decides (Linux's window,
 * unchanged).
 *
 * With -DWK_WAIT, run() first waits up to a second for vfs_read() calls with
 * bpf_oqueue_weak_wait() instead of only polling.
 * With -DWK_HOG, a policy "wkhog" whose run() burns CPU in bpf_loop(), past
 * a small oqueue.thread_budget_ms: the thread is killed, and the policy
 * revoked.
 * With -DWK_STOP, a policy "wkstop" whose run() would sleep in a loop for
 * 100 s, checking bpf_oqueue_thread_should_stop(): stopping the policy ends
 * the sleep at once.
 */
#include "common.bpf.h"
#include "weak.bpf.h"

extern int bpf_oqueue_propose_ready(const char *name__str) __ksym;

#if defined(WK_HOG)
#define POLICY "wkhog"
#elif defined(WK_STOP)
#define POLICY "wkstop"
#else
#define POLICY "wkthr"
#endif

u64 runs, elems, lost, busy, unread, propose_rc, ra_calls, waits, wait_errs;
u64 stopped, burnt, full;
u32 handle;

static const char weak_name[] = "wk_reads";

SEC(".struct_ops.link")
struct oqueue_bpf_weak_observer wk_reads = {
	.name = "wk_reads",
	.path = "fn.vfs_read.entry",
	.policy = POLICY,
};

#if defined(WK_HOG)

static long burn(u64 i, void *ctx)
{
	*(u64 *)ctx += i * i;
	return 0;
}

SEC("struct_ops.s/wk_run")
int BPF_PROG(wk_run)
{
	u64 acc = 0;

	__sync_fetch_and_add(&runs, 1);
	bpf_loop(1 << 23, burn, &acc, 0);
	burnt += acc & 1;
	return 10;
}

#elif defined(WK_STOP)

SEC("struct_ops.s/wk_run")
int BPF_PROG(wk_run)
{
	int i;

	__sync_fetch_and_add(&runs, 1);
	for (i = 0; i < 1000; i++) {
		if (bpf_oqueue_thread_should_stop()) {
			stopped++;
			break;
		}
		bpf_oqueue_thread_sleep_ms(100);
	}
	return 10;
}

#else

SEC("struct_ops.s/wk_run")
int BPF_PROG(wk_run)
{
	struct oqueue_fn_entry e = {};
	int i, n;
	s64 l;

	__sync_fetch_and_add(&runs, 1);
	if (!handle) {
		n = bpf_oqueue_weak_find(weak_name);
		if (n < 0)
			return 10;
		handle = n;
	}
#ifdef WK_WAIT
	n = bpf_oqueue_weak_wait(handle, 1000);
	if (n < 0)
		wait_errs++;
	else
		waits++;
#endif
	for (i = 0; i < 256; i++) {
		n = bpf_oqueue_weak_next(handle, &e, sizeof(e));
		if (n == -EBUSY)
			busy++;
		if (n == -ENOENT)
			handle = 0;
		if (n <= 0)
			break;
		elems++;
		/* An entry element is a whole struct oqueue_fn_entry. */
		if (n == sizeof(e))
			full++;
	}
	if (i == 256)
		unread++;
	l = bpf_oqueue_weak_lost(handle);
	if (l >= 0)
		lost = l;
	if (elems >= 64 && !propose_rc)
		propose_rc = bpf_oqueue_propose_ready("ra_window");
	return 10;
}

#endif

SEC(".struct_ops.link")
struct oqueue_bpf_thread wk_thread = {
	.run = (void *)wk_run,
	.policy = POLICY,
};

SEC("struct_ops/wk_ra")
unsigned long BPF_PROG(wk_ra, struct readahead_control *ractl,
		       unsigned long req_count, unsigned long proposed,
		       unsigned long max_pages, bool async)
{
	__sync_fetch_and_add(&ra_calls, 1);
	return proposed;
}

SEC(".struct_ops.link")
struct oqueue_replacement_ra_window wk_ra_ops = {
	.replace = (void *)wk_ra,
	.policy = POLICY,
};

SEC(".struct_ops.link")
struct oqueue_bpf_policy wk_policy = {
	.name = POLICY,
#if !defined(WK_HOG) && !defined(WK_STOP)
	.warmup = true,
#endif
};
