// SPDX-License-Identifier: GPL-2.0
/*
 * A guard of the policy "double" (policy_double.bpf.c) that runs on a
 * thread of its own: a struct oqueue_bpf_guard map with only a run()
 * program, which the kernel calls over and over on "oq-double", and a weak
 * observer of no policy, "gt_exits", of ra_window's decisions, which the
 * guard reads through its handle.
 *
 * run() waits up to 100 ms for decisions with bpf_oqueue_weak_wait(),
 * drains them, and revokes the policy if more than eight decisions in
 * 100 ms were windows over max_window pages (32: the 128 KiB readahead the
 * test sets). It returns 1: the next call is a millisecond later, and waits
 * again. Stopping the guard ends the wait at once.
 *
 * With -DGT_HOG, run() burns CPU in bpf_loop() past a small
 * oqueue.thread_budget_ms: the thread is killed and guards nothing, and
 * nothing else waits for it.
 */
#include "common.bpf.h"
#include "weak.bpf.h"

extern int bpf_oqueue_revoke_policy(const char *reason__str,
				    struct bpf_prog_aux *aux) __ksym;

const volatile u64 max_window = 32;

u64 runs, decisions, large, revokes, revoke_errs, waits, burnt;
u32 handle;

static const char weak_name[] = "gt_exits";
static const char reason[] = "a thread saw more than 8 large windows in 100 ms";

SEC(".struct_ops.link")
struct oqueue_bpf_weak_observer gt_exits = {
	.name = "gt_exits",
	.path = "fn.oqueue_replaceable_ra_window.exit",
};

#ifdef GT_HOG

static long burn(u64 i, void *ctx)
{
	*(u64 *)ctx += i * i;
	return 0;
}

SEC("struct_ops.s/gt_run")
int BPF_PROG(gt_run)
{
	u64 acc = 0;

	__sync_fetch_and_add(&runs, 1);
	bpf_loop(1 << 23, burn, &acc, 0);
	burnt += acc & 1;
	return 1;
}

#else

static u64 window_start, window_large;

SEC("struct_ops.s/gt_run")
int BPF_PROG(gt_run)
{
	struct oqueue_fn_exit e = {};
	u64 now;
	int i, n;

	__sync_fetch_and_add(&runs, 1);
	if (!handle) {
		n = bpf_oqueue_weak_find(weak_name);
		if (n < 0)
			return 10;
		handle = n;
	}
	if (bpf_oqueue_weak_wait(handle, 100) > 0)
		waits++;
	for (i = 0; i < 512; i++) {
		n = bpf_oqueue_weak_next(handle, &e, sizeof(e));
		if (n <= 0)
			break;
		decisions++;
		if (e.ret > max_window) {
			large++;
			window_large++;
		}
	}
	now = bpf_ktime_get_ns();
	if (now - window_start > 100000000ULL) {
		window_start = now;
		window_large = 0;
	}
	if (window_large > 8) {
		window_large = 0;
		if (bpf_oqueue_revoke_policy(reason, NULL))
			revoke_errs++;
		else
			revokes++;
	}
	return 1;
}

#endif

SEC(".struct_ops.link")
struct oqueue_bpf_guard thread_guard = {
	.policy = "double",
	.run = (void *)gt_run,
};
