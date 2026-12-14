// SPDX-License-Identifier: GPL-2.0
/*
 * Helper for zapos.sh and zapos-reset.sh, built static by run.sh:
 *
 *   zapos-slice spin		spin forever (comm "zaposspin")
 *   zapos-slice attr PID	"runtime=N rr_ns=N custom=0|1": sched_getattr()'s
 *				sched_runtime (a fair task's slice) and
 *				sched_rr_get_interval()
 *   zapos-slice dl PID		"dl_ns=N": the task's deadline minus its
 *				vruntime, from debugfs sched/debug (-1 if it
 *				is not on a runqueue)
 *   zapos-slice rmw PID D	sched_getattr(), nice + D, sched_setattr() of
 *				what was read: a read-modify-write
 *   zapos-slice hold MB		fill MB of anonymous memory with a pattern
 *				and check all of it every 100 ms until
 *				SIGTERM, then print "hold mb=N checks=N bad=N"
 *				(bad: words that differed) and exit 0 if none
 *   zapos-slice sleeper POLICY PRIO NICE
 *				set its own policy (0 normal, 1 fifo, 2 rr),
 *				rt priority and nice, then wake every 50 ms
 *				forever
 */
#define _GNU_SOURCE
#include <sched.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

struct attr {
	uint32_t size, policy;
	uint64_t flags;
	int32_t nice;
	uint32_t prio;
	uint64_t runtime, deadline, period;
	uint32_t util_min, util_max;
};

static int getattr(pid_t pid, struct attr *a)
{
	memset(a, 0, sizeof(*a));
	return syscall(SYS_sched_getattr, pid, a, sizeof(*a), 0);
}

/* "123.456789" (ms.ns, as SPLIT_NS prints) in ns. */
static long long ns(const char *s)
{
	long long ms = 0, frac = 0;

	sscanf(s, "%lld.%lld", &ms, &frac);
	return ms * 1000000 + (ms < 0 ? -frac : frac);
}

static long long deadline_minus_vruntime(pid_t pid)
{
	FILE *f = fopen("/sys/kernel/debug/sched/debug", "r");
	char line[512];

	if (!f)
		return -2;
	while (fgets(line, sizeof(line), f)) {
		char st[8], comm[32], vr[32], el[4], dl[32];
		int p;

		/* " S comm pid vruntime E deadline ..." or ">R comm ..." */
		if (sscanf(line, "%7s %31s %d %31s %3s %31s", st, comm, &p, vr,
			   el, dl) != 6 || p != pid)
			continue;
		if (strcmp(el, "E") && strcmp(el, "N"))
			continue;
		fclose(f);
		return ns(dl) - ns(vr);
	}
	fclose(f);
	return -1;
}

static volatile sig_atomic_t stop;

static void on_term(int sig)
{
	(void)sig;
	stop = 1;
}

static int hold(long mb)
{
	size_t n = (size_t)mb << 17, i;	/* 8-byte words */
	unsigned long checks = 0, bad = 0;
	uint64_t *m = malloc(n * sizeof(*m));

	if (!m)
		return 1;
	for (i = 0; i < n; i++)
		m[i] = i * 0x9e3779b97f4a7c15ULL;
	signal(SIGTERM, on_term);
	printf("hold ready mb=%ld\n", mb);
	fflush(stdout);
	while (!stop) {
		for (i = 0; i < n; i++)
			bad += m[i] != i * 0x9e3779b97f4a7c15ULL;
		checks++;
		usleep(100000);
	}
	printf("hold mb=%ld checks=%lu bad=%lu\n", mb, checks, bad);
	return bad ? 1 : 0;
}

int main(int argc, char **argv)
{
	struct attr a;
	struct timespec ts;
	pid_t pid;

	if (argc == 2 && !strcmp(argv[1], "spin")) {
		prctl(PR_SET_NAME, "zaposspin");
		for (;;)
			;
	}
	if (argc < 3)
		return 2;
	if (!strcmp(argv[1], "hold"))
		return hold(atol(argv[2]));
	if (!strcmp(argv[1], "sleeper") && argc == 5) {
		memset(&a, 0, sizeof(a));
		a.size = sizeof(a);
		a.policy = atoi(argv[2]);
		a.prio = atoi(argv[3]);
		a.nice = atoi(argv[4]);
		if (syscall(SYS_sched_setattr, 0, &a, 0)) {
			perror("zapos-slice sleeper");
			return 1;
		}
		for (;;)
			usleep(50000);
	}
	pid = atoi(argv[2]);
	if (!strcmp(argv[1], "attr")) {
		if (getattr(pid, &a) || sched_rr_get_interval(pid, &ts)) {
			perror("zapos-slice attr");
			return 1;
		}
		printf("runtime=%llu rr_ns=%lld\n",
		       (unsigned long long)a.runtime,
		       (long long)ts.tv_sec * 1000000000 + ts.tv_nsec);
		return 0;
	}
	if (!strcmp(argv[1], "dl")) {
		printf("dl_ns=%lld\n", deadline_minus_vruntime(pid));
		return 0;
	}
	if (!strcmp(argv[1], "rmw") && argc == 4) {
		if (getattr(pid, &a)) {
			perror("zapos-slice getattr");
			return 1;
		}
		a.nice += atoi(argv[3]);
		if (syscall(SYS_sched_setattr, pid, &a, 0)) {
			perror("zapos-slice setattr");
			return 1;
		}
		return 0;
	}
	return 2;
}
