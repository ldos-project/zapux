// SPDX-License-Identifier: GPL-2.0
/*
 * Exercises /dev/oqueue_app_signal (samples/oqueue/oqueue_app_signal.c):
 * the rejections (malformed, wrong version, lease too long, replayed
 * sequence, foreign thread, duplicate open), then 300 records alternating
 * latency-sensitive and background phases, an expiring lease, an explicit
 * IDLE and an IDLE on close. Run it with tools/oqueue/bpf/app_trace.bpf.o
 * attached to see the records joined with scheduler events.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include "../../samples/oqueue/oqueue_app_signal.h"

static uint64_t now_ns(void)
{
	struct timespec ts;

	if (clock_gettime(CLOCK_MONOTONIC, &ts)) {
		perror("clock_gettime");
		exit(1);
	}
	return (uint64_t)ts.tv_sec * 1000000000ULL + ts.tv_nsec;
}

static void pause_ns(long ns)
{
	struct timespec ts = { .tv_sec = ns / 1000000000L,
			       .tv_nsec = ns % 1000000000L };

	while (nanosleep(&ts, &ts) && errno == EINTR)
		;
}

static void send_signal(int fd, struct oq_app_signal *s)
{
	if (write(fd, s, sizeof(*s)) != sizeof(*s)) {
		perror("signal write");
		exit(1);
	}
}

static void reject_signal(int fd, struct oq_app_signal *s, size_t size)
{
	if (write(fd, s, size) >= 0) {
		fprintf(stderr, "invalid signal accepted\n");
		exit(1);
	}
}

int main(int argc, char **argv)
{
	const char *device = argc > 1 ? argv[1] : "/dev/oqueue_app_signal";
	struct oq_app_signal s = {
		.version = 1, .phase = 1, .seq = 1,
		.slo_ns = 1000000, .lease_ns = 200000000,
	};
	uint64_t last = 0;
	int fd, duplicate, status;
	pid_t child;

	fd = open(device, O_WRONLY | O_CLOEXEC);
	if (fd < 0) {
		perror("open signal device");
		return 1;
	}
	duplicate = open(device, O_WRONLY | O_CLOEXEC);
	if (duplicate >= 0 || errno != EBUSY) {
		fprintf(stderr, "duplicate registration was not rejected with EBUSY\n");
		return 1;
	}
	reject_signal(fd, &s, sizeof(s) - 1);
	s.version = 99;
	reject_signal(fd, &s, sizeof(s));
	s.version = 1;
	s.lease_ns = 1000000001;
	reject_signal(fd, &s, sizeof(s));
	s.lease_ns = 200000000;
	send_signal(fd, &s);
	reject_signal(fd, &s, sizeof(s));
	child = fork();
	if (child < 0) {
		perror("fork");
		return 1;
	}
	if (!child) {
		s.seq++;
		errno = 0;
		_exit(write(fd, &s, sizeof(s)) < 0 && errno == EPERM ? 0 : 1);
	}
	if (waitpid(child, &status, 0) != child || !WIFEXITED(status) || WEXITSTATUS(status)) {
		fprintf(stderr, "foreign task could write registration\n");
		return 1;
	}
	for (int i = 0; i < 300; i++) {
		uint64_t start;

		s.seq++;
		s.latency_ns = last;
		s.phase = i < 150 ? 1 : 2;
		send_signal(fd, &s);
		start = now_ns();
		pause_ns(5000000);
		last = now_ns() - start;
	}
	/* A real wakeup after this lease expires must not revive the signal. */
	s.seq++;
	s.phase = 1;
	s.lease_ns = 1000000;
	s.latency_ns = last;
	send_signal(fd, &s);
	pause_ns(30000000);
	s.seq++;
	s.phase = 0;
	s.slo_ns = 0;
	s.lease_ns = 0;
	send_signal(fd, &s);
	if (close(fd)) {
		perror("close signal device");
		return 1;
	}
	/* Independently exercise release-driven IDLE, without an explicit clear. */
	fd = open(device, O_WRONLY | O_CLOEXEC);
	if (fd < 0) {
		perror("reopen signal device");
		return 1;
	}
	s.seq = 1;
	s.phase = 1;
	s.slo_ns = 1000000;
	s.lease_ns = 200000000;
	send_signal(fd, &s);
	if (close(fd)) {
		perror("close active signal device");
		return 1;
	}
	puts("EXT_SIGNAL_OK malformed/version/lease/sequence/ownership/duplicate checks passed");
	return 0;
}
