// SPDX-License-Identifier: GPL-2.0
/*
 * evo_workload: a toy long-running read workload for policy experiments
 * (Documentation/trace/oqueue-evolution.rst).
 *
 * It reads FILE (a large file, or a block device) forever, or for -d
 * seconds, in phases of -p seconds that alternate between two access
 * patterns:
 *
 *   seq   sequential reads of -s KiB, which gain from large readahead
 *         windows;
 *   runs  runs of -r sequential 4 KiB reads, each starting at a random page,
 *         which lose from them: what readahead brings in past a run's end
 *         is read for nothing.
 *
 * The page cache is kept cold: the pages behind the sequential reader, and
 * each run's neighbourhood after it, are dropped with
 * posix_fadvise(POSIX_FADV_DONTNEED), so every read goes to the device and
 * the readahead window decides how much I/O a read waits for.
 *
 * Every -i milliseconds it prints one line, the tail-latency probe:
 *
 *   evo t=<s> phase=<seq|runs> ops=<reads> mbps=<MB/s> p50_us=<us>
 *       p90_us=<us> p99_us=<us> max_us=<us>
 *
 * With -m NAME, it also publishes each interval's p50, p99 and throughput
 * into the BPF array
 * map NAME (key 0, struct evo_app below), if a map of that name exists, so
 * that a guard's periodic tick can poll the application's own view of its
 * service level. The map is looked up again every interval, so a guard can
 * be loaded, unloaded and reloaded while the workload runs.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/bpf.h>
#include <linux/fs.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

#define PAGE		4096UL
#define MAX_SAMPLES	(1 << 20)

/* The value of the -m map; the guard reads the same layout. */
struct evo_app {
	uint64_t seq;		/* incremented by every update */
	uint64_t p50_us;
	uint64_t p99_us;
	uint64_t mbps;
};

static uint32_t lat_us[MAX_SAMPLES];
static uint64_t nr_lat;

static uint64_t now_ns(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_MONOTONIC, &ts);
	return ts.tv_sec * 1000000000ULL + ts.tv_nsec;
}

static int cmp_u32(const void *a, const void *b)
{
	uint32_t x = *(const uint32_t *)a, y = *(const uint32_t *)b;

	return x < y ? -1 : x > y;
}

static long sys_bpf(int cmd, union bpf_attr *attr)
{
	return syscall(__NR_bpf, cmd, attr, sizeof(*attr));
}

/* A file descriptor of the BPF map called @name, or -1. */
static int find_map(const char *name)
{
	union bpf_attr attr;
	struct bpf_map_info info;
	uint32_t id = 0;
	int fd;

	for (;;) {
		memset(&attr, 0, sizeof(attr));
		attr.start_id = id;
		if (sys_bpf(BPF_MAP_GET_NEXT_ID, &attr))
			return -1;
		id = attr.next_id;
		memset(&attr, 0, sizeof(attr));
		attr.map_id = id;
		fd = sys_bpf(BPF_MAP_GET_FD_BY_ID, &attr);
		if (fd < 0)
			continue;
		memset(&info, 0, sizeof(info));
		memset(&attr, 0, sizeof(attr));
		attr.info.bpf_fd = fd;
		attr.info.info_len = sizeof(info);
		attr.info.info = (uintptr_t)&info;
		if (!sys_bpf(BPF_OBJ_GET_INFO_BY_FD, &attr) &&
		    !strncmp(info.name, name, sizeof(info.name)) &&
		    info.value_size == sizeof(struct evo_app))
			return fd;
		close(fd);
	}
}

static void publish(const char *map, uint64_t seq, uint64_t p50,
		    uint64_t p99, uint64_t mbps)
{
	struct evo_app v = {
		.seq = seq, .p50_us = p50, .p99_us = p99, .mbps = mbps,
	};
	union bpf_attr attr;
	uint32_t key = 0;
	int fd = find_map(map);

	if (fd < 0)
		return;
	memset(&attr, 0, sizeof(attr));
	attr.map_fd = fd;
	attr.key = (uintptr_t)&key;
	attr.value = (uintptr_t)&v;
	attr.flags = BPF_ANY;
	sys_bpf(BPF_MAP_UPDATE_ELEM, &attr);
	close(fd);
}

static uint64_t rnd_state = 0x9e3779b97f4a7c15ULL;

static uint64_t rnd(void)
{
	rnd_state ^= rnd_state << 13;
	rnd_state ^= rnd_state >> 7;
	rnd_state ^= rnd_state << 17;
	return rnd_state;
}

static void timed_read(int fd, char *buf, size_t len, off_t off,
		       uint64_t *bytes)
{
	uint64_t t0 = now_ns(), d;
	ssize_t n = pread(fd, buf, len, off);

	if (n < 0) {
		perror("evo_workload: pread");
		exit(1);
	}
	d = (now_ns() - t0) / 1000;
	if (nr_lat < MAX_SAMPLES)
		lat_us[nr_lat++] = d > UINT32_MAX ? UINT32_MAX : d;
	*bytes += n;
}

int main(int argc, char **argv)
{
	unsigned int phase_s = 10, interval_ms = 1000, seq_kb = 16, run = 8;
	const char *map = NULL;
	uint64_t duration_s = 0, seq_pos = 0, size, bytes = 0, seq = 0;
	uint64_t start, next, phase_start;
	int opt, fd, phase = 0;
	struct stat st;
	char *buf;

	while ((opt = getopt(argc, argv, "p:i:s:r:m:d:")) != -1) {
		switch (opt) {
		case 'p': phase_s = atoi(optarg); break;
		case 'i': interval_ms = atoi(optarg); break;
		case 's': seq_kb = atoi(optarg); break;
		case 'r': run = atoi(optarg); break;
		case 'm': map = optarg; break;
		case 'd': duration_s = strtoull(optarg, NULL, 0); break;
		default: goto usage;
		}
	}
	if (optind + 1 != argc || !phase_s || !interval_ms || !seq_kb || !run)
		goto usage;
	fd = open(argv[optind], O_RDONLY);
	if (fd < 0 || fstat(fd, &st)) {
		perror(argv[optind]);
		return 1;
	}
	size = st.st_size;
	if (S_ISBLK(st.st_mode) && ioctl(fd, BLKGETSIZE64, &size)) {
		perror("BLKGETSIZE64");
		return 1;
	}
	if (size < 64 << 20) {
		fprintf(stderr, "evo_workload: %s is smaller than 64 MiB\n",
			argv[optind]);
		return 1;
	}
	buf = aligned_alloc(PAGE, seq_kb * 1024UL > PAGE ? seq_kb * 1024UL : PAGE);
	posix_fadvise(fd, 0, 0, POSIX_FADV_DONTNEED);
	setvbuf(stdout, NULL, _IOLBF, 0);

	start = phase_start = now_ns();
	next = start + interval_ms * 1000000ULL;
	for (;;) {
		uint64_t now = now_ns();

		if (now >= next) {
			double secs = (now - start) / 1e9;
			double ival = (now - next + interval_ms * 1000000ULL) / 1e9;
			uint64_t p50 = 0, p90 = 0, p99 = 0, max = 0, mbps;

			if (nr_lat) {
				qsort(lat_us, nr_lat, sizeof(*lat_us), cmp_u32);
				p50 = lat_us[nr_lat / 2];
				p90 = lat_us[nr_lat * 9 / 10];
				p99 = lat_us[nr_lat * 99 / 100];
				max = lat_us[nr_lat - 1];
			}
			mbps = bytes / ival / 1e6;
			printf("evo t=%.1f phase=%s ops=%llu mbps=%llu p50_us=%llu p90_us=%llu p99_us=%llu max_us=%llu\n",
			       secs, phase ? "runs" : "seq",
			       (unsigned long long)nr_lat,
			       (unsigned long long)mbps,
			       (unsigned long long)p50,
			       (unsigned long long)p90,
			       (unsigned long long)p99,
			       (unsigned long long)max);
			if (map)
				publish(map, ++seq, p50, p99, mbps);
			nr_lat = 0;
			bytes = 0;
			next = now + interval_ms * 1000000ULL;
			if (duration_s && now - start >= duration_s * 1000000000ULL)
				return 0;
			if (now - phase_start >= phase_s * 1000000000ULL) {
				phase = !phase;
				phase_start = now;
				posix_fadvise(fd, 0, 0, POSIX_FADV_DONTNEED);
			}
		}

		if (!phase) {
			size_t len = seq_kb * 1024UL;

			if (seq_pos + len > size) {
				seq_pos = 0;
				posix_fadvise(fd, 0, 0, POSIX_FADV_DONTNEED);
			}
			timed_read(fd, buf, len, seq_pos, &bytes);
			seq_pos += len;
			/* Drop the MiB before last, behind the reader. */
			if (!(seq_pos & ((1 << 20) - 1)) && seq_pos >= 2 << 20)
				posix_fadvise(fd, seq_pos - (2 << 20), 1 << 20,
					      POSIX_FADV_DONTNEED);
		} else {
			uint64_t pages = (size - (4 << 20)) / PAGE;
			off_t off = (rnd() % pages) * PAGE;

			for (unsigned int i = 0; i < run; i++)
				timed_read(fd, buf, PAGE, off + i * PAGE, &bytes);
			/* The run and whatever readahead brought in after it. */
			posix_fadvise(fd, off, 4 << 20, POSIX_FADV_DONTNEED);
		}
	}

usage:
	fprintf(stderr,
		"usage: evo_workload [-p PHASE_S] [-i INTERVAL_MS] [-s SEQ_KB] [-r RUN_PAGES]\n"
		"                    [-m MAP] [-d DURATION_S] FILE\n");
	return 2;
}
