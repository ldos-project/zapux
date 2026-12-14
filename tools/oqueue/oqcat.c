// SPDX-License-Identifier: GPL-2.0
/*
 * oqcat: print an oqueuefs stream (strong_observe or weak_observe) as one
 * JSON object per line.
 *
 * Usage: oqcat [-n count] [-r recent] [-f] FILE    (FILE may be - for stdin)
 *
 *   -n count   stop after count elements
 *   -r recent  weak_observe only: start at the most recent elements
 *   -f         weak_observe only: wait for more instead of stopping
 *
 * For weak_observe, the file position is the observer's cursor, so oqcat
 * reports on stderr how many elements it missed because they were
 * overwritten before it could read them.
 *
 * Example:
 *   mount -t oqueue none /sys/kernel/oqueue
 *   oqcat -n 10 /sys/kernel/oqueue/fn/vfs_read/entry/strong_observe
 */
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <poll.h>

static unsigned char buf[1 << 16];
static size_t len, off;
static int fd;
static int follow;

/* Make sure @n bytes are buffered at off. Returns 0 at end of stream. */
static int need(size_t n)
{
	while (len - off < n) {
		ssize_t r;

		if (off) {
			memmove(buf, buf + off, len - off);
			len -= off;
			off = 0;
		}
		r = read(fd, buf + len, sizeof(buf) - len);
		if (r < 0) {
			if (errno == EINTR)
				continue;
			if (errno == ESTALE)
				fprintf(stderr, "oqcat: observer revoked (fell behind)\n");
			else
				perror("oqcat: read");
			exit(1);
		}
		if (r == 0) {
			struct pollfd p = { .fd = fd, .events = POLLIN };

			if (!follow)
				return 0;
			if (poll(&p, 1, -1) < 0 && errno != EINTR) {
				perror("oqcat: poll");
				exit(1);
			}
			if (p.revents & POLLHUP)
				return 0;
			continue;
		}
		len += r;
	}
	return 1;
}

static int head(int *major, uint64_t *arg)
{
	unsigned char b;
	int extra;

	if (!need(1))
		return 0;
	b = buf[off++];
	*major = b >> 5;
	b &= 31;
	if (b < 24) {
		*arg = b;
		return 1;
	}
	if (b > 27) {
		fprintf(stderr, "oqcat: unsupported CBOR item\n");
		exit(1);
	}
	extra = 1 << (b - 24);
	if (!need(extra)) {
		fprintf(stderr, "oqcat: truncated stream\n");
		exit(1);
	}
	*arg = 0;
	while (extra--)
		*arg = (*arg << 8) | buf[off++];
	return 1;
}

static int item(int top)
{
	uint64_t arg, i;
	int major;

	if (!head(&major, &arg)) {
		if (top)
			return 0;
		fprintf(stderr, "oqcat: truncated stream\n");
		exit(1);
	}
	switch (major) {
	case 0:
		printf("%llu", (unsigned long long)arg);
		break;
	case 1:
		printf("-%llu", (unsigned long long)arg + 1);
		break;
	case 2:
	case 3:
		if (!need(arg)) {
			fprintf(stderr, "oqcat: truncated stream\n");
			exit(1);
		}
		putchar('"');
		for (i = 0; i < arg; i++) {
			unsigned char c = buf[off + i];

			if (major == 2)
				printf("%02x", c);
			else if (c == '"' || c == '\\')
				printf("\\%c", c);
			else if (c < 0x20)
				printf("\\u%04x", c);
			else
				putchar(c);
		}
		putchar('"');
		off += arg;
		break;
	case 4:
		putchar('[');
		for (i = 0; i < arg; i++) {
			if (i)
				putchar(',');
			item(0);
		}
		putchar(']');
		break;
	case 5:
		putchar('{');
		for (i = 0; i < arg; i++) {
			if (i)
				putchar(',');
			item(0);
			putchar(':');
			item(0);
		}
		putchar('}');
		break;
	case 7:
		if (arg == 20 || arg == 21 || arg == 22) {
			fputs(arg == 20 ? "false" : arg == 21 ? "true" : "null",
			      stdout);
			break;
		}
		/* fall through */
	default:
		fprintf(stderr, "oqcat: unsupported CBOR major type %d\n", major);
		exit(1);
	}
	return 1;
}

int main(int argc, char **argv)
{
	long count = -1, recent = -1, items = 0;
	off_t start;
	int opt;

	while ((opt = getopt(argc, argv, "n:r:f")) != -1) {
		switch (opt) {
		case 'n':
			count = strtol(optarg, NULL, 0);
			break;
		case 'r':
			recent = strtol(optarg, NULL, 0);
			break;
		case 'f':
			follow = 1;
			break;
		default:
			goto usage;
		}
	}
	if (optind + 1 != argc)
		goto usage;

	fd = strcmp(argv[optind], "-") ? open(argv[optind], O_RDONLY) : 0;
	if (fd < 0) {
		perror(argv[optind]);
		return 1;
	}
	if (recent >= 0 && lseek(fd, -recent, SEEK_END) < 0) {
		perror("oqcat: -r needs a weak_observe file");
		return 1;
	}
	/* Only weak_observe is seekable; its position is the cursor. */
	start = lseek(fd, 0, SEEK_CUR);
	setvbuf(stdout, NULL, _IOLBF, 0);
	while (count && item(1)) {
		putchar('\n');
		items++;
		if (count > 0)
			count--;
	}
	if (start >= 0) {
		/* Elements still buffered here were read but not printed. */
		off_t end = lseek(fd, 0, SEEK_CUR);
		long missed = (long)(end - start) - items;

		if (end >= 0 && off == len && missed > 0)
			fprintf(stderr, "oqcat: missed %ld elements\n", missed);
	}
	return 0;
usage:
	fprintf(stderr, "usage: %s [-n count] FILE\n", argv[0]);
	return 1;
}
