// SPDX-License-Identifier: GPL-2.0
/*
 * oqbpf: load BPF objects whose struct_ops maps are OQueue replacements
 * (struct oqueue_replacement_<name>) or observers (struct
 * oqueue_bpf_observer), attach every struct_ops map, wait, and print the
 * objects' global variables.
 *
 *   oqbpf [-n] [-t SECS] OBJ...
 *	Attach the maps of every OBJ, wait SECS seconds (or until SIGINT or
 *	SIGTERM), detach, print. Each policy is first asked to detach
 *	("detach <name>" to oqueuefs's policies, at $OQUEUE_FS or
 *	/sys/kernel/oqueue), which returns once it acknowledged or was
 *	revoked (within 100 ms), so that its own detach protocol runs; -n
 *	skips that, and destroying
 *	the links then forces the policy off.
 *   oqbpf -s SECS [-t SECS] OLD NEW
 *	Attach OLD's maps; after -s SECS, replace OLD with NEW and print
 *	OLD's variables; then wait -t SECS more and print NEW's. If OLD has
 *	a policy map (struct oqueue_bpf_policy), NEW's other maps are
 *	attached, which adds them to NEW's inactive policy, and OLD's policy
 *	link is updated to NEW's policy map, which replaces the policies, or,
 *	if NEW's policy warms up, starts its warmup until it cuts over.
 *	Otherwise each of OLD's links is updated to NEW's map in the same
 *	place, so each replacement is replaced with no call in between going
 *	to the default.
 *
 * Policy maps are attached after the other maps, so that a policy's
 * replacements are activated together.
 *
 * Exits non-zero if an object fails to load or attach.
 */
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <bpf/bpf.h>
#include <bpf/btf.h>
#include <bpf/libbpf.h>

#define MAX_LINKS	16

struct obj {
	const char		*path;
	struct bpf_object	*obj;
	struct bpf_link		*links[MAX_LINKS];
	struct bpf_map		*maps[MAX_LINKS];
	bool			policy[MAX_LINKS];
	int			nr;
};

enum { NOT_POLICIES, POLICIES, ALL };

static volatile sig_atomic_t stop;

static void on_signal(int sig)
{
	(void)sig;
	stop = 1;
}

static void wait_secs(int secs)
{
	for (int i = 0; secs < 0 || i < secs * 10; i++) {
		if (stop)
			return;
		usleep(100000);
	}
}

/* The policy name of a policy map: the first member of its value. */
static const char *policy_name(struct bpf_map *map)
{
	size_t size;
	const char *v = bpf_map__initial_value(map, &size);

	return v && size && memchr(v, '\0', size) ? v : NULL;
}

/* @name's state in oqueuefs's policies, into @state; empty if not there. */
static void policy_state(const char *oqfs, const char *name, char *state,
			 size_t len)
{
	char path[256], line[512];
	size_t n = strlen(name);
	FILE *f;

	state[0] = '\0';
	snprintf(path, sizeof(path), "%s/policies", oqfs);
	f = fopen(path, "r");
	if (!f)
		return;
	while (fgets(line, sizeof(line), f)) {
		if (strncmp(line, name, n) || line[n] != ' ')
			continue;
		sscanf(line + n + 1, "%31s", state);
		break;
	}
	fclose(f);
}

/*
 * Ask each policy of @o to detach: the write returns once it is inactive,
 * acknowledged or revoked.
 */
static void detach_policies(struct obj *o)
{
	const char *oqfs = getenv("OQUEUE_FS") ?: "/sys/kernel/oqueue";
	char path[256], cmd[64], state[32];

	snprintf(path, sizeof(path), "%s/policies", oqfs);
	for (int i = 0; i < o->nr; i++) {
		const char *name;
		int fd, n;

		if (!o->policy[i] || !o->links[i])
			continue;
		name = policy_name(o->maps[i]);
		if (!name)
			continue;
		fd = open(path, O_WRONLY);
		n = snprintf(cmd, sizeof(cmd), "detach %s\n", name);
		if (fd < 0 || write(fd, cmd, n) != n)
			fprintf(stderr, "oqbpf: detach %s: %s\n", name,
				strerror(errno));
		if (fd >= 0)
			close(fd);
		policy_state(oqfs, name, state, sizeof(state));
		printf("oqbpf: policy %s %s\n", name, state[0] ? state : "gone");
	}
}

static int load(struct obj *o)
{
	struct bpf_map *map;
	int err;

	o->obj = bpf_object__open_file(o->path, NULL);
	if (!o->obj) {
		fprintf(stderr, "oqbpf: %s: open: %s\n", o->path,
			strerror(errno));
		return -1;
	}
	err = bpf_object__load(o->obj);
	if (err) {
		fprintf(stderr, "oqbpf: %s: load: %s\n", o->path,
			strerror(-err));
		return -1;
	}
	bpf_object__for_each_map(map, o->obj) {
		if (bpf_map__type(map) != BPF_MAP_TYPE_STRUCT_OPS)
			continue;
		const struct btf_type *t;
		const char *tname = "";

		if (o->nr == MAX_LINKS)
			break;
		t = btf__type_by_id(bpf_object__btf(o->obj),
				    bpf_map__btf_value_type_id(map));
		if (t)
			tname = btf__name_by_offset(bpf_object__btf(o->obj),
						    t->name_off);
		o->policy[o->nr] = !strcmp(tname, "oqueue_bpf_policy");
		o->maps[o->nr++] = map;
	}
	return 0;
}

/* Describe the actual struct_ops configuration before attempting attachment.
 * Final deferred delivery/revocation counters belong to the kernel's detach
 * log, not the BPF callback counters (which cannot count rejected events).
 */
static void describe_observer(struct obj *o, struct bpf_map *map)
{
	struct btf *btf = bpf_object__btf(o->obj);
	const struct btf_type *t;
	const struct btf_member *member;
	const char *path = NULL;
	const char *value;
	__u32 mode = 0;
	size_t size;

	t = btf__type_by_id(btf, bpf_map__btf_value_type_id(map));
	if (!t || !btf_is_struct(t) ||
	    strcmp(btf__name_by_offset(btf, t->name_off),
		   "oqueue_bpf_observer"))
		return;
	value = bpf_map__initial_value(map, &size);
	if (!value)
		return;
	member = btf_members(t);
	for (int i = 0; i < btf_vlen(t); i++, member++) {
		const char *name = btf__name_by_offset(btf, member->name_off);
		__u32 off = btf_member_bit_offset(t, i) / 8;
		long len = btf__resolve_size(btf, member->type);

		if (len <= 0 || off > size || len > size - off)
			continue;
		if (!strcmp(name, "path") && memchr(value + off, '\0', len))
			path = value + off;
		else if (!strcmp(name, "mode") && len == sizeof(mode))
			memcpy(&mode, value + off, sizeof(mode));
	}
	printf("oqbpf: observer map=%s path=%s mode=%s(%u)%s\n",
	       bpf_map__name(map), path ?: "<invalid>",
	       mode == 0 ? "inline" : mode == 1 ? "deferred" : "invalid", mode,
	       mode == 1 ? " stats=kernel-log-after-detach" : "");
}

static int attach_some(struct obj *o, int which)
{
	for (int i = 0; i < o->nr; i++) {
		if (which != ALL && o->policy[i] != (which == POLICIES))
			continue;
		describe_observer(o, o->maps[i]);
		o->links[i] = bpf_map__attach_struct_ops(o->maps[i]);
		if (!o->links[i]) {
			fprintf(stderr, "oqbpf: %s: attach %s: %s\n", o->path,
				bpf_map__name(o->maps[i]), strerror(errno));
			return -1;
		}
		printf("oqbpf: attached %s\n", bpf_map__name(o->maps[i]));
	}
	return 0;
}

static int attach(struct obj *o)
{
	return attach_some(o, NOT_POLICIES) ?: attach_some(o, POLICIES);
}

static int find_policy(struct obj *o)
{
	for (int i = 0; i < o->nr; i++)
		if (o->policy[i])
			return i;
	return -1;
}

static int update(struct obj *old, int i, struct obj *new, int j)
{
	int err = bpf_link__update_map(old->links[i], new->maps[j]);

	if (err) {
		fprintf(stderr, "oqbpf: update %s to %s: %s\n",
			bpf_map__name(old->maps[i]),
			bpf_map__name(new->maps[j]), strerror(-err));
		return -1;
	}
	printf("oqbpf: switched %s to %s\n", bpf_map__name(old->maps[i]),
	       bpf_map__name(new->maps[j]));
	return 0;
}

static void detach(struct obj *o)
{
	for (int i = 0; i < o->nr; i++) {
		bpf_link__destroy(o->links[i]);
		o->links[i] = NULL;
	}
}

/* Print each integer variable of the object's .bss and .data as name=value. */
static void print_vars(struct obj *o)
{
	struct btf *btf = bpf_object__btf(o->obj);
	struct bpf_map *map;

	bpf_object__for_each_map(map, o->obj) {
		const struct btf_var_secinfo *vs;
		const struct btf_type *sec;
		const char *name = bpf_map__name(map);
		__u32 zero = 0;
		size_t size;
		char *buf;

		if (!bpf_map__is_internal(map) || !btf ||
		    (!strstr(name, ".bss") && !strstr(name, ".data")))
			continue;
		size = bpf_map__value_size(map);
		buf = calloc(1, size);
		if (!buf || bpf_map_lookup_elem(bpf_map__fd(map), &zero, buf)) {
			free(buf);
			continue;
		}
		sec = btf__type_by_id(btf, bpf_map__btf_value_type_id(map));
		vs = btf_var_secinfos(sec);
		for (int i = 0; i < btf_vlen(sec); i++, vs++) {
			const struct btf_type *var = btf__type_by_id(btf, vs->type);
			unsigned long long v = 0;

			if (vs->size != 8 && vs->size != 4)
				continue;
			memcpy(&v, buf + vs->offset, vs->size);
			printf("%s: %s=%llu\n", o->path,
			       btf__name_by_offset(btf, var->name_off), v);
		}
		free(buf);
	}
}

int main(int argc, char **argv)
{
	int secs = -1, switch_secs = -1, opt, nr, err = 0;
	bool graceful = true;
	struct obj *objs;

	while ((opt = getopt(argc, argv, "nt:s:")) != -1) {
		switch (opt) {
		case 'n':
			graceful = false;
			break;
		case 't':
			secs = atoi(optarg);
			break;
		case 's':
			switch_secs = atoi(optarg);
			break;
		default:
			goto usage;
		}
	}
	nr = argc - optind;
	if (nr < 1 || (switch_secs >= 0 && nr != 2))
		goto usage;
	objs = calloc(nr, sizeof(*objs));
	for (int i = 0; i < nr; i++)
		objs[i].path = argv[optind + i];

	signal(SIGINT, on_signal);
	signal(SIGTERM, on_signal);
	setvbuf(stdout, NULL, _IOLBF, 0);

	for (int i = 0; i < nr; i++)
		if (load(&objs[i]))
			return 1;

	if (switch_secs >= 0) {
		struct obj *old = &objs[0], *new = &objs[1];

		int op = find_policy(old), np = find_policy(new);

		if (attach(old))
			return 1;
		wait_secs(switch_secs);
		if (op >= 0) {
			if (np < 0 || attach_some(new, NOT_POLICIES) ||
			    update(old, op, new, np))
				return 1;
		} else {
			for (int i = 0; i < old->nr && i < new->nr; i++)
				if (update(old, i, new, i))
					return 1;
		}
		print_vars(old);
		wait_secs(secs);
		detach(old);
		detach(new);
		print_vars(new);
		return 0;
	}

	for (int i = 0; i < nr; i++)
		if (attach(&objs[i]))
			return 1;
	wait_secs(secs);
	if (graceful)
		for (int i = 0; i < nr; i++)
			detach_policies(&objs[i]);
	for (int i = 0; i < nr; i++) {
		detach(&objs[i]);
		print_vars(&objs[i]);
	}
	return err ? 1 : 0;

usage:
	fprintf(stderr, "usage: oqbpf [-n] [-t SECS] OBJ...\n"
			"       oqbpf -s SECS [-t SECS] OLD NEW\n");
	return 2;
}
