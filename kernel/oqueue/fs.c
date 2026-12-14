// SPDX-License-Identifier: GPL-2.0
/*
 * oqueuefs: the OQueue filesystem.
 *
 * Mount with "mount -t oqueue none /sys/kernel/oqueue". The tree mirrors the
 * OQueue registry and is computed on every lookup and readdir, since OQueues
 * come and go at runtime. An OQueue at path "a.b.c" is the directory a/b/c;
 * with CONFIG_OQUEUE_FPROBE, fn/<symbol>/entry and fn/<symbol>/exit are the
 * implicit OQueues of every ftrace-able kernel function. Each OQueue
 * directory contains:
 *
 *  - metadata.yaml: a description of the OQueue.
 *  - strong_observe: each open attaches a strong observer and streams every
 *    element produced afterwards as a sequence of CBOR data items. Reads
 *    block (or return -EAGAIN with O_NONBLOCK) when idle, poll() works, and
 *    reads fail with -ESTALE once the observer has been revoked for falling
 *    behind and its buffered elements have been read.
 *  - weak_observe: each open attaches a weak observer. The file position is
 *    the observer's cursor: the index of the next element it wants, counting
 *    every element the OQueue has produced. Reads return whole CBOR records
 *    for the elements from the cursor on that are still in the history, skip
 *    (and so step the cursor over) elements that were overwritten, and
 *    return 0 once caught up; they never block. A new open starts at the
 *    oldest element in the history. lseek(fd, n, SEEK_SET) moves to element
 *    n and lseek(fd, -n, SEEK_END) to the n most recent ones. poll() waits
 *    for an element past the cursor. Opening it on a function OQueue
 *    enables the function's fprobe until it is closed.
 *
 * Like Asterinas' oqfs, everything is readable by root only.
 */

#include <linux/fs.h>
#include <linux/fs_context.h>
#include <linux/init.h>
#include <linux/kobject.h>
#include <linux/namei.h>
#include <linux/oqueue_replace.h>
#include <linux/oqueue_rebuild.h>
#include <linux/poll.h>
#include <linux/seq_file.h>
#include <linux/slab.h>
#include <linux/sort.h>
#include <linux/string.h>
#include <linux/sysfs.h>
#include <linux/uaccess.h>

#include "internal.h"

#define OQUEUEFS_MAGIC		0x6f716673	/* "oqfs" */
#define OQFS_BUF_SIZE		(16 * 1024)
#define OQFS_MAX_RECORD		512

#define METADATA_NAME		"metadata.yaml"
#define STRONG_NAME		"strong_observe"
#define WEAK_NAME		"weak_observe"
#define WEAK_TS_NAME		"weak_observe_ts"
#define WEAK_GLOBAL_NAME	"weak_observe_global"
#define WEAK_GLOBAL_TS_NAME	"weak_observe_global_ts"
#define FN_DIR_NAME		"fn"
#define STRONG_FNS_NAME		"strong_functions"
#define REPLACEABLES_NAME	"replaceables"
#define ARG_REWRITABLES_NAME	"arg_rewritables"
#define POLICIES_NAME		"policies"
#define GUARDS_NAME		"guards"
#define GUARDS_REQUIRED_NAME	"guards_required"
#define RESET_NAME		"reset"

enum oqfs_kind {
	/* A level of the registry tree; also an OQueue if path names one. */
	OQFS_DIR,
#ifdef CONFIG_OQUEUE_FPROBE
	/* fn/: one directory per ftrace-able function. */
	OQFS_FN_ROOT,
	/* fn/<sym>/: one directory per function OQueue kind. */
	OQFS_FN_SYM,
	/* fn/<sym>/<kind>/: a function OQueue. */
	OQFS_FN_QUEUE,
#endif
	OQFS_METADATA,
	OQFS_STRONG,
	OQFS_WEAK,
	/* weak_observe_global: weak observation of the global history. */
	OQFS_WEAK_GLOBAL,
	/* The same, asking for element timestamps. */
	OQFS_WEAK_TS,
	OQFS_WEAK_GLOBAL_TS,
#ifdef CONFIG_OQUEUE_FPROBE
	/* strong_functions: the functions that allow strong observers. */
	OQFS_STRONG_FNS,
	/* replaceables: the replaceable functions and their replacements. */
	OQFS_REPLACEABLES,
	/* arg_rewritables: the arg-rewritable functions and their arg-rewriters. */
	OQFS_ARG_REWRITABLES,
	/* policies: groups of replacements, and their state. */
	OQFS_POLICIES,
	/* guards: every guard, and what guards each policy. */
	OQFS_GUARDS,
	/* guards_required: oqueue.guards_required, 0 or 1. */
	OQFS_GUARDS_REQUIRED,
#ifdef CONFIG_OQUEUE_FORCED_RESET
	/* reset: the forced reset's state and settings. */
	OQFS_RESET,
#endif
#endif
};

/* Hung off inode->i_private. */
struct oqfs_node {
	enum oqfs_kind	kind;
	/* OQFS_DIR and files of static OQueues: the '.'-separated path. */
	char		*path;
#ifdef CONFIG_OQUEUE_FPROBE
	/* Function OQueues: the symbol and kind ("entry" or "exit"). */
	char		*sym;
	const char	*fn_kind;
#endif
};

static struct oqfs_node *oqfs_node(struct inode *inode)
{
	return inode->i_private;
}

static bool oqfs_is_dir(enum oqfs_kind kind)
{
	return kind < OQFS_METADATA;
}

/* Find the OQueue a node refers to, with a reference held. */
static struct oqueue *oqfs_resolve(struct oqfs_node *n)
{
#ifdef CONFIG_OQUEUE_FPROBE
	if (n->sym)
		return oqueue_fn_get(n->sym, n->fn_kind);
#endif
	return oqueue_lookup(n->path) ?: ERR_PTR(-ENOENT);
}

/* ---- Names in a directory ---- */

/* A growable, de-duplicated list of child names. */
struct oqfs_names {
	unsigned int	nr;
	unsigned int	cap;
	char		**names;
	/* Points into a list owned elsewhere; do not free names. */
	bool		borrowed;
};

static void oqfs_names_free(struct oqfs_names *l)
{
	unsigned int i;

	if (!l->borrowed)
		for (i = 0; i < l->nr; i++)
			kfree(l->names[i]);
	kvfree(l->names);
	memset(l, 0, sizeof(*l));
}

static int oqfs_names_add(struct oqfs_names *l, const char *name, size_t len)
{
	unsigned int i;
	char **names;

	for (i = 0; i < l->nr; i++)
		if (strlen(l->names[i]) == len && !strncmp(l->names[i], name, len))
			return 0;
	if (l->nr == l->cap) {
		l->cap = l->cap ? 2 * l->cap : 8;
		names = krealloc_array(l->names, l->cap, sizeof(*names),
				       GFP_KERNEL);
		if (!names)
			return -ENOMEM;
		l->names = names;
	}
	l->names[l->nr] = kstrndup(name, len, GFP_KERNEL);
	if (!l->names[l->nr])
		return -ENOMEM;
	l->nr++;
	return 0;
}

struct oqfs_scan {
	const char		*prefix;
	size_t			prefix_len;
	/* Set if prefix itself names an OQueue. */
	bool			is_queue;
	struct oqfs_names	*children;
};

static int oqfs_scan_one(struct oqueue *q, void *data)
{
	struct oqfs_scan *s = data;
	const char *rest = q->path;
	const char *dot;

	if (s->prefix_len) {
		if (strncmp(q->path, s->prefix, s->prefix_len))
			return 0;
		rest += s->prefix_len;
		if (!*rest) {
			s->is_queue = true;
			return 0;
		}
		if (*rest++ != '.')
			return 0;
	}
	if (!s->children)
		return 0;
	dot = strchr(rest, '.');
	return oqfs_names_add(s->children, rest, dot ? dot - rest : strlen(rest));
}

/* List the subdirectories of the registry level @prefix ("" for the root). */
static int oqfs_scan(const char *prefix, bool *is_queue,
		     struct oqfs_names *children)
{
	struct oqfs_scan s = {
		.prefix = prefix,
		.prefix_len = strlen(prefix),
		.children = children,
	};
	int ret = oqueue_for_each(oqfs_scan_one, &s);

	if (is_queue)
		*is_queue = s.is_queue;
	return ret;
}

/* ---- Inodes ---- */

static const struct inode_operations oqfs_dir_iops;
static const struct file_operations oqfs_dir_fops;
static const struct file_operations oqfs_metadata_fops;
static const struct file_operations oqfs_stream_fops;

static const struct file_operations oqfs_weak_fops;
#ifdef CONFIG_OQUEUE_FPROBE
static const struct file_operations oqfs_strong_fns_fops;
static const struct file_operations oqfs_replaceables_fops;
static const struct file_operations oqfs_arg_rewritables_fops;
static const struct file_operations oqfs_policies_fops;
static const struct file_operations oqfs_guards_fops;
static const struct file_operations oqfs_guards_required_fops;
#ifdef CONFIG_OQUEUE_FORCED_RESET
static const struct file_operations oqfs_reset_fops;
#endif
#endif

static const struct file_operations *oqfs_file_fops(enum oqfs_kind kind)
{
	switch (kind) {
	case OQFS_METADATA:
		return &oqfs_metadata_fops;
#ifdef CONFIG_OQUEUE_FPROBE
	case OQFS_STRONG_FNS:
		return &oqfs_strong_fns_fops;
	case OQFS_REPLACEABLES:
		return &oqfs_replaceables_fops;
	case OQFS_ARG_REWRITABLES:
		return &oqfs_arg_rewritables_fops;
	case OQFS_POLICIES:
		return &oqfs_policies_fops;
	case OQFS_GUARDS:
		return &oqfs_guards_fops;
	case OQFS_GUARDS_REQUIRED:
		return &oqfs_guards_required_fops;
#ifdef CONFIG_OQUEUE_FORCED_RESET
	case OQFS_RESET:
		return &oqfs_reset_fops;
#endif
#endif
	case OQFS_WEAK:
	case OQFS_WEAK_GLOBAL:
	case OQFS_WEAK_TS:
	case OQFS_WEAK_GLOBAL_TS:
		return &oqfs_weak_fops;
	default:
		return &oqfs_stream_fops;
	}
}

static void oqfs_node_free(struct oqfs_node *n)
{
	if (!n)
		return;
	kfree(n->path);
#ifdef CONFIG_OQUEUE_FPROBE
	kfree(n->sym);
#endif
	kfree(n);
}

static struct inode *oqfs_new_inode(struct super_block *sb,
				    struct oqfs_node *n)
{
	struct inode *inode = new_inode(sb);

	if (!inode) {
		oqfs_node_free(n);
		return NULL;
	}
	inode->i_ino = get_next_ino();
	simple_inode_init_ts(inode);
	inode->i_private = n;
	if (oqfs_is_dir(n->kind)) {
		inode->i_mode = S_IFDIR | 0500;
		inode->i_op = &oqfs_dir_iops;
		inode->i_fop = &oqfs_dir_fops;
		set_nlink(inode, 2);
	} else {
		inode->i_mode = S_IFREG | 0400;
#ifdef CONFIG_OQUEUE_FPROBE
		/* Policies are detached by writing to it. */
		if (n->kind == OQFS_POLICIES ||
		    n->kind == OQFS_GUARDS_REQUIRED)
			inode->i_mode = S_IFREG | 0600;
#ifdef CONFIG_OQUEUE_FORCED_RESET
		if (n->kind == OQFS_RESET)
			inode->i_mode = S_IFREG | 0600;
#endif
#endif
		inode->i_fop = oqfs_file_fops(n->kind);
	}
	return inode;
}

/* Is there an OQueue at @path, or below it? */
static bool oqfs_path_exists(const char *path)
{
	struct oqfs_names l = {};
	bool is_queue = false;

	oqfs_scan(path, &is_queue, &l);
	is_queue |= l.nr > 0;
	oqfs_names_free(&l);
	return is_queue;
}

static int oqfs_file_kind(const char *name, enum oqfs_kind *kind)
{
	if (!strcmp(name, METADATA_NAME))
		*kind = OQFS_METADATA;
	else if (!strcmp(name, STRONG_NAME))
		*kind = OQFS_STRONG;
	else if (!strcmp(name, WEAK_NAME))
		*kind = OQFS_WEAK;
	else if (!strcmp(name, WEAK_GLOBAL_NAME))
		*kind = OQFS_WEAK_GLOBAL;
	else if (!strcmp(name, WEAK_TS_NAME))
		*kind = OQFS_WEAK_TS;
	else if (!strcmp(name, WEAK_GLOBAL_TS_NAME))
		*kind = OQFS_WEAK_GLOBAL_TS;
	else
		return -ENOENT;
	return 0;
}

/*
 * Make a node for the child @name of directory node @dir. Returns NULL if
 * there is no such child.
 */
static struct oqfs_node *oqfs_child(struct oqfs_node *dir, const char *name)
{
	enum oqfs_kind file_kind;
	bool is_file = !oqfs_file_kind(name, &file_kind);
	bool is_queue;
	struct oqfs_node *n;

	n = kzalloc(sizeof(*n), GFP_KERNEL);
	if (!n)
		return ERR_PTR(-ENOMEM);

	switch (dir->kind) {
	case OQFS_DIR:
#ifdef CONFIG_OQUEUE_FPROBE
		if (!*dir->path && !strcmp(name, FN_DIR_NAME)) {
			n->kind = OQFS_FN_ROOT;
			return n;
		}
		if (!*dir->path && !strcmp(name, STRONG_FNS_NAME)) {
			n->kind = OQFS_STRONG_FNS;
			return n;
		}
		if (!*dir->path && !strcmp(name, REPLACEABLES_NAME)) {
			n->kind = OQFS_REPLACEABLES;
			return n;
		}
		if (!*dir->path && !strcmp(name, ARG_REWRITABLES_NAME)) {
			n->kind = OQFS_ARG_REWRITABLES;
			return n;
		}
		if (!*dir->path && !strcmp(name, POLICIES_NAME)) {
			n->kind = OQFS_POLICIES;
			return n;
		}
		if (!*dir->path && !strcmp(name, GUARDS_NAME)) {
			n->kind = OQFS_GUARDS;
			return n;
		}
		if (!*dir->path && !strcmp(name, GUARDS_REQUIRED_NAME)) {
			n->kind = OQFS_GUARDS_REQUIRED;
			return n;
		}
#ifdef CONFIG_OQUEUE_FORCED_RESET
		if (!*dir->path && !strcmp(name, RESET_NAME)) {
			n->kind = OQFS_RESET;
			return n;
		}
#endif
#endif
		if (is_file) {
			oqfs_scan(dir->path, &is_queue, NULL);
			if (!is_queue)
				goto none;
			n->kind = file_kind;
			n->path = kstrdup(dir->path, GFP_KERNEL);
		} else {
			n->kind = OQFS_DIR;
			n->path = *dir->path ?
				kasprintf(GFP_KERNEL, "%s.%s", dir->path, name) :
				kstrdup(name, GFP_KERNEL);
			if (n->path && !oqfs_path_exists(n->path))
				goto none;
		}
		if (!n->path)
			goto nomem;
		return n;
#ifdef CONFIG_OQUEUE_FPROBE
	case OQFS_FN_ROOT:
		if (!oqueue_fn_traceable(name))
			goto none;
		n->kind = OQFS_FN_SYM;
		n->sym = kstrdup(name, GFP_KERNEL);
		break;
	case OQFS_FN_SYM: {
		const char *const *k;

		for (k = oqueue_fn_kinds; *k; k++)
			if (!strcmp(name, *k))
				break;
		if (!*k)
			goto none;
		n->kind = OQFS_FN_QUEUE;
		n->sym = kstrdup(dir->sym, GFP_KERNEL);
		n->fn_kind = *k;
		break;
	}
	case OQFS_FN_QUEUE:
		if (!is_file)
			goto none;
		if (file_kind == OQFS_STRONG && !oqueue_fn_strong(dir->sym))
			goto none;
		n->kind = file_kind;
		n->sym = kstrdup(dir->sym, GFP_KERNEL);
		n->fn_kind = dir->fn_kind;
		break;
#endif
	default:
		goto none;
	}
#ifdef CONFIG_OQUEUE_FPROBE
	if (n->sym)
		return n;
#endif
nomem:
	oqfs_node_free(n);
	return ERR_PTR(-ENOMEM);
none:
	oqfs_node_free(n);
	return NULL;
}

static struct dentry *oqfs_lookup(struct inode *dir, struct dentry *dentry,
				  unsigned int flags)
{
	struct oqfs_node *n;
	struct inode *inode = NULL;

	if (dentry->d_name.len > NAME_MAX)
		return ERR_PTR(-ENAMETOOLONG);

	n = oqfs_child(oqfs_node(dir), dentry->d_name.name);
	if (IS_ERR(n))
		return ERR_CAST(n);
	if (n) {
		inode = oqfs_new_inode(dir->i_sb, n);
		if (!inode)
			return ERR_PTR(-ENOMEM);
	}
	return d_splice_alias(inode, dentry);
}

static const struct inode_operations oqfs_dir_iops = {
	.lookup = oqfs_lookup,
};

/* ---- Directories ---- */

/* Collect the children of directory node @n. */
static int oqfs_list(struct oqfs_node *n, struct oqfs_names *l)
{
	static const char *const files[] = {
		METADATA_NAME, STRONG_NAME, WEAK_NAME, WEAK_TS_NAME,
		WEAK_GLOBAL_NAME, WEAK_GLOBAL_TS_NAME, NULL,
	};
	const char *const *f;
	bool is_queue = false;
	bool strong = true;
	int ret = 0;

	switch (n->kind) {
	case OQFS_DIR:
		ret = oqfs_scan(n->path, &is_queue, l);
#ifdef CONFIG_OQUEUE_FPROBE
		if (!ret && !*n->path)
			ret = oqfs_names_add(l, FN_DIR_NAME, strlen(FN_DIR_NAME));
		if (!ret && !*n->path)
			ret = oqfs_names_add(l, STRONG_FNS_NAME,
					     strlen(STRONG_FNS_NAME));
		if (!ret && !*n->path)
			ret = oqfs_names_add(l, REPLACEABLES_NAME,
					     strlen(REPLACEABLES_NAME));
		if (!ret && !*n->path)
			ret = oqfs_names_add(l, ARG_REWRITABLES_NAME,
					     strlen(ARG_REWRITABLES_NAME));
		if (!ret && !*n->path)
			ret = oqfs_names_add(l, POLICIES_NAME,
					     strlen(POLICIES_NAME));
		if (!ret && !*n->path)
			ret = oqfs_names_add(l, GUARDS_NAME,
					     strlen(GUARDS_NAME));
		if (!ret && !*n->path)
			ret = oqfs_names_add(l, GUARDS_REQUIRED_NAME,
					     strlen(GUARDS_REQUIRED_NAME));
#ifdef CONFIG_OQUEUE_FORCED_RESET
		if (!ret && !*n->path)
			ret = oqfs_names_add(l, RESET_NAME, strlen(RESET_NAME));
#endif
#endif
		break;
#ifdef CONFIG_OQUEUE_FPROBE
	case OQFS_FN_SYM:
		for (f = oqueue_fn_kinds; *f && !ret; f++)
			ret = oqfs_names_add(l, *f, strlen(*f));
		return ret;
	case OQFS_FN_QUEUE:
		is_queue = true;
		strong = oqueue_fn_strong(n->sym);
		break;
#endif
	default:
		return -ENOTDIR;
	}
	for (f = files; is_queue && *f && !ret; f++)
		if (strong || strcmp(*f, STRONG_NAME))
			ret = oqfs_names_add(l, *f, strlen(*f));
	return ret;
}

/* Snapshot of a directory's children, taken at opendir. */
struct oqfs_dir_snapshot {
	struct oqfs_names	names;
#ifdef CONFIG_OQUEUE_FPROBE
	/* For fn/, owns the string table names point into. */
	char			*strtab;
#endif
};

static int oqfs_dir_open(struct inode *inode, struct file *file)
{
	struct oqfs_node *n = oqfs_node(inode);
	struct oqfs_dir_snapshot *snap;
	int ret;

	snap = kzalloc(sizeof(*snap), GFP_KERNEL);
	if (!snap)
		return -ENOMEM;

#ifdef CONFIG_OQUEUE_FPROBE
	if (n->kind == OQFS_FN_ROOT) {
		struct oqueue_fn_list fl;

		ret = oqueue_fn_list(&fl);
		if (!ret) {
			snap->names.names = (char **)fl.names;
			snap->names.nr = snap->names.cap = fl.nr;
			snap->names.borrowed = true;
			snap->strtab = fl.buf;
		}
		goto out;
	}
#endif
	ret = oqfs_list(n, &snap->names);
#ifdef CONFIG_OQUEUE_FPROBE
out:
#endif
	if (ret) {
		oqfs_names_free(&snap->names);
		kfree(snap);
		return ret;
	}
	file->private_data = snap;
	return 0;
}

static int oqfs_dir_release(struct inode *inode, struct file *file)
{
	struct oqfs_dir_snapshot *snap = file->private_data;

	oqfs_names_free(&snap->names);
#ifdef CONFIG_OQUEUE_FPROBE
	kvfree(snap->strtab);
#endif
	kfree(snap);
	return 0;
}

static int oqfs_iterate(struct file *file, struct dir_context *ctx)
{
	struct oqfs_dir_snapshot *snap = file->private_data;
	struct oqfs_names *l = &snap->names;

	if (!dir_emit_dots(file, ctx))
		return 0;
	for (; ctx->pos - 2 < l->nr; ctx->pos++) {
		const char *name = l->names[ctx->pos - 2];
		enum oqfs_kind kind;
		bool file_name = !oqfs_file_kind(name, &kind) ||
				 !strcmp(name, STRONG_FNS_NAME) ||
				 !strcmp(name, REPLACEABLES_NAME) ||
				 !strcmp(name, ARG_REWRITABLES_NAME) ||
				 !strcmp(name, POLICIES_NAME) ||
				 !strcmp(name, GUARDS_NAME) ||
				 !strcmp(name, GUARDS_REQUIRED_NAME) ||
				 !strcmp(name, RESET_NAME);

		if (!dir_emit(ctx, name, strlen(name), ctx->pos,
			      file_name ? DT_REG : DT_DIR))
			return 0;
	}
	return 0;
}

static const struct file_operations oqfs_dir_fops = {
	.open		= oqfs_dir_open,
	.release	= oqfs_dir_release,
	.iterate_shared	= oqfs_iterate,
	.read		= generic_read_dir,
	.llseek		= generic_file_llseek,
};

/* ---- metadata.yaml ---- */

static int oqfs_metadata_show(struct seq_file *m, void *v)
{
	struct oqfs_node *n = m->private;
	struct oqueue *q = oqfs_resolve(n);

	if (IS_ERR(q))
		return PTR_ERR(q);

	seq_printf(m, "name: %s\n", q->path);
	seq_printf(m, "type_name: %s\n", q->type->name);
	seq_printf(m, "element_size: %zu\n", q->type->size);
	seq_puts(m, "encoding: cbor\n");
	seq_printf(m, "history_len: %u\n", q->history_len);
	seq_printf(m, "strong_len: %u\n", oqueue_strong_len(q));
	seq_printf(m, "attached: %u\n", READ_ONCE(q->nr_attached));
	seq_printf(m, "strong_observable: %s\n", q->no_strong ? "false" : "true");
	seq_printf(m, "revocations: %ld\n", atomic_long_read(&q->revocations));
	if (q->ops && q->ops->show)
		q->ops->show(q, m);
	oqueue_put(q);
	return 0;
}

static int oqfs_metadata_open(struct inode *inode, struct file *file)
{
	return single_open(file, oqfs_metadata_show, oqfs_node(inode));
}

static const struct file_operations oqfs_metadata_fops = {
	.open		= oqfs_metadata_open,
	.read		= seq_read,
	.llseek		= seq_lseek,
	.release	= single_release,
};

#ifdef CONFIG_OQUEUE_FPROBE
/* ---- strong_functions ---- */

static int oqfs_strong_fns_show(struct seq_file *m, void *v)
{
	oqueue_fn_show_strong(m);
	return 0;
}

static int oqfs_strong_fns_open(struct inode *inode, struct file *file)
{
	return single_open(file, oqfs_strong_fns_show, NULL);
}

static const struct file_operations oqfs_strong_fns_fops = {
	.open		= oqfs_strong_fns_open,
	.read		= seq_read,
	.llseek		= seq_lseek,
	.release	= single_release,
};

/* ---- replaceables ---- */

static int oqfs_replaceables_show(struct seq_file *m, void *v)
{
	oqueue_fn_show_replaceables(m);
	return 0;
}

static int oqfs_replaceables_open(struct inode *inode, struct file *file)
{
	return single_open(file, oqfs_replaceables_show, NULL);
}

static const struct file_operations oqfs_replaceables_fops = {
	.open		= oqfs_replaceables_open,
	.read		= seq_read,
	.llseek		= seq_lseek,
	.release	= single_release,
};

/* ---- arg-rewritables ---- */

static int oqfs_arg_rewritables_show(struct seq_file *m, void *v)
{
	oqueue_fn_show_arg_rewritables(m);
	return 0;
}

static int oqfs_arg_rewritables_open(struct inode *inode, struct file *file)
{
	return single_open(file, oqfs_arg_rewritables_show, NULL);
}

static const struct file_operations oqfs_arg_rewritables_fops = {
	.open		= oqfs_arg_rewritables_open,
	.read		= seq_read,
	.llseek		= seq_lseek,
	.release	= single_release,
};

/* ---- policies ---- */

static int oqfs_policies_show(struct seq_file *m, void *v)
{
	oqueue_policy_show_all(m);
	return 0;
}

static int oqfs_policies_open(struct inode *inode, struct file *file)
{
	return single_open(file, oqfs_policies_show, NULL);
}

/*
 * "detach <name>": detach that policy (oqueue_policy_detach()); it is
 * inactive when the write returns, acknowledged or revoked.
 */
static ssize_t oqfs_policies_write(struct file *file, const char __user *ubuf,
				   size_t len, loff_t *ppos)
{
	char buf[OQUEUE_POLICY_NAME_LEN + 16], *name;
	int err;

	if (len >= sizeof(buf))
		return -EINVAL;
	if (copy_from_user(buf, ubuf, len))
		return -EFAULT;
	buf[len] = '\0';
	name = strim(buf);
	if (!str_has_prefix(name, "detach "))
		return -EINVAL;
	name = strim(name + strlen("detach "));
	err = oqueue_policy_detach_by_name(name);
	if (err)
		return err;
	return len;
}

static const struct file_operations oqfs_policies_fops = {
	.open		= oqfs_policies_open,
	.write		= oqfs_policies_write,
	.read		= seq_read,
	.llseek		= seq_lseek,
	.release	= single_release,
};

/* ---- guards ---- */

static int oqfs_guards_show(struct seq_file *m, void *v)
{
	oqueue_guard_show_all(m);
	return 0;
}

static int oqfs_guards_open(struct inode *inode, struct file *file)
{
	return single_open(file, oqfs_guards_show, NULL);
}

static const struct file_operations oqfs_guards_fops = {
	.open		= oqfs_guards_open,
	.read		= seq_read,
	.llseek		= seq_lseek,
	.release	= single_release,
};

/* ---- guards_required ---- */

static int oqfs_guards_required_show(struct seq_file *m, void *v)
{
	seq_printf(m, "%d\n", READ_ONCE(oqueue_guards_required));
	return 0;
}

static int oqfs_guards_required_open(struct inode *inode, struct file *file)
{
	return single_open(file, oqfs_guards_required_show, NULL);
}

/* "0" or "1", as for the module parameter oqueue.guards_required. */
static ssize_t oqfs_guards_required_write(struct file *file,
					  const char __user *ubuf, size_t len,
					  loff_t *ppos)
{
	bool on;
	int err;

	err = kstrtobool_from_user(ubuf, len, &on);
	if (err)
		return err;
	WRITE_ONCE(oqueue_guards_required, on);
	pr_info("oqueue: guards_required %d\n", on);
	return len;
}

static const struct file_operations oqfs_guards_required_fops = {
	.open		= oqfs_guards_required_open,
	.write		= oqfs_guards_required_write,
	.read		= seq_read,
	.llseek		= seq_lseek,
	.release	= single_release,
};

#ifdef CONFIG_OQUEUE_FORCED_RESET
/* ---- reset ---- */

static int oqfs_reset_show(struct seq_file *m, void *v)
{
	oqueue_reset_show(m);
	/* A throw-out's other half: the commits and detaches that led to it. */
	oqueue_policy_show_transitions(m);
	return 0;
}

static int oqfs_reset_open(struct inode *inode, struct file *file)
{
	return single_open(file, oqfs_reset_show, NULL);
}

/* "enable 0|1", "batch N": see oqueue_reset_write(). */
static ssize_t oqfs_reset_write(struct file *file, const char __user *ubuf,
				size_t len, loff_t *ppos)
{
	char buf[48];
	int err;

	if (len >= sizeof(buf))
		return -EINVAL;
	if (copy_from_user(buf, ubuf, len))
		return -EFAULT;
	buf[len] = '\0';
	err = oqueue_reset_write(strim(buf));
	return err ?: len;
}

static const struct file_operations oqfs_reset_fops = {
	.open		= oqfs_reset_open,
	.write		= oqfs_reset_write,
	.read		= seq_read,
	.llseek		= seq_lseek,
	.release	= single_release,
};
#endif
#endif

/* ---- strong_observe and weak_observe ---- */

struct oqfs_stream {
	struct oqueue			*q;
	/* Strong observer, or NULL for a weak one. */
	struct oqueue_observer		*obs;
	struct oqueue_weak_cursor	cur;
	/* Weak only: holding a reference on q->weak_waiters. */
	bool				polling;
	struct mutex			lock;
	void				*elem;
	size_t				off;
	size_t				len;
	u8				buf[OQFS_BUF_SIZE];
};

static int oqfs_stream_open(struct inode *inode, struct file *file)
{
	struct oqfs_node *n = oqfs_node(inode);
	struct oqfs_stream *s;
	struct oqueue *q;
	int ret;

	if (file->f_mode & FMODE_WRITE)
		return -EPERM;

	q = oqfs_resolve(n);
	if (IS_ERR(q))
		return PTR_ERR(q);

	ret = -ENOMEM;
	s = kvzalloc(sizeof(*s), GFP_KERNEL);
	if (!s)
		goto err_put;
	s->elem = kmalloc(q->type->size, GFP_KERNEL);
	if (!s->elem)
		goto err_free;
	mutex_init(&s->lock);
	s->q = q;

	if (n->kind == OQFS_STRONG) {
		s->obs = oqueue_attach_strong(q);
		ret = PTR_ERR_OR_ZERO(s->obs);
	} else {
		ret = oqueue_attach_weak(q, &s->cur,
					 n->kind == OQFS_WEAK_GLOBAL ||
					 n->kind == OQFS_WEAK_GLOBAL_TS,
					 n->kind == OQFS_WEAK_TS ||
					 n->kind == OQFS_WEAK_GLOBAL_TS);
	}
	if (ret)
		goto err_free;

	file->private_data = s;
	if (s->obs)
		return stream_open(inode, file);
	file->f_pos = oqueue_weak_pos(&s->cur);
	return 0;

err_free:
	kfree(s ? s->elem : NULL);
	kvfree(s);
err_put:
	oqueue_put(q);
	return ret;
}

static int oqfs_stream_release(struct inode *inode, struct file *file)
{
	struct oqfs_stream *s = file->private_data;

	if (s->polling)
		atomic_dec(&s->q->weak_waiters);
	if (s->obs)
		oqueue_detach_strong(s->obs);
	else
		oqueue_detach_weak(s->q, &s->cur);
	oqueue_put(s->q);
	kfree(s->elem);
	kvfree(s);
	return 0;
}

/* Encode as many available elements as fit into the empty buffer. */
static void oqfs_fill(struct oqfs_stream *s)
{
	struct oqueue_cbor c = { .buf = s->buf, .cap = sizeof(s->buf) };

	s->off = 0;
	while (c.cap - c.len >= OQFS_MAX_RECORD) {
		size_t start = c.len;
		bool got;

		got = oqueue_observer_pop(s->obs, s->elem);
		if (!got)
			break;

		c.cap = start + OQFS_MAX_RECORD;
		s->q->type->encode(s->q->type, &c, s->elem);
		c.cap = sizeof(s->buf);
		if (c.overflow) {
			WARN_ONCE(1, "oqueue: %s element too large to encode\n",
				  s->q->type->name);
			c.len = start;
			c.overflow = false;
		}
	}
	s->len = c.len;
}

static bool oqfs_readable(struct oqfs_stream *s)
{
	return !oqueue_observer_empty(s->obs) ||
	       atomic_read(&s->obs->revoked) || READ_ONCE(s->q->dead);
}

static ssize_t oqfs_stream_read(struct file *file, char __user *ubuf,
				size_t count, loff_t *ppos)
{
	struct oqfs_stream *s = file->private_data;
	struct oqueue_observer *o = s->obs;
	ssize_t ret;

	if (mutex_lock_interruptible(&s->lock))
		return -ERESTARTSYS;

	for (;;) {
		if (s->off == s->len)
			oqfs_fill(s);
		if (s->off < s->len)
			break;

		ret = 0;
		if (READ_ONCE(s->q->dead))
			goto out;
		ret = -ESTALE;
		if (atomic_read(&o->revoked))
			goto out;
		ret = -EAGAIN;
		if (file->f_flags & O_NONBLOCK)
			goto out;

		atomic_set(&o->waiting, 1);
		/* Pairs with the smp_mb() in observer_push(). */
		smp_mb();
		ret = wait_event_interruptible(o->wq, oqfs_readable(s));
		atomic_set(&o->waiting, 0);
		if (ret)
			goto out;
	}

	ret = min(count, s->len - s->off);
	if (copy_to_user(ubuf, s->buf + s->off, ret)) {
		ret = -EFAULT;
		goto out;
	}
	s->off += ret;
out:
	mutex_unlock(&s->lock);
	return ret;
}

static __poll_t oqfs_stream_poll(struct file *file, poll_table *pt)
{
	struct oqfs_stream *s = file->private_data;
	struct oqueue_observer *o = s->obs;

	poll_wait(file, &o->wq, pt);
	atomic_set(&o->waiting, 1);
	/* Pairs with the smp_mb() in observer_push(). */
	smp_mb();
	if (READ_ONCE(s->off) < READ_ONCE(s->len) ||
	    !oqueue_observer_empty(o))
		return EPOLLIN | EPOLLRDNORM;
	if (atomic_read(&o->revoked))
		return EPOLLIN | EPOLLERR;
	if (READ_ONCE(s->q->dead))
		return EPOLLIN | EPOLLHUP;
	return 0;
}

static const struct file_operations oqfs_stream_fops = {
	.open		= oqfs_stream_open,
	.release	= oqfs_stream_release,
	.read		= oqfs_stream_read,
	.poll		= oqfs_stream_poll,
};

/* Encode the element in s->elem into s->buf. Returns its length or 0. */
static size_t oqfs_encode_one(struct oqfs_stream *s)
{
	struct oqueue_cbor c = { .buf = s->buf, .cap = OQFS_MAX_RECORD };

	s->q->type->encode(s->q->type, &c, s->elem);
	if (c.overflow) {
		WARN_ONCE(1, "oqueue: %s element too large to encode\n",
			  s->q->type->name);
		return 0;
	}
	return c.len;
}

/*
 * Return whole records only, so that the file position, the cursor, always
 * sits between elements. In the global history, the position is an element
 * number, so pread() reads from any element; in the per-CPU one, it is the
 * count of elements read or skipped, and reads continue from the cursor.
 */
static ssize_t oqfs_weak_read(struct file *file, char __user *ubuf,
			      size_t count, loff_t *ppos)
{
	struct oqfs_stream *s = file->private_data;
	struct oqueue_weak_cursor *cur = &s->cur;
	size_t copied = 0;
	ssize_t ret = 0;

	if (mutex_lock_interruptible(&s->lock))
		return -ERESTARTSYS;

	if (!cur->pcpu)
		cur->next = *ppos;
	else if (*ppos != oqueue_weak_pos(cur))
		ret = -ESPIPE;
	while (!ret) {
		size_t len;

		if (!oqueue_weak_next(s->q, cur, s->elem))
			break;
		len = oqfs_encode_one(s);
		if (copied + len > count) {
			/* Leave the element for the next read. */
			oqueue_weak_unread(cur);
			if (!copied)
				ret = -EINVAL;
			break;
		}
		if (copy_to_user(ubuf + copied, s->buf, len)) {
			oqueue_weak_unread(cur);
			ret = -EFAULT;
			break;
		}
		copied += len;
	}
	*ppos = oqueue_weak_pos(cur);
	if (s->polling && copied) {
		/* Re-armed by the next poll(). */
		s->polling = false;
		atomic_dec(&s->q->weak_waiters);
	}
	mutex_unlock(&s->lock);
	return copied ?: ret;
}

/*
 * SEEK_END moves to the -offset most recent elements, of each CPU in the
 * per-CPU history. Only the global history seeks to other positions.
 */
static loff_t oqfs_weak_llseek(struct file *file, loff_t offset, int whence)
{
	struct oqfs_stream *s = file->private_data;
	struct oqueue_weak_cursor *cur = &s->cur;
	loff_t pos;

	mutex_lock(&s->lock);
	switch (whence) {
	case SEEK_SET:
		pos = offset;
		break;
	case SEEK_CUR:
		pos = file->f_pos + offset;
		break;
	case SEEK_END:
		/* Asking for more recent elements than exist gets them all. */
		oqueue_weak_seek_end(s->q, cur, offset < 0 ? -offset : 0);
		pos = oqueue_weak_pos(cur);
		if (offset > 0 && cur->pcpu)
			pos = -EINVAL;
		else if (offset > 0)
			pos += offset;
		break;
	default:
		pos = -EINVAL;
	}
	if (pos >= 0 && whence != SEEK_END && cur->pcpu &&
	    pos != file->f_pos)
		pos = -ESPIPE;
	if (pos >= 0) {
		if (!cur->pcpu)
			cur->next = pos;
		file->f_pos = pos;
	}
	mutex_unlock(&s->lock);
	return pos;
}

static __poll_t oqfs_weak_poll(struct file *file, poll_table *pt)
{
	struct oqfs_stream *s = file->private_data;
	bool ready;

	poll_wait(file, &s->q->weak_wq, pt);
	mutex_lock(&s->lock);
	if (!s->polling) {
		s->polling = true;
		atomic_inc(&s->q->weak_waiters);
	}
	if (!s->cur.pcpu)
		s->cur.next = file->f_pos;
	ready = oqueue_weak_wait_prepare(s->q, &s->cur);
	mutex_unlock(&s->lock);
	if (!ready)
		return 0;
	return READ_ONCE(s->q->dead) ? EPOLLIN | EPOLLHUP :
				       EPOLLIN | EPOLLRDNORM;
}

static const struct file_operations oqfs_weak_fops = {
	.open		= oqfs_stream_open,
	.release	= oqfs_stream_release,
	.read		= oqfs_weak_read,
	.llseek		= oqfs_weak_llseek,
	.poll		= oqfs_weak_poll,
};

/* ---- Superblock ---- */

static void oqfs_free_inode(struct inode *inode)
{
	oqfs_node_free(inode->i_private);
	/* Setting ->free_inode makes freeing the inode itself our job. */
	free_inode_nonrcu(inode);
}

static const struct super_operations oqfs_sops = {
	.statfs		= simple_statfs,
	.drop_inode	= inode_just_drop,
	.free_inode	= oqfs_free_inode,
};

static const struct dentry_operations oqfs_dops = {
	/* The tree is computed on demand; never cache it. */
	.d_delete	= always_delete_dentry,
};

static int oqfs_fill_super(struct super_block *sb, struct fs_context *fc)
{
	struct oqfs_node *n;
	struct inode *root;

	sb->s_blocksize = PAGE_SIZE;
	sb->s_blocksize_bits = PAGE_SHIFT;
	sb->s_magic = OQUEUEFS_MAGIC;
	sb->s_op = &oqfs_sops;
	sb->s_time_gran = 1;
	set_default_d_op(sb, &oqfs_dops);

	n = kzalloc(sizeof(*n), GFP_KERNEL);
	if (!n)
		return -ENOMEM;
	n->kind = OQFS_DIR;
	n->path = kstrdup("", GFP_KERNEL);
	if (!n->path) {
		kfree(n);
		return -ENOMEM;
	}
	root = oqfs_new_inode(sb, n);
	if (!root)
		return -ENOMEM;
	sb->s_root = d_make_root(root);
	return sb->s_root ? 0 : -ENOMEM;
}

static int oqfs_get_tree(struct fs_context *fc)
{
	return get_tree_single(fc, oqfs_fill_super);
}

static const struct fs_context_operations oqfs_context_ops = {
	.get_tree	= oqfs_get_tree,
};

static int oqfs_init_fs_context(struct fs_context *fc)
{
	fc->ops = &oqfs_context_ops;
	return 0;
}

static struct file_system_type oqfs_type = {
	.owner		= THIS_MODULE,
	.name		= "oqueue",
	.init_fs_context = oqfs_init_fs_context,
	.kill_sb	= kill_anon_super,
};

static int __init oqfs_init(void)
{
	int ret;

	ret = sysfs_create_mount_point(kernel_kobj, "oqueue");
	if (ret)
		return ret;
	ret = register_filesystem(&oqfs_type);
	if (ret)
		sysfs_remove_mount_point(kernel_kobj, "oqueue");
	return ret;
}
fs_initcall(oqfs_init);
