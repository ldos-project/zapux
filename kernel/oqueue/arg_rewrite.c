// SPDX-License-Identifier: GPL-2.0
/*
 * What oqueuefs shows of arg-rewriters. The arg-rewriters
 * themselves are attached, switched, revoked and detached with the
 * replacements, in replace.c: an arg-rewritable is a replaceable's arguments, or a
 * function's of its own, and its arg-rewriter one that is the composition of a
 * function of the arguments with the original function. See
 * <linux/oqueue_arg_rewrite.h> for what they are, and the macros that define
 * the arg-rewritables and run the arg-rewriters, and fn_guards.c for their
 * guards.
 */
#include <linux/oqueue_arg_rewrite.h>
#include <linux/seq_file.h>

/* ---- oqueuefs ---- */

void oqueue_arg_rewritable_show(struct oqueue_arg_rewritable *m, struct seq_file *s)
{
	void *fn = READ_ONCE(m->arg_rewriter);

	if (fn)
		seq_printf(s, "arg_rewriter: \"%ps\"\n", fn);
	else
		seq_puts(s, "arg_rewriter: null\n");
	oqueue_fn_guards_show(&m->guards, "arg_rewriter_guards", s);
	seq_printf(s, "arg_rewriter_calls: %ld\n", atomic_long_read(&m->calls));
	seq_printf(s, "arg_rewriter_guard_refused: %ld\n",
		   atomic_long_read(&m->rejections));
	seq_printf(s, "arg_rewriters_revoked: %lu\n", READ_ONCE(m->revocations));
}

/* "<name> <arg-rewriter, or ->" */
void oqueue_arg_rewritable_show_line(struct oqueue_arg_rewritable *m, struct seq_file *s)
{
	void *fn = READ_ONCE(m->arg_rewriter);

	if (fn)
		seq_printf(s, "%s %ps\n", m->name, fn);
	else
		seq_printf(s, "%s -\n", m->name);
}
