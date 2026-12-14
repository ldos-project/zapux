// SPDX-License-Identifier: GPL-2.0
/*
 * An arg-rewriter the kernel must refuse (built as bad_rw0): it writes a
 * pointer argument, which the verifier refuses: a program may write only
 * the integer and enum arguments.
 */
#include "common.bpf.h"

SEC("struct_ops/bad_rw")
void BPF_PROG(bad_rw, struct oqueue_rw_ra_window *args)
{
	args->ractl = 0;
}

SEC(".struct_ops.link")
struct oqueue_arg_rewriter_ra_window bad_rw_ops = {
	.rewrite = (void *)bad_rw,
};
