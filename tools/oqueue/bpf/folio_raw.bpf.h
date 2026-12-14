/* SPDX-License-Identifier: GPL-2.0 */
/*
 * For observers of functions that take a folio, such as folio_mark_accessed()
 * (a replacement may not replace it: it writes the per-CPU folio batches, a
 * protected set). An observer gets the call's arguments as integers (struct
 * oqueue_fn_entry), so it reads the folio's flags with
 * bpf_probe_read_kernel(), and computes its pfn from the vmemmap (x86-64,
 * which always has one), whose base the kernel keeps in vmemmap_base where
 * the memory layout is dynamic, and is the 4-level default otherwise.
 */
#ifndef __FOLIO_RAW_BPF_H
#define __FOLIO_RAW_BPF_H

#include <bpf/bpf_core_read.h>

extern const void vmemmap_base __ksym __weak;

#define VMEMMAP_BASE_L4	0xffffea0000000000UL
/* Not a pfn: what raw_folio_pfn() returns for a pointer outside the vmemmap. */
#define NO_PFN		(~0ULL)

static __always_inline u64 raw_folio_pfn(u64 ptr)
{
	u64 base = VMEMMAP_BASE_L4, size = bpf_core_type_size(struct page);

	if (!size ||
	    (&vmemmap_base &&
	     bpf_probe_read_kernel(&base, sizeof(base), &vmemmap_base)) ||
	    ptr < base || (ptr - base) % size)
		return NO_PFN;
	return (ptr - base) / size;
}

/* The flags of the folio at @ptr, in @fl; false if they cannot be read. */
static __always_inline bool raw_folio_flags(u64 ptr, unsigned long *fl)
{
	struct folio *folio = (void *)ptr;

	return !bpf_probe_read_kernel(fl, sizeof(*fl), &folio->flags.f);
}

#endif /* __FOLIO_RAW_BPF_H */
